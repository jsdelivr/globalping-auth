import { createHash } from 'node:crypto';
import { generateRandomCodeVerifier, calculatePKCECodeChallenge } from 'oauth4webapi';
import { base32 } from '@scure/base';
import { expect } from 'chai';
import * as jose from 'jose';
import Bluebird from 'bluebird';
import config from 'config';
import request from 'supertest';
import type { Server } from 'node:http';

import { client as sql } from '../../../src/lib/sql/client.js';
import { getTestServer } from '../../utils/server.js';
import { accounts, clients, orgMembers, orgs, secrets, users } from '../../../seeds/test/index.js';

const sessionSecret = config.get<string>('server.session.cookieSecret');

const tokenEndpoint = '/oauth/token';
const revocationEndpoint = '/oauth/token/revoke';
const introspectionEndpoint = '/oauth/token/introspect';
const authorizationEndpoint = '/oauth/authorize';

const user1 = users[0]!;
const user2 = users[1]!;
const user3 = users[2]!;
const user1Account = accounts[0]!;
const user2Account = accounts[1]!;
const orgAccount = accounts[2]!;
const org1 = orgs[0]!;
const user3Account = accounts[3]!;
const client1 = clients[0]!;
const client2 = clients[1]!;
const client3 = clients[2]!;

describe('OAuth', () => {
	let app: Server;
	let requestAgent: request.Agent;
	let codeVerifier: string;
	let codeChallenge: string;
	let user1Cookie: string;

	const getApprovalUrl = (location: string): string => {
		return new URL(location).pathname.replace('authorize', 'oauth/approve');
	};

	const defaultAuthorizationRequest = (client: typeof clients[number], headers = {}, query = {}) => {
		return requestAgent
			.get(authorizationEndpoint)
			.set('Cookie', `dash_session_token=${user1Cookie}`)
			.set(headers)
			.query({
				client_id: client.id,
				redirect_uri: JSON.parse(client.redirect_urls)[0],
				response_type: 'code',
				scope: 'measurements',
				state: 'someRandomState',
				code_challenge: codeChallenge,
				code_challenge_method: 'S256',
				...query,
			});
	};

	const getAuthorizationCode = async (client: typeof clients[number], approveBody = {}): Promise<string> => {
		const res1 = await defaultAuthorizationRequest(client);

		expect(res1.status).to.equal(302);
		expect(res1.headers['location']).to.include(`https://dash.globalping.io/authorize/`);

		const res2 = await requestAgent
			.post(getApprovalUrl(res1.headers['location']!))
			.set('Cookie', `dash_session_token=${user1Cookie}`)
			.send({ approved: 1, accountId: user1Account.id, ...approveBody });

		expect(res2.status).to.equal(302);
		expect(res2.headers['location']).to.include(`code=`);
		expect(res2.headers['location']).to.include(`state=someRandomState`);

		return new URL(res2.headers['location']!).searchParams.get('code')!;
	};

	const defaultTokenRequest = async (client: typeof clients[number], headers = {}, body = {}, approveBody = {}) => {
		const authorizationCode = await getAuthorizationCode(client, approveBody);

		return requestAgent
			.post(tokenEndpoint)
			.set('Content-Type', 'application/x-www-form-urlencoded')
			.set(headers)
			.send({
				client_id: client.id,
				client_secret: secrets.get(client),
				code: authorizationCode,
				redirect_uri: JSON.parse(client.redirect_urls)[0],
				grant_type: 'authorization_code',
				code_verifier: codeVerifier,
				...body,
			});
	};

	const gpClientCredentialsTokenRequest = async (client: typeof clients[number], headers = {}, body = {}) => {
		return requestAgent
			.post(tokenEndpoint)
			.set('Content-Type', 'application/x-www-form-urlencoded')
			.set(headers)
			.send({
				client_id: client.id,
				client_secret: secrets.get(client),
				grant_type: 'globalping_client_credentials',
				scope: 'measurements',
				...body,
			});
	};

	before(async () => {
		app = await getTestServer();
		requestAgent = request(app);
		codeVerifier = generateRandomCodeVerifier();
		codeChallenge = await calculatePKCECodeChallenge(codeVerifier);

		user1Cookie = await new jose.SignJWT({ id: user1.id, app_access: 1, user_account_id: user1Account.id })
			.setProtectedHeader({ alg: 'HS256' })
			.setIssuedAt()
			.setExpirationTime('1h')
			.sign(Buffer.from(sessionSecret));
	});

	beforeEach(async () => {
		await sql('gp_apps_approvals').del();
	});

	describe('Authorization Endpoint', () => {
		it('should successfully authorize with correct parameters and user approval', async () => {
			await Bluebird.map([ client1, client2 ], client => getAuthorizationCode(client));
		});

		it('should remember user approval and return code right away on second request', async () => {
			await getAuthorizationCode(client2);
			const res = await defaultAuthorizationRequest(client2);

			expect(res.status).to.equal(302);
			expect(res.headers['location']).to.include(`https://example.com/two/callback`);
			expect(res.headers['location']).to.include(`code=`);
			expect(res.headers['location']).to.include(`state=someRandomState`);
		});

		it('should not remember user approval for client without secret', async () => {
			await getAuthorizationCode(client1);
			const res = await defaultAuthorizationRequest(client1);

			expect(res.status).to.equal(302);
			expect(res.headers['location']).to.include(`https://dash.globalping.io/authorize/`);
		});

		it('should require approval if the scope changed, then store all approved scopes', async () => {
			await getAuthorizationCode(client2);
			const res1 = await defaultAuthorizationRequest(client2, {}, {
				scope: 'probes',
			});

			expect(res1.status).to.equal(302);
			expect(res1.headers['location']).to.include(`https://dash.globalping.io/authorize/`);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user1Account.id });

			expect(res2.status).to.equal(302);
			expect(res2.headers['location']).to.include(`code=`);
			expect(res2.headers['location']).to.include(`state=someRandomState`);

			const res3 = await defaultAuthorizationRequest(client2, {}, {
				scope: 'probes',
			});
			expect(res3.status).to.equal(302);
			expect(res3.headers['location']).to.include(`https://example.com/two/callback`);
			expect(res3.headers['location']).to.include(`code=`);
			expect(res3.headers['location']).to.include(`state=someRandomState`);

			const res4 = await defaultAuthorizationRequest(client2, {}, {
				scope: 'measurements probes',
			});
			expect(res4.status).to.equal(302);
			expect(res4.headers['location']).to.include(`https://example.com/two/callback`);
			expect(res4.headers['location']).to.include(`code=`);
			expect(res4.headers['location']).to.include(`state=someRandomState`);
		});

		it('should fail authorization if the user cancels the approval', async () => {
			const res1 = await defaultAuthorizationRequest(client1);

			expect(res1.status).to.equal(302);
			expect(res1.headers['location']).to.include(`https://dash.globalping.io/authorize/`);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 0 });

			expect(res2.status).to.equal(302);
			expect(res2.headers['location']).to.include(`error=access_denied`);
			expect(res2.headers['location']).to.include(`state=someRandomState`);

			const res3 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user1Account.id });

			expect(res3.status).to.equal(400);
		});

		it('should fail authorization with missing response_type', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				response_type: '',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes('error=invalid_request');
		});

		it('should fail authorization with invalid client_id', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				client_id: 'invalid-client-id',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client is invalid');
		});

		it('should drop all authorization query parameter values when duplicates are present', async () => {
			const res1 = await defaultAuthorizationRequest(client1, {}, {
				state: [ 'someRandomState', 'otherRandomState' ],
			});

			expect(res1.status).to.equal(302);
			expect(res1.headers['location']).to.include(`https://dash.globalping.io/authorize/`);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user1Account.id });

			expect(res2.status).to.equal(302);
			expect(res2.headers['location']).to.include(`code=`);
			expect(res2.headers['location']).not.to.include(`state=`);
		});

		it('should fail authorization with mismatched redirect_uri', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				redirect_uri: 'https://wrongurl.com/callback',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('redirect_uri');
		});

		it('should require redirect_uri for clients with multiple redirect URLs', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				redirect_uri: undefined,
			});

			expect(res.status).to.equal(400);

			expect(res.body).to.deep.equal({
				error: 'invalid_request',
				error_description: 'Missing parameter: `redirect_uri`',
			});
		});

		it('should use the registered redirect URL when a client has only one', async () => {
			const res = await defaultAuthorizationRequest(client2, {}, {
				redirect_uri: undefined,
			});

			expect(res.status).to.equal(302);
			expect(res.headers['location']).to.include(`https://dash.globalping.io/authorize/`);
		});

		it('should fail authorization with missing scope', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				scope: '',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes('error=invalid_scope');
			expect(res.headers).to.have.property('location').that.includes(`state=someRandomState`);
		});

		it('should fail authorization with unsupported response_type', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				response_type: 'unsupported',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes('error=unsupported_response_type');
			expect(res.headers).to.have.property('location').that.includes(`state=someRandomState`);
		});

		it('should fail authorization when PKCE is not provided for public clients', async () => {
			const res = await defaultAuthorizationRequest(client1, {}, {
				code_challenge: '',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes('error=invalid_request');
			expect(res.headers).to.have.property('location').that.includes('error_description=Missing');
			expect(res.headers).to.have.property('location').that.includes(`state=someRandomState`);
		});

		it('should fail authorization when PKCE is not provided for private clients', async () => {
			const res = await defaultAuthorizationRequest(client2, {}, {
				code_challenge: '',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes('error=invalid_request');
			expect(res.headers).to.have.property('location').that.includes('error_description=Missing');
			expect(res.headers).to.have.property('location').that.includes(`state=someRandomState`);
		});

		it('should retry a cross-site authorization on the same site before starting GitHub login', async () => {
			const res = await defaultAuthorizationRequest(client1, { 'cookie': '', 'Sec-Fetch-Site': 'cross-site' }, { state: 'a+b&c' });
			expect(res.status).to.equal(302);

			const redirect = new URL(res.headers['location']!);
			expect(redirect.origin + redirect.pathname).to.equal('https://dash-directus.globalping.io/redirect');
			const retry = new URL(redirect.searchParams.get('url')!);
			expect(retry.href).to.equal(`https://auth.globalping.io${authorizationEndpoint}${new URL(res.request.url).search}`);

			const path = retry.pathname + retry.search;
			const signedIn = await requestAgent.get(path).set('Sec-Fetch-Site', 'same-site').set('Cookie', `dash_session_token=${user1Cookie}`);
			expect(signedIn.headers['location']).to.include('https://dash.globalping.io/authorize/');

			const signedOut = await requestAgent.get(path).set('Sec-Fetch-Site', 'same-site');
			const login = new URL(signedOut.headers['location']!);
			expect(login.origin + login.pathname).to.equal('https://dash-directus.globalping.io/auth/login/github');
			expect(login.searchParams.get('redirect')).to.equal(redirect.pathname + redirect.search);
		});

		it('should redirect to the login page if the user does not have a valid session', async () => {
			const res = await defaultAuthorizationRequest(client1, {
				cookie: '',
			});

			expect(res.status).to.equal(302);
			expect(res.headers).to.have.property('location').that.includes(`https://dash-directus.globalping.io/auth/login`);
		});
	});

	describe('Accounts', () => {
		const getApproval = () => sql('gp_apps_approvals').where({ app: client2.id }).first<{ user_created: string; account_id: string; scopes: string }>();
		const getTokenAccounts = (accessToken: string) => {
			const hash = createHash('sha256').update(base32.decode(accessToken.toUpperCase())).digest('base64');

			return sql('gp_tokens')
				.where({ value: hash })
				.orWhereIn('id', sql('gp_tokens').where({ value: hash }).select('parent'))
				.select<{ account_id: string | null }[]>('account_id');
		};

		afterEach(async () => {
			await sql('gp_org_members').insert(orgMembers).onConflict('id').ignore();
		});

		it('should approve the app and issue its tokens for the personal account', async () => {
			const res = await defaultTokenRequest(client2);
			expect(res.status).to.equal(200);

			const approval = await getApproval();
			expect(approval.user_created).to.equal(user1.id);
			expect(approval.account_id).to.equal(user1Account.id);

			const tokens = await getTokenAccounts(res.body.access_token as string);
			expect(tokens).to.have.lengthOf(2);
			tokens.forEach(token => expect(token.account_id).to.equal(user1Account.id));
		});

		it('should always ask for approval when the user has an org to pick', async () => {
			const user3Cookie = await new jose.SignJWT({ id: user3.id, app_access: 1, user_account_id: user3Account.id })
				.setProtectedHeader({ alg: 'HS256' })
				.setIssuedAt()
				.setExpirationTime('1h')
				.sign(Buffer.from(sessionSecret));

			const authorize = () => requestAgent
				.get(authorizationEndpoint)
				.set('Cookie', `dash_session_token=${user3Cookie}`)
				.query({
					client_id: client2.id,
					redirect_uri: JSON.parse(client2.redirect_urls)[0],
					response_type: 'code',
					scope: 'measurements',
					state: 'someRandomState',
					code_challenge: codeChallenge,
					code_challenge_method: 'S256',
				});

			const res1 = await authorize();
			expect(res1.headers['location']).to.include('https://dash.globalping.io/authorize/');

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user3Cookie}`)
				.send({ approved: 1, accountId: user3Account.id });

			expect(res2.status).to.equal(302);
			expect((await getApproval()).account_id).to.equal(user3Account.id);

			// The approval is stored, but the account is picked on the screen, so the screen is shown again.
			const res3 = await authorize();
			expect(res3.headers['location']).to.include('https://dash.globalping.io/authorize/');
		});

		it('should skip the approval screen only for the personal account of the user', async () => {
			const approve = async (accountId: string) => {
				const res1 = await defaultAuthorizationRequest(client2);

				const res2 = await requestAgent
					.post(getApprovalUrl(res1.headers['location']!))
					.set('Cookie', `dash_session_token=${user1Cookie}`)
					.send({ approved: 1, accountId });

				expect(res2.status).to.equal(302);
			};

			await approve(orgAccount.id);

			// `user_account_id` is always the personal account, so the approval given for the org does not skip the screen.
			const res1 = await defaultAuthorizationRequest(client2);
			expect(res1.headers['location']).to.include('https://dash.globalping.io/authorize/');

			await approve(user1Account.id);

			const res2 = await defaultAuthorizationRequest(client2);
			expect(res2.headers['location']).to.include('https://example.com/two/callback');
		});

		it('should reject an approval without an account', async () => {
			const res1 = await defaultAuthorizationRequest(client2);
			expect(res1.status).to.equal(302);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1 });

			expect(res2.status).to.equal(400);
			expect(await getApproval()).to.equal(undefined);
		});

		it('should approve the app for an org the user is a member of', async () => {
			const res = await defaultTokenRequest(client2, {}, {}, { accountId: orgAccount.id });
			expect(res.status).to.equal(200);

			const approval = await getApproval();
			expect(approval.user_created).to.equal(user1.id);
			expect(approval.account_id).to.equal(orgAccount.id);

			const tokens = await getTokenAccounts(res.body.access_token as string);
			expect(tokens).to.have.lengthOf(2);
			tokens.forEach(token => expect(token.account_id).to.equal(orgAccount.id));
		});

		it('should keep the account of the refreshed token', async () => {
			const res1 = await defaultTokenRequest(client2, {}, {}, { accountId: orgAccount.id });
			expect(res1.status).to.equal(200);

			const res2 = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client2.id,
					client_secret: secrets.get(client2),
					grant_type: 'refresh_token',
					refresh_token: res1.body.refresh_token as string,
				});

			expect(res2.status).to.equal(200);

			const tokens = await getTokenAccounts(res2.body.access_token as string);
			expect(tokens).to.have.lengthOf(2);
			tokens.forEach(token => expect(token.account_id).to.equal(orgAccount.id));
		});

		it('should not issue tokens for an org the user has left since the approval', async () => {
			const authorizationCode = await getAuthorizationCode(client2, { accountId: orgAccount.id });
			const orgTokens = () => sql('gp_tokens').where({ user_created: user1.id, account_id: orgAccount.id });
			const tokensBefore = (await orgTokens()).length;
			await sql('gp_org_members').where({ id: orgMembers[0]!.id }).del();

			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client2.id,
					client_secret: secrets.get(client2),
					code: authorizationCode,
					redirect_uri: JSON.parse(client2.redirect_urls)[0],
					grant_type: 'authorization_code',
					code_verifier: codeVerifier,
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_grant');
			expect(await orgTokens()).to.have.lengthOf(tokensBefore);
		});

		it('should reject an approval for an account of another user', async () => {
			const res1 = await defaultAuthorizationRequest(client2);
			expect(res1.status).to.equal(302);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user2Account.id });

			expect(res2.status).to.equal(403);
			expect(await getApproval()).to.equal(undefined);
		});

		it('should not carry the scopes approved for one account over to another', async () => {
			const res1 = await defaultAuthorizationRequest(client2, {}, { scope: 'probes' });

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user1Account.id });

			expect(res2.status).to.equal(302);
			expect(JSON.parse((await getApproval()).scopes)).to.deep.equal([ 'probes' ]);

			const res3 = await defaultAuthorizationRequest(client2, {}, { scope: 'measurements' });

			const res4 = await requestAgent
				.post(getApprovalUrl(res3.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: orgAccount.id });

			expect(res4.status).to.equal(302);

			const approvals = await sql('gp_apps_approvals').where({ app: client2.id }).select('account_id', 'scopes');
			const forOrg = approvals.find(approval => approval.account_id === orgAccount.id);
			const forPersonal = approvals.find(approval => approval.account_id === user1Account.id);

			// The org was only ever asked about `measurements`; `probes` belongs to the personal account alone.
			expect(JSON.parse(forOrg!.scopes)).to.deep.equal([ 'measurements' ]);
			expect(JSON.parse(forPersonal!.scopes)).to.deep.equal([ 'probes' ]);
		});

		it('should add newly approved scopes to the ones the account already has', async () => {
			const approve = async (scope: string) => {
				const res1 = await defaultAuthorizationRequest(client2, {}, { scope });

				const res2 = await requestAgent
					.post(getApprovalUrl(res1.headers['location']!))
					.set('Cookie', `dash_session_token=${user1Cookie}`)
					.send({ approved: 1, accountId: orgAccount.id });

				expect(res2.status).to.equal(302);
			};

			await approve('probes');
			const first = await sql('gp_apps_approvals').where({ app: client2.id, account_id: orgAccount.id }).first<{ id: string; scopes: string }>('id', 'scopes');

			await approve('measurements');
			const second = await sql('gp_apps_approvals').where({ app: client2.id, account_id: orgAccount.id }).first<{ id: string; scopes: string }>('id', 'scopes');

			expect(JSON.parse(second.scopes)).to.have.members([ 'probes', 'measurements' ]);
			expect(second.id).to.equal(first.id);
		});

		it('should not touch a pending code of another user', async () => {
			const res1 = await defaultAuthorizationRequest(client2);
			expect(res1.status).to.equal(302);

			const user2Cookie = await new jose.SignJWT({ id: user2.id, app_access: 1, user_account_id: user2Account.id })
				.setProtectedHeader({ alg: 'HS256' })
				.setIssuedAt()
				.setExpirationTime('1h')
				.sign(Buffer.from(sessionSecret));

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user2Cookie}`)
				.send({ approved: 1, accountId: user2Account.id });

			expect(res2.status).to.equal(400);
			expect(await getApproval()).to.equal(undefined);

			// The code is untouched, so the user who started the flow still completes it.
			const res3 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: user1Account.id });

			expect(res3.status).to.equal(302);
			expect(res3.headers['location']).to.include('code=');
			expect((await getApproval()).account_id).to.equal(user1Account.id);
		});

		it('should reject an approval for an account that does not exist', async () => {
			const res1 = await defaultAuthorizationRequest(client2);
			expect(res1.status).to.equal(302);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user1Cookie}`)
				.send({ approved: 1, accountId: 'no-such-account' });

			expect(res2.status).to.equal(403);
			expect(await getApproval()).to.equal(undefined);
		});

		it('should reject an approval for an org where the user is only a viewer', async () => {
			const user2Cookie = await new jose.SignJWT({ id: user2.id, app_access: 1, user_account_id: user2Account.id })
				.setProtectedHeader({ alg: 'HS256' })
				.setIssuedAt()
				.setExpirationTime('1h')
				.sign(Buffer.from(sessionSecret));

			const res1 = await requestAgent
				.get(authorizationEndpoint)
				.set('Cookie', `dash_session_token=${user2Cookie}`)
				.query({
					client_id: client2.id,
					redirect_uri: JSON.parse(client2.redirect_urls)[0],
					response_type: 'code',
					scope: 'measurements',
					state: 'someRandomState',
					code_challenge: codeChallenge,
					code_challenge_method: 'S256',
				});

			expect(res1.status).to.equal(302);

			const res2 = await requestAgent
				.post(getApprovalUrl(res1.headers['location']!))
				.set('Cookie', `dash_session_token=${user2Cookie}`)
				.send({ approved: 1, accountId: orgAccount.id });

			expect(res2.status).to.equal(403);
			expect(await getApproval()).to.equal(undefined);
		});
	});

	describe('Token Endpoint', () => {
		it('should successfully exchange authorization code for access token', async () => {
			const res = await defaultTokenRequest(client1);

			expect(res.status).to.equal(200);
			expect(res.body).to.have.property('access_token');
			expect(res.body).to.have.property('refresh_token');
			expect(res.body).to.have.property('expires_in');
			expect(res.body).to.have.property('token_type', 'Bearer');
			expect(res.body).to.have.property('scope', 'measurements');
		});

		it('should fail with invalid client_secret if the client has one', async () => {
			const res1 = await defaultTokenRequest(client2, {}, {
				client_secret: 'invalidSecretValue',
			});

			expect(res1.status).to.equal(400);
			expect(res1.body).to.have.property('error', 'invalid_client');
			expect(res1.body).to.have.property('error_description').that.includes('client credentials are invalid');
		});

		it('should fail with wrong client_secret if the client has one', async () => {
			const res = await defaultTokenRequest(client2, {}, {
				client_secret: 'wrongSecretValue23456723456723456723456723456723',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client credentials are invalid');
		});

		it('should fail with missing client_secret if the client has one', async () => {
			const res = await defaultTokenRequest(client2, {}, {
				client_secret: undefined,
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client credentials are invalid');
		});

		it('should pass with valid client secret', async () => {
			const res = await defaultTokenRequest(client2, {}, {
				client_secret: secrets.get(client2),
			});

			expect(res.status).to.equal(200);
			expect(res.body).to.have.property('access_token');
		});

		it('should fail with unsupported grant_type', async () => {
			const res = await defaultTokenRequest(client2, {}, {
				grant_type: 'globalping_client_credentials',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'unauthorized_client');
			expect(res.body).to.have.property('error_description').that.includes('grant_type');
		});


		it('should fail with invalid authorization code', async () => {
			const res = await defaultTokenRequest(client1, {}, {
				code: 'invalid_code',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_grant');
			expect(res.body).to.have.property('error_description').that.includes('authorization code is invalid');
		});

		it('should fail with invalid client_id', async () => {
			const res = await defaultTokenRequest(client1, {}, {
				client_id: 'invalid_client_id',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client is invalid');
		});

		it('should fail with invalid redirect_uri', async () => {
			const res = await defaultTokenRequest(client1, {}, {
				redirect_uri: 'https://wrongurl.com/callback',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_request');
			expect(res.body).to.have.property('error_description').that.includes('redirect_uri');
		});

		it('should fail with missing code_verifier for public clients', async () => {
			const res = await defaultTokenRequest(client1, {}, {
				code_verifier: '',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('cannot retrieve client credentials');
		});

		it('should fail with missing code_verifier for private clients', async () => {
			const res = await defaultTokenRequest(client2, {}, {
				code_verifier: '',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_grant');
			expect(res.body).to.have.property('error_description').that.includes('code_verifier');
		});
	});

	describe('Refresh Token Grant', () => {
		it('should successfully exchange authorization_code`s refresh token for new access token', async () => {
			// Get the initial token response to retrieve the refresh token
			const initialTokenResponse = await defaultTokenRequest(client1);
			expect(initialTokenResponse.status).to.equal(200);
			const refreshToken = initialTokenResponse.body.refresh_token;

			// Use the refresh token to get a new access token
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: secrets.get(client1),
					refresh_token: refreshToken,
					grant_type: 'refresh_token',
				});

			expect(res.status).to.equal(200);
			expect(res.body).to.have.property('access_token');
			expect(res.body).to.have.property('refresh_token');
			expect(res.body).to.have.property('expires_in');
			expect(res.body).to.have.property('token_type', 'Bearer');
			expect(res.body).to.have.property('scope', 'measurements');
		});

		it('should successfully exchange globalping_client_credentials`s refresh token for new access token', async () => {
			// Get the initial token response to retrieve the refresh token
			const initialTokenResponse = await gpClientCredentialsTokenRequest(client3);
			expect(initialTokenResponse.status).to.equal(200);
			const refreshToken = initialTokenResponse.body.refresh_token;

			// Use the refresh token to get a new access token
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client3.id,
					client_secret: secrets.get(client3),
					refresh_token: refreshToken,
					grant_type: 'refresh_token',
				});

			expect(res.status).to.equal(200);
			expect(res.body).to.have.property('access_token');
			expect(res.body).to.have.property('refresh_token');
			expect(res.body).to.have.property('expires_in');
			expect(res.body).to.have.property('token_type', 'Bearer');
			expect(res.body).to.have.property('scope', 'measurements');
		});

		it('should fail with invalid refresh token', async () => {
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: secrets.get(client1),
					refresh_token: 'invalid_refresh_token',
					grant_type: 'refresh_token',
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_grant');
			expect(res.body).to.have.property('error_description').that.includes('refresh token is invalid');
		});

		it('should fail with expired refresh token', async () => {
			// Obtain a valid refresh token first
			const initialTokenResponse = await defaultTokenRequest(client1);
			expect(initialTokenResponse.status).to.equal(200);
			const refreshToken = initialTokenResponse.body.refresh_token;

			const yesterday = new Date();
			yesterday.setDate(yesterday.getDate() - 1);

			await sql('gp_tokens')
				.where({
					value: createHash('sha256').update(base32.decode(refreshToken.toUpperCase())).digest('base64'),
				})
				.update({ expire: yesterday });

			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: secrets.get(client1),
					refresh_token: refreshToken,
					grant_type: 'refresh_token',
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_grant');
			expect(res.body).to.have.property('error_description').that.includes('refresh token has expired');
		});

		it('should fail with missing refresh token', async () => {
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: secrets.get(client1),
					grant_type: 'refresh_token',
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_request');
			expect(res.body).to.have.property('error_description').that.includes('refresh_token');
		});
	});

	describe('GP Client Credentials Grant', () => {
		it('should successfully authorize the client and return access token', async () => {
			const res = await gpClientCredentialsTokenRequest(client3);

			expect(res.status).to.equal(200);
			expect(res.body).to.have.property('access_token');
			expect(res.body).to.have.property('refresh_token');
			expect(res.body).to.have.property('expires_in');
			expect(res.body).to.have.property('token_type', 'Bearer');
			expect(res.body).to.have.property('scope', 'measurements');
		});

		it('should fail with wrong client_secret', async () => {
			const res = await gpClientCredentialsTokenRequest(client3, {}, {
				client_secret: 'wrongSecretValue23456723456723456723456723456723',
			});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client credentials are invalid');
		});

		it('should fail with missing client_secret', async () => {
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client3.id,
					grant_type: 'globalping_client_credentials',
					scope: 'measurements',
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('cannot retrieve client credentials');
		});

		it('should fail if globalping_client_credentials grant type is not specified for the client', async () => {
			const res = await gpClientCredentialsTokenRequest(client2);

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'unauthorized_client');
			expect(res.body).to.have.property('error_description').that.includes('`grant_type` is invalid');
		});

		it('should fail for client without secret', async () => {
			const res = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: 'randomSecretValue2345672345672345672345672345672',
					grant_type: 'globalping_client_credentials',
					scope: 'measurements',
				});

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_client');
			expect(res.body).to.have.property('error_description').that.includes('client should have secret');
		});
	});

	describe('Token Revocation', () => {
		const getTokenFromDB = (token: string) => {
			return sql('gp_tokens').where({ value: createHash('sha256').update(base32.decode(token.toUpperCase())).digest('base64') }).first();
		};

		const revokeToken = async (token: string | undefined, client: typeof clients[number]) => {
			return requestAgent
				.post(revocationEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					token,
					client_id: client.id,
					client_secret: secrets.get(client),
				});
		};

		it('should successfully revoke an access token', async () => {
			// Obtain a valid access token
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);

			const accessToken = tokenResponse.body.access_token;
			expect(await getTokenFromDB(accessToken)).to.be.an('object');

			// Revoke the access token
			const revokeResponse = await revokeToken(accessToken, client1);
			expect(revokeResponse.status).to.equal(200);

			expect(await getTokenFromDB(accessToken)).to.be.undefined;
		});

		it('should successfully revoke a refresh token and its associated access token', async () => {
			// Obtain a valid refresh token
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);

			const refreshToken = tokenResponse.body.refresh_token;
			expect(await getTokenFromDB(refreshToken)).to.be.an('object');

			// Revoke the refresh token
			const revokeResponse = await revokeToken(refreshToken, client1);
			expect(revokeResponse.status).to.equal(200);

			expect(await getTokenFromDB(refreshToken)).to.be.undefined;
			expect(await getTokenFromDB(tokenResponse.body.access_token)).to.be.undefined;
		});

		it('should successfully revoke a non-existing token', async () => {
			const revokeResponse = await revokeToken('invalid_token', client1);
			expect(revokeResponse.status).to.equal(200);
		});

		it('should successfully revoke an already revoked token', async () => {
			// Obtain and revoke a token
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const accessToken = tokenResponse.body.access_token;

			// Revoke the token
			const revokeResponse1 = await revokeToken(accessToken, client1);
			expect(revokeResponse1.status).to.equal(200);

			// Revoke the token again
			const revokeResponse2 = await revokeToken(accessToken, client1);
			expect(revokeResponse2.status).to.equal(200);
		});

		it('should fail revocation with a missing token', async () => {
			const res = await revokeToken(undefined, client1);

			expect(res.status).to.equal(400);
			expect(res.body).to.have.property('error', 'invalid_request');
			expect(res.body).to.have.property('error_description').that.includes('`token` is required');
		});
	});

	describe('Token Introspection', () => {
		const introspectToken = async (token: string | undefined, client: typeof clients[number]) => {
			return requestAgent
				.post(introspectionEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					token,
					client_id: client.id,
					client_secret: secrets.get(client),
				});
		};

		it('should successfully introspect a valid access token', async () => {
			// Obtain a valid access token
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const accessToken = tokenResponse.body.access_token;

			// Introspect the access token
			const introspectResponse = await introspectToken(accessToken, client1);
			expect(introspectResponse.status).to.equal(200);

			// Validate the introspection response
			expect(introspectResponse.body).to.have.property('active', true);
			expect(introspectResponse.body).to.have.property('scope', 'measurements');
			expect(introspectResponse.body).to.have.property('client_id', client1.id);
			expect(introspectResponse.body).to.have.property('username', user1.github_username);
		});

		it('should successfully introspect a valid refresh token', async () => {
			// Obtain a valid refresh token
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const refreshToken = tokenResponse.body.refresh_token;

			// Introspect the refresh token
			const introspectResponse = await introspectToken(refreshToken, client1);
			expect(introspectResponse.status).to.equal(200);

			// Validate the introspection response
			expect(introspectResponse.body).to.have.property('active', true);
			expect(introspectResponse.body).to.have.property('scope', 'measurements');
			expect(introspectResponse.body).to.have.property('client_id', client1.id);
			expect(introspectResponse.body).to.have.property('username').that.is.a('string');
		});

		it('should name the organization a token acts for', async () => {
			const res = await defaultTokenRequest(client2, {}, {}, { accountId: orgAccount.id });
			expect(res.status).to.equal(200);

			const introspectResponse = await introspectToken(res.body.access_token as string, client2);

			expect(introspectResponse.status).to.equal(200);
			expect(introspectResponse.body).to.have.property('username', user1.github_username);
			expect(introspectResponse.body).to.have.property('organization', org1.name);
		});

		it('should report no organization for a token of a personal account', async () => {
			const res = await defaultTokenRequest(client2);
			expect(res.status).to.equal(200);

			const introspectResponse = await introspectToken(res.body.access_token as string, client2);

			expect(introspectResponse.status).to.equal(200);
			expect(introspectResponse.body).to.have.property('username', user1.github_username);
			expect(introspectResponse.body).to.not.have.property('organization');
		});

		it('should return inactive for an expired token', async () => {
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const accessToken = tokenResponse.body.access_token;

			await sql('gp_tokens')
				.where({ value: createHash('sha256').update(base32.decode(accessToken.toUpperCase())).digest('base64') })
				.update({ expire: new Date(Date.now() - 24 * 60 * 60 * 1000) });

			const introspectResponse = await introspectToken(accessToken, client1);

			expect(introspectResponse.status).to.equal(200);
			expect(introspectResponse.body).to.deep.equal({ active: false });
		});

		it('should return active for a token that expires today or never', async () => {
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const accessToken = tokenResponse.body.access_token;
			const where = { value: createHash('sha256').update(base32.decode(accessToken.toUpperCase())).digest('base64') };

			await sql('gp_tokens').where(where).update({ expire: new Date() });
			const todayResponse = await introspectToken(accessToken, client1);
			expect(todayResponse.body).to.have.property('active', true);

			await sql('gp_tokens').where(where).update({ expire: null });
			const neverResponse = await introspectToken(accessToken, client1);
			expect(neverResponse.body).to.have.property('active', true);
		});

		it('should report a redeemable refresh token as active through its expiration date', async () => {
			const tokenResponse = await defaultTokenRequest(client1);
			expect(tokenResponse.status).to.equal(200);
			const refreshToken = tokenResponse.body.refresh_token as string;
			await sql('gp_tokens')
				.where({ value: createHash('sha256').update(base32.decode(refreshToken.toUpperCase())).digest('base64') })
				.update({ expire: new Date() });

			const introspectResponse = await introspectToken(refreshToken, client1);
			const refreshResponse = await requestAgent
				.post(tokenEndpoint)
				.set('Content-Type', 'application/x-www-form-urlencoded')
				.send({
					client_id: client1.id,
					client_secret: secrets.get(client1),
					refresh_token: refreshToken,
					grant_type: 'refresh_token',
				});

			expect(refreshResponse.status).to.equal(200);
			expect(introspectResponse.status).to.equal(200);
			expect(introspectResponse.body).to.have.property('active', true);
		});

		it('should return inactive for an invalid token', async () => {
			const introspectResponse = await introspectToken('invalid_token', client1);

			expect(introspectResponse.status).to.equal(200);
			expect(introspectResponse.body).to.have.property('active', false);
		});

		it('should fail introspection with missing token', async () => {
			const introspectResponse = await introspectToken(undefined, client1);

			expect(introspectResponse.status).to.equal(400);
			expect(introspectResponse.body).to.have.property('error', 'invalid_request');
			expect(introspectResponse.body).to.have.property('error_description').that.includes('`token` is required');
		});
	});
});
