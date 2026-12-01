import config from 'config';

import {
	InvalidRequestError,
	OAuthError,
	UnauthorizedRequestError,
	AuthorizationCode,
	AuthorizeOptions,
	default as OAuthServer,
	Request as OAuthRequest,
	Response as OAuthResponse,
	ServerOptions,
} from '@node-oauth/oauth2-server';

import { getRedisClient } from '../lib/redis/client.js';
import { client } from '../lib/sql/client.js';
import OAuthModel from './model.js';

import { Context } from 'koa';
import {
	IntrospectionRequest,
	OAuthRouteOptions,
	PublicAuthorizationCodeDetails,
	RevocationRequest,
} from './types.js';
import GPClientCredentials from './gp-client-credentials.js';

const serverHost = config.get<string>('server.host');
const dashHost = config.get<string>('server.dashHost');
const docsHost = config.get<string>('server.docsHost');
const directusHost = config.get<string>('server.directusHost');

type AuthorizationRequestParameters = {
	client_id?: string;
	redirect_uri?: string;
};

class ExtendedOAuthServer extends OAuthServer {
	model: OAuthModel;
	private readonly routeOptions: ServerOptions & OAuthRouteOptions;

	constructor (options: ServerOptions & OAuthRouteOptions) {
		super(options);
		this.model = options.model as OAuthModel;
		this.routeOptions = options;
	}

	override async authorize (request: OAuthRequest, response: OAuthResponse, options?: AuthorizeOptions): Promise<AuthorizationCode> {
		const body = request.body as AuthorizationRequestParameters;
		const query = request.query as AuthorizationRequestParameters | undefined;
		const redirectUri = body.redirect_uri || query?.redirect_uri;

		if (!redirectUri) {
			const clientId = body.client_id || query?.client_id;

			if (clientId) {
				const oauthClient = await this.model.getClient(clientId, null);

				if (Array.isArray(oauthClient.redirectUris) && oauthClient.redirectUris.length > 1) {
					throw new InvalidRequestError('Missing parameter: `redirect_uri`');
				}
			}
		}

		const code = await super.authorize(request, response, options);

		// Interactive approval is required.
		if (code['publicCodeId']) {
			response.redirect(`${this.routeOptions.dashHost}/authorize/${code['publicCodeId']}`);
		}

		return code;
	}

	async getApprovalDetails (publicCodeId: string | undefined, response: OAuthResponse): Promise<PublicAuthorizationCodeDetails> {
		if (!publicCodeId) {
			throw new InvalidRequestError('Missing parameter: `publicCodeId`');
		}

		const code = await this.model.getAuthorizationCodeForApproval(publicCodeId);

		if (!code) {
			throw new InvalidRequestError('Invalid parameter: `publicCodeId`');
		}

		response.body = code;
		return code;
	}

	async submitApproval (publicCodeId: string | undefined, approved: boolean, user: { id: string }, response: OAuthResponse, accountId?: string) {
		if (!publicCodeId) {
			throw new InvalidRequestError('Missing parameter: `publicCodeId`');
		}

		const code = await this.model.approveAuthorizationCode(publicCodeId, approved, user.id, accountId);

		if (!code) {
			throw new InvalidRequestError('Invalid parameter: `publicCodeId`');
		}

		if (!approved) {
			const url = new URL(code.redirectUri);
			url.search = '';
			url.searchParams.set('error', 'access_denied');
			url.searchParams.set('error_description', 'The user has denied access for your application.');
			code.user.$state && url.searchParams.set('state', code.user.$state);

			return response.redirect(url.href);
		}

		const url = new URL(code.redirectUri);
		url.searchParams.set('code', code.authorizationCode);
		code.user.$state && url.searchParams.set('state', code.user.$state);

		response.redirect(url.href);
	}

	// https://datatracker.ietf.org/doc/html/rfc7662
	async introspect (request: OAuthRequest, response: OAuthResponse) {
		const { token: tokenValue } = request.body as IntrospectionRequest;
		const token = await this.model.getAnyToken(tokenValue);
		const today = new Date();
		today.setHours(0, 0, 0, 0);

		if (!token || (token.expire && token.expire < today)) {
			response.body = {
				active: false,
			};

			return;
		}

		const { username, organization } = await this.model.getTokenOwner(token.id);

		response.body = {
			active: true,
			scope: token.scopes.join(' '),
			...token.app_id ? { client_id: token.app_id } : {},
			...username ? { username } : {},
			...organization ? { organization } : {},
		};
	}

	// https://datatracker.ietf.org/doc/html/rfc7009
	async revoke (request: OAuthRequest) {
		const { token } = request.body as RevocationRequest;
		await this.model.revokeAnyToken(token);
	}

	async handle (ctx: Context, response: OAuthResponse, handler: () => Promise<unknown>) {
		try {
			await handler();
			this.handleResponse(ctx, response);
		} catch (e) {
			this.handleError(ctx, e, response);
		}
	}

	private handleResponse (ctx: Context, response: OAuthResponse) {
		const status = response.status || 500;
		const headers = response.headers || {};

		ctx.set(headers);

		if (status === 302 && headers['location']) {
			ctx.redirect(headers['location']);
		} else {
			ctx.status = status;
			ctx.body = response.body;
		}
	}

	private handleError (ctx: Context, error: unknown, response?: OAuthResponse) {
		if (!(error instanceof OAuthError) || error.code >= 500) {
			throw error;
		}

		ctx.set(response?.headers || {});
		ctx.status = error.code;

		if (error instanceof UnauthorizedRequestError) {
			return;
		}

		if (response?.headers?.['location']) {
			return ctx.redirect(response.headers['location']);
		}

		ctx.body = {
			error: error.name,
			error_description: error.message,
		};
	}
}

export const oAuthModel = new OAuthModel(getRedisClient(), client);

export const oAuthServerOptions = {
	model: oAuthModel,
	allowEmptyState: true, // We require PKCE for all clients so using state is not necessary.
	dashHost,
	docsHost,
	serverHost,
	directusHost,
	extendedGrantTypes: {
		globalping_client_credentials: GPClientCredentials,
	},
};

export const oAuthServer = new ExtendedOAuthServer(oAuthServerOptions);
