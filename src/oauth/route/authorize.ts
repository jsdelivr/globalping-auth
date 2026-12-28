import { Response as OAuthResponse } from '@node-oauth/oauth2-server';
import { oAuthServer } from '../server.js';
import { ExtendedContext } from '../../types.js';
import { OAuthRouteOptions } from '../types.js';
import { createOAuthRequest } from '../request.js';

type StateObject = { state?: string } | undefined;

const handle = (options: OAuthRouteOptions) => {
	return async (ctx: ExtendedContext): Promise<void> => {
		if (!ctx.state.user || ctx.state.user.authMode !== 'cookie') {
			const redirect = `/redirect?url=${encodeURIComponent(`${options.serverHost}${ctx.url}`)}`;

			// The Directus page starts a same-site navigation so the browser can send the SameSite=Strict session cookie.
			if (ctx.method === 'GET' && ctx.get('Sec-Fetch-Site') === 'cross-site') {
				return ctx.redirect(`${options.directusHost}${redirect}`);
			}

			return ctx.redirect(`${options.directusHost}/auth/login/github?redirect=${encodeURIComponent(redirect)}`);
		}

		const user = ctx.state.user;
		const request = createOAuthRequest(ctx);
		const response = new OAuthResponse(ctx.response);
		const state = (request.body as StateObject)?.state || (request.query as StateObject)?.state;

		await oAuthServer.handle(ctx, response, () => {
			return oAuthServer.authorize(request, response, {
				authenticateHandler: {
					async handle () {
						return {
							id: user.id,
							$state: state || null,
							accountId: user.userAccountId ?? null,
						};
					},
				},
			});
		});
	};
};

export const authorizeGet = handle;
export const authorizePost = handle;
