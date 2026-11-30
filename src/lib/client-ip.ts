import type { IncomingMessage } from 'node:http';
import { isIP, isIPv6, SocketAddress } from 'node:net';
import config from 'config';
import proxyaddr from 'proxy-addr';

const cloudflareSharedSecret = config.get<string>('server.cloudflareSharedSecret');
const trustProxy = proxyaddr.compile([
	...config.get<string[]>('server.trustedProxies'),
	'loopback',
	'linklocal',
]);

const getSingleHeader = (values: string[] | undefined) => values?.length === 1 ? values[0] : undefined;

const normalizeIp = (ip: string) => {
	if (!isIPv6(ip)) {
		return ip;
	}

	// Forwarded headers can spell IPv4-mapped IPv6 addresses in hexadecimal.
	// Strip the zone first to avoid truncating long addresses in Node's parser.
	const { address } = new SocketAddress({ address: ip.replace(/%.*/, ''), family: 'ipv6' });
	return /^::ffff:(\d+(?:\.\d+){3})$/.exec(address)?.[1] ?? ip;
};

export const getIpFromRequest = (req: IncomingMessage) => {
	if (cloudflareSharedSecret) {
		const headers = req.headersDistinct;

		if (getSingleHeader(headers['cloudflare-shared-secret']) === cloudflareSharedSecret) {
			const ip = getSingleHeader(headers['cf-connecting-ip']);

			if (ip && isIP(ip)) {
				return normalizeIp(ip);
			}
		}
	}

	const ip = proxyaddr(req, (address, index) => isIP(address) !== 0 && trustProxy(address, index));
	return normalizeIp(ip && isIP(ip) ? ip : req.socket.remoteAddress ?? '');
};
