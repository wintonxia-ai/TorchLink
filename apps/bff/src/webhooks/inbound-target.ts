import { Resolver } from 'node:dns/promises';
import { Agent, request } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { connect } from 'node:tls';
import { buildPinnedRequestOptions, isBlockedIpAddress } from './inbound-mail-notifier';

function ranges(entries: string[]) {
  const list = new BlockList();
  for (const entry of entries) {
    const [ip, bits] = entry.split('/');
    list.addSubnet(ip, Number(bits), isIP(ip) === 6 ? 'ipv6' : 'ipv4');
  }
  return list;
}

const tailscale = ranges(['100.64.0.0/10']);
const sandbox = ranges(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']);
const globalV6 = ranges(['2000::/3']);
const special = ranges([
  '168.63.129.16/32',
  '192.31.196.0/24', '192.52.193.0/24', '192.88.99.0/24', '192.175.48.0/24',
  '2001::/23', '2001:db8::/32', '2002::/16', '2620:4f:8000::/48', '3ffe::/16', '3fff::/20',
]);

function publicIp(ip: string) {
  const v6 = isIP(ip) === 6;
  return !isBlockedIpAddress(ip) && (!v6 || globalV6.check(ip, 'ipv6')) &&
    !special.check(ip, v6 ? 'ipv6' : 'ipv4');
}

function exception(host: string, path: string) {
  let pinned: string | undefined;
  for (const mode of ['SANDBOX', 'TAILSCALE']) {
    const flag = `BFF_W25_${mode}`;
    const list = JSON.parse(process.env[`${flag}_ALLOW`] ?? '[]');
    if (!Array.isArray(list)) throw 'policy';
    for (const { host: name, port, ip, prefix } of list) {
      if (typeof name !== 'string' || !validHost(name) || port !== 443 || isIP(ip) !== 4 ||
          typeof prefix !== 'string' || !/^\/[\w~-]+(?:\/[\w~-]+)*$/.test(prefix)) throw 'policy';
      if (name !== host) continue;
      if (ip === '100.100.100.200' || ip === '100.100.100.100') throw 'policy';
      const local = mode === 'SANDBOX';
      if (process.env[flag] !== '1' || (local && process.env.NODE_ENV === 'production') ||
          !(local ? sandbox : tailscale).check(ip) || pinned ||
          !/^\/[\w.~-]+(?:\/[\w.~-]+)*$/.test(path) ||
          !(path === prefix || path.startsWith(`${prefix}/`))) throw 'policy';
      pinned = ip;
    }
  }
  return pinned;
}

function validHost(host: string) {
  return host.length <= 253 && !isIP(host) && host.includes('.') &&
    !/(^|\.)(local|lan|localhost|internal|localdomain|home|arpa|onion|invalid)$/.test(host) &&
    host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

// Keep cancellation and socket destruction inside the 3 s limit on coarse system timers.
export const cancellationMs = 3000 - 32;

export class Deadline {
  readonly end = performance.now() + 3000;
  private readonly controller = new AbortController();
  readonly result = new AbortController();

  invalidate() {
    this.result.abort();
    this.cancel();
  }

  readonly signal = this.controller.signal;
  private readonly timer = setTimeout(() => this.cancel(), cancellationMs);

  check() {
    if (this.signal.aborted || performance.now() >= this.end) throw 'timeout';
  }

  cancel() {
    clearTimeout(this.timer);
    this.controller.abort();
  }
}

// Lease one resolver exclusively. Only a settled pair of queries can return it.
async function resolve(host: string, limit: Deadline, idle?: Resolver[]) {
  const resolver = idle?.pop() ?? new Resolver({ tries: 1 });
  let settled = false;
  const cancel = () => resolver.cancel();
  const family = async (version: 4 | 6) => {
    try {
      const names = version === 4 ? await resolver.resolve4(`${host}.`) : await resolver.resolve6(`${host}.`);
      if (names.some(ip => ip.includes('%') || isIP(ip) !== version)) throw 'dns';
      return names;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === 'ENODATA') return [];
      if (code === 'ETIMEOUT') throw 'timeout';
      throw 'dns';
    }
  };
  limit.check();
  limit.signal.addEventListener('abort', cancel, { once: true });
  try {
    const addresses = (await Promise.all([family(4), family(6)])).flat();
    limit.check();
    if (!addresses.length || addresses.length > 16) throw 'dns';
    settled = true;
    return addresses;
  } finally {
    cancel();
    limit.signal.removeEventListener('abort', cancel);
    if (settled && idle && idle.length < 5) idle.push(resolver);
  }
}

export async function target(
  url: string,
  limit: Deadline,
  body?: string,
  authorize?: () => Promise<void>,
  idle?: Resolver[],
) {
  limit.check();
  if (Buffer.byteLength(url) > 2048 || /[^\x21-\x7e]|[\\#]|%(?![a-f\d]{2})/i.test(url)) throw 'policy';
  const parsed = URL.parse(url);
  if (!parsed || /%(?:00|0a|0d|2f|5c|25)/i.test(parsed.pathname) || !validHost(parsed.hostname) ||
      parsed.port || parsed.username || parsed.password || parsed.protocol !== 'https:' ||
      ![parsed.href, `https://${parsed.host}:443${parsed.pathname}${parsed.search}`].includes(url) ||
      (!parsed.search && url.endsWith('?'))) throw 'policy';
  const host = parsed.hostname;
  let allowed: string | undefined;
  try {
    allowed = exception(host, parsed.pathname);
  } catch {
    throw 'policy';
  }
  const addresses = await resolve(host, limit, idle);
  if (!addresses.every(ip => allowed ? ip === allowed : publicIp(ip))) throw 'policy';
  if (!body || !authorize) return null;

  const address = addresses[0];
  const family = isIP(address) === 6 ? 6 : 4;
  const peers = new BlockList();
  const type = family === 6 ? 'ipv6' : 'ipv4';
  peers.addAddress(address, type);
  const pinned = buildPinnedRequestOptions({
    target: { url, targetHost: host, mailbox: '' },
    pinnedAddresses: [{ address, family }],
    headers: { 'Content-Type': 'application/json' },
    rawBodyBytes: Buffer.byteLength(body),
    allowUnsafeLoopbackForTest: false,
  });
  if (!pinned?.isHttps) throw 'policy';
  limit.check();
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0 });
  const socket = connect({ host: address, port: 443, servername: host, rejectUnauthorized: true });
  const cancel = () => socket.destroy();
  limit.signal.addEventListener('abort', cancel, { once: true });
  try {
    await new Promise<void>((ok, fail) => {
      socket.once('error', () => fail('tls'));
      socket.once('close', () => fail('tls'));
      socket.once('secureConnect', ok);
    });
    limit.check();
    if (!socket.authorized || socket.remotePort !== 443 || !socket.remoteAddress ||
        isIP(socket.remoteAddress) !== family || !peers.check(socket.remoteAddress, type)) throw 'tls';
    await authorize();
    limit.check();
    if (socket.destroyed) throw 'network';
    agent.createConnection = () => socket;
    return await new Promise<number>((ok, fail) => {
      const req = request({ ...pinned.requestOptions, agent, maxHeaderSize: 8192, signal: limit.signal }, res => {
        const code = res.statusCode ?? 0;
        res.destroy();
        if (code >= 200 && code <= 599) ok(code);
        else fail('network');
      });
      req.once('error', () => fail('network'));
      req.once('close', () => fail('network'));
      req.once('upgrade', (_res, peer) => {
        peer.destroy();
        fail('network');
      });
      limit.check();
      req.end(body);
    });
  } finally {
    limit.signal.removeEventListener('abort', cancel);
    socket.destroy();
    agent.destroy();
  }
}
