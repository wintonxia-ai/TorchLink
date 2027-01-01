// @vitest-environment node
import { randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import * as tls from 'node:tls';
import { request } from 'node:https';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { open, seal } from '../src/crypto/inbound-url';
import { Deadline, target } from '../src/webhooks/inbound-target';

vi.mock('node:tls', async importOriginal => ({
  ...await importOriginal<typeof import('node:tls')>(),
  connect:vi.fn(),
}));
vi.mock('node:https', async importOriginal => ({
  ...await importOriginal<typeof import('node:https')>(),
  request:vi.fn(),
}));

const host = 'hooks.example.test';
const url = 'https://' + host + '/events/token?arg=1';
const pin = '100.66.0.4';
const rule = { host, ip:pin, port:443, prefix:'/events' };
const publicFixture = [45, ...randomBytes(3)].join('.');
let a: string[], aaaa: string[];
let gate: Deadline;

beforeEach(()=>{
  a=[pin];
  aaaa=[];
  gate=new Deadline();
  vi.stubEnv('BFF_W25_TAILSCALE','1');
  vi.stubEnv('BFF_W25_TAILSCALE_ALLOW',JSON.stringify([rule]));
  vi.stubEnv('BFF_W25_SANDBOX','0');
  vi.stubEnv('BFF_W25_SANDBOX_ALLOW','[]');
  vi.spyOn(Resolver.prototype,'resolve4').mockImplementation(async () => a);
  vi.spyOn(Resolver.prototype,'resolve6').mockImplementation(async () => aaaa);
  vi.clearAllMocks();
});
afterEach(()=>{
  gate.cancel();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe('one HTTPS policy for validation, tests and inbound events',()=>{
  it('keeps only the exact canonical authority and original path',async()=>{
    for(const bad of [
      'http://'+host+'/events/x','https://user@'+host+'/events/x',url+'#',url+'#x',url+' ',
      url.replace(host,host.toUpperCase()),url.replace(host,host+':444'),url.replace(host,host+'.'),
      url.replace(host,'127.0.0.1'),url.replace(host,'[::1]'),url.replace(host,'0x7f000001'),
      url.replace(host,'not.local'),url.replace(host,'one'),url.replace(host,'machine.localhost'),
      url.replace(host,'a..b'),url.replace(host,'a_b.test'),url+'%x1',url+'?x\\y',
      url.replace('/events','/other/../events'),url.replace('/events','/events2'),
      url.replace('token','../token'),url.replace('token','%2e%2e/token'),
      url.replace('token','%2Fother'),url.replace('token','%252e%252e'),url+'x'.repeat(2048),
    ]) await expect(target(bad,gate)).rejects.toBe('policy');
    await expect(target(url.replace(host,host+':443'),gate)).resolves.toBeNull();
    expect(request).not.toHaveBeenCalled();
  });

  it('requires both the switch and exact single-host rule in production',async()=>{
    vi.stubEnv('NODE_ENV','production');
    await expect(target(url,gate)).resolves.toBeNull();
    await expect(target(url.replace('token','another'),gate)).resolves.toBeNull();
    for(const change of [{ip:'100.66.0.5'},{host:'*.example.test'},{port:8443},{prefix:'/'},{ip:pin+'/32'}]){
      vi.stubEnv('BFF_W25_TAILSCALE_ALLOW',JSON.stringify([{...rule,...change}]));
      await expect(target(url,gate)).rejects.toBe('policy');
    }
    vi.stubEnv('BFF_W25_TAILSCALE_ALLOW',JSON.stringify([rule]));
    for(const value of [undefined,'0']){
      vi.stubEnv('BFF_W25_TAILSCALE',value);
      await expect(target(url,gate)).rejects.toBe('policy');
    }
    a=['192.168.123.4'];
    vi.stubEnv('BFF_W25_TAILSCALE_ALLOW','[]');
    vi.stubEnv('BFF_W25_SANDBOX','1');
    vi.stubEnv('BFF_W25_SANDBOX_ALLOW',JSON.stringify([{ ...rule,ip:a[0] }]));
    await expect(target(url,gate)).rejects.toBe('policy');
    vi.stubEnv('NODE_ENV','test');
    await expect(target(url,gate)).resolves.toBeNull();
    await expect(target(url.replace(host,'sub.'+host),gate)).rejects.toBe('policy');
  });

  it('checks both complete address families and rejects unavailable or ambiguous answers',async()=>{
    vi.stubEnv('BFF_W25_TAILSCALE_ALLOW','[]');
    a=[publicFixture];
    aaaa=[`2600:${randomBytes(2).toString('hex')}::1`];
    await expect(target(url,gate)).resolves.toBeNull();
    for (const v of ['::','::1','::ffff:808:808','64:ff9b::808:808','2001:db8::1','2001::1',
      '2002:808:808::','3fff::1','2620:4f:8000::1','ff02::1','fe80::1','fc00::1']) {
      aaaa=[v];
      await expect(target(url,gate)).rejects.toBe('policy');
    }
    aaaa=[];
    for(const v of ['0.0.0.0','10.0.0.1',pin,'127.0.0.1','169.254.169.254','172.16.0.1',
      '192.0.0.9','192.0.2.10','192.31.196.1','192.52.193.1','192.88.99.2','192.168.1.1',
      '192.175.48.1','198.18.1.1','198.51.100.2','203.0.113.2','224.0.0.1','255.255.255.255']) {
      a=[publicFixture,v];
      await expect(target(url,gate)).rejects.toBe('policy');
    }
    for (const bad of [[],['::1'],Array(17).fill(publicFixture)]) {
      a=bad;
      await expect(target(url,gate)).rejects.toBe('dns');
    }
    a=[publicFixture];
    vi.mocked(Resolver.prototype.resolve6).mockRejectedValueOnce({code:'ESERVFAIL'});
    await expect(target(url,gate)).rejects.toBe('dns');
    vi.mocked(Resolver.prototype.resolve6).mockRejectedValueOnce({code:'ENODATA'});
    await expect(target(url,gate)).resolves.toBeNull();
    expect(Resolver.prototype.resolve4).toHaveBeenCalledWith(host+'.');
    expect(Resolver.prototype.resolve6).toHaveBeenCalledWith(host+'.');
    expect(tls.connect).not.toHaveBeenCalled();
  });

  function socket(changes:object={}, ready=true) {
    const fake = Object.assign(new EventEmitter(), {
      authorized:true,remoteAddress:pin,remotePort:443,destroy:vi.fn(), ...changes,
    });
    fake.destroy.mockImplementation(()=>fake.emit('close'));
    vi.mocked(tls.connect).mockImplementationOnce(()=>{
      if (ready) queueMicrotask(()=>fake.emit('secureConnect'));
      return fake as unknown as tls.TLSSocket;
    });
    return fake;
  }

  it('never writes for mixed DNS, bad peer, unauthorized TLS or revoked final permission',async()=>{
    const release=vi.fn(async()=>{});
    a.push(publicFixture);
    await expect(target(url,gate,'{}',release)).rejects.toBe('policy');
    a=[pin];
    for(const wrong of [{authorized:false},{remotePort:444},{remoteAddress:'100.66.0.6'},{remoteAddress:'::ffff:6442:4'}]){
      const fake=socket(wrong);
      await expect(target(url,gate,'{}',release)).rejects.toBe('tls');
      expect(fake.destroy).toHaveBeenCalled();
    }
    expect(release).not.toHaveBeenCalled();
    socket();
    release.mockRejectedValueOnce(412);
    await expect(target(url,gate,'{}',release)).rejects.toBe(412);
    expect(tls.connect).toHaveBeenCalledWith(expect.objectContaining({host:pin,servername:host,rejectUnauthorized:true}));
    expect(request).not.toHaveBeenCalled();
  });

  it.each(['tls','write','read'])('cancels a hung %s under the same deadline',async phase=>{
    gate.cancel();
    vi.useFakeTimers();
    gate=new Deadline();
    const fake=socket({},phase!=='tls');
    const stream=Object.assign(new EventEmitter(),{end:vi.fn()});
    vi.mocked(request).mockImplementationOnce((options:unknown)=>{
      (options as {signal:AbortSignal}).signal.addEventListener('abort',()=>stream.emit('close'));
      if (phase==='read') queueMicrotask(()=>stream.emit('finish'));
      return stream as never;
    });
    const pending=expect(target(url,gate,'{}',async()=>{})).rejects.toBeDefined();
    await vi.advanceTimersByTimeAsync(3000);
    await pending;
    expect(fake.destroy).toHaveBeenCalled();
    expect(gate.signal.aborted).toBe(true);
    expect(request).toHaveBeenCalledTimes(phase==='tls'?0:1);
    expect(vi.getTimerCount()).toBe(0);
  });
});

it('authenticates every scope and binding component, exact epoch and revision, and independent key',()=>{
  const mount=randomBytes(32);
  const binding=['tenant','entity','project','bot','credential','9007199254740993','9007199254740995','a'.repeat(64)];
  const box=seal(url,mount,binding);
  expect(open(box,mount,binding)).toBe(url);
  expect(seal(url,mount,binding)).not.toBe(box);
  for (const i of binding.keys()) {
    const moved=binding.slice();
    moved[i]+='1';
    expect(()=>open(box,mount,moved)).toThrow();
  }
  expect(()=>open(box,randomBytes(32),binding)).toThrow();
  for(const bad of [box+'=',box.replace('k1','k0'),box.slice(0,-1)]) {
    expect(()=>open(bad,mount,binding)).toThrow();
  }
});
