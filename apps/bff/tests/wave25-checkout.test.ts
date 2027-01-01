// @vitest-environment node
import { getEventListeners } from 'node:events';
import type { Pool, PoolClient } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WebhookStore, type Operation } from '../src/store/bot-inbound-webhooks';
import { BotInbound } from '../src/webhooks/bot-inbound';
import { Deadline } from '../src/webhooks/inbound-target';

const operation: Operation = { method:'GET', key:['tenant','entity','project','bot'] };

function setup(waitingCount = 0) {
  let resolve!: (client: PoolClient) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<PoolClient>((ok,fail)=>{resolve=ok;reject=fail;});
  const pending = {resolve,reject,promise};
  const client = { release:vi.fn(),query:vi.fn() };
  const pool = { on:vi.fn(), waitingCount, connect:vi.fn(()=>pending.promise), end:vi.fn() };
  const db = new WebhookStore(pool as unknown as Pool);
  const limit = new Deadline();
  const check = () => db.run(operation,true,limit.signal,limit.end);
  return { pool,client,db,limit,check, pending, supply:()=>pending.resolve(client as unknown as PoolClient) };
}

afterEach(()=>{ vi.useRealTimers(); });

describe('bounded checkout ownership',()=>{
  it('does not enter the driver with six waiters or insufficient monotonic time',async()=>{
    vi.useFakeTimers();
    const full=setup(6);
    await expect(full.check()).rejects.toBe(503);
    expect(full.pool.connect).not.toHaveBeenCalled();
    const short=setup();
    vi.advanceTimersByTime(2851);
    expect(short.limit.signal.aborted).toBe(false);
    await expect(short.check()).rejects.toBe(503);
    expect(short.pool.connect).not.toHaveBeenCalled();
    full.limit.cancel();
    short.limit.cancel();
  });

  it('owns a late refusal, removes the listener and never opens a transaction',async()=>{
    const {pending,client,limit,check}=setup();
    const task=check();
    limit.cancel();
    await expect(task).rejects.toBe(503);
    expect(getEventListeners(limit.signal,'abort')).toHaveLength(0);
    pending.reject(Error('driver refused'));
    await Promise.resolve();
    expect(client.query).not.toHaveBeenCalled();
  });

  it('rejects an overdue checkout even before a delayed timer runs',async()=>{
    vi.useFakeTimers();
    const {check,client,limit,supply}=setup();
    const task=check();
    vi.advanceTimersByTime(151);
    supply();
    await expect(task).rejects.toBe(503);
    expect(client.query).not.toHaveBeenCalled();
    expect(client.release).toHaveBeenCalledTimes(1);
    expect(getEventListeners(limit.signal,'abort')).toHaveLength(0);
    limit.cancel();
  });

  for (const stage of ['during','between','after']) {
    it('reclaims once when cancellation occurs '+stage+' checkout',async()=>{
      const {check,client,limit,supply}=setup();
      const task=check();
      if (stage==='during') limit.cancel();
      supply();
      if (stage==='after') await Promise.resolve();
      limit.cancel();
      await expect(task).rejects.toBe(503);
      expect(client.query).not.toHaveBeenCalled();
      expect(client.release).toHaveBeenCalledTimes(1);
      expect(getEventListeners(limit.signal,'abort')).toHaveLength(0);
    });
  }

  it('guards a reentrant abort from the pool release event',async()=>{
    const {client,limit,check,supply}=setup();
    client.release.mockImplementation(()=>limit.cancel());
    client.query.mockResolvedValueOnce({command:'BEGIN'}).mockResolvedValueOnce({rows:[]})
      .mockResolvedValueOnce({command:'ROLLBACK'});
    const task=check();
    supply();
    await expect(task).rejects.toBe(404);
    expect(client.release).toHaveBeenCalledTimes(1);
    expect(getEventListeners(limit.signal,'abort')).toHaveLength(0);
  });

  it('propagates shutdown during a pending control operation',async()=>{
    const {pool,client,db,limit,supply}=setup();
    limit.cancel();
    const service = new BotInbound(db,()=>false);
    const task=service.manage({...operation,method:'PUT'});
    expect(pool.connect).not.toHaveBeenCalled();
    await expect(task).rejects.toBe(503);
    const live = new BotInbound(db,()=>true);
    const queued=live.manage({...operation,method:'POST'});
    expect(pool.connect).toHaveBeenCalledOnce();
    await live.close();
    await expect(queued).rejects.toBe(503);
    supply();
    await Promise.resolve();
    expect(client.query).not.toHaveBeenCalled();
    expect(client.release).toHaveBeenCalledTimes(1);
    expect(pool.end).toHaveBeenCalledOnce();
  });
});
