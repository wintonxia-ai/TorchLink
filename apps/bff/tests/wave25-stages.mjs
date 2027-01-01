import { AsyncLocalStorage } from 'node:async_hooks';
const timing = new AsyncLocalStorage();
let poolSeq = 0;
export const samples = [];
export const marks = new WeakMap();
export const receipts = new Map();
export const inflight = new Map();

const elapsed = (t) => Math.round((performance.now() - t) * 1000) / 1000;
function eventKind(text) {
  if (text === 'BEGIN' || text === 'ROLLBACK' || text === 'COMMIT') return text;
  if (/^SELECT 1 FROM bot_identities/.test(text)) return 'bot-lock';
  if (/^SELECT 1 FROM bot_gateway_credentials/.test(text))
    return 'credential-lock';
  if (/^SELECT 1 FROM bot_inbound_webhooks/.test(text)) return 'config-lock';
  if (/SELECT 1 FROM internal_idempotency_keys/.test(text)) return 'consumed';
  if (/INSERT INTO internal_idempotency_keys/.test(text)) return '005';
  if (/FOR SHARE OF t,m/.test(text)) return 'visibility';
  if (/SELECT b.fencing_epoch/.test(text)) return 'inspect';
  if (/UPDATE bot_inbound_webhooks/.test(text)) return 'update';
  return 'other';
}
const knownState = (e) => (/^[A-Z0-9]{5}$/.test(e?.code) ? e.code : null);
export function profile(pool) {
  const replica = ++poolSeq;
  const connect = pool.connect.bind(pool);
  pool.on('connect', (c) => {
    const query = c.query.bind(c);
    c.query = function (text, ...args) {
      const s = timing.getStore();
      if (!s) return query(text, ...args);
      const kind = eventKind(typeof text === 'string' ? text : text.text);
      const ev = { kind, begin: elapsed(s.t) };
      s.row.sql.push(ev);
      return query(text, ...args).then(
        async (res) => {
          ev.end = elapsed(s.t);
          if (kind === 'consumed') ev.existing = res.rowCount;
          if (kind === '005') ev.inserted = res.rowCount;
          if (s.row.wave === 'transaction' && kind === 'BEGIN') {
            // Hold the test driver after a real BEGIN until the transaction watchdog destroys the client.
            await s.waitReleased;
            ev.afterStall = elapsed(s.t);
          }
          return res;
        },
        (e) => {
          ev.end = elapsed(s.t);
          ev.state = knownState(e);
          ev.error = true;
          throw e;
        },
      );
    };
  });
  pool.connect = async function () {
    const s = timing.getStore();
    if (!s) {
      const t = performance.now();
      try {
        const client = await connect();
        if (!samples.length) console.log(JSON.stringify({ name: 'cold', replica, elapsed: elapsed(t), state: null }));
        return client;
      } catch (e) {
        console.log(JSON.stringify({ name: 'coldFailure', replica, elapsed: elapsed(t), state: knownState(e),
          newTimeout: e?.message === 'Connection terminated due to connection timeout' }));
        throw e;
      }
    }
    const { t, row } = s;
    Object.assign(row, {
      replica,
      total: pool.totalCount,
      idle: pool.idleCount,
      waiting: pool.waitingCount,
      request: elapsed(t),
    });
    try {
      const c = await connect();
      row.acquired = elapsed(t);
      const release = c.release.bind(c);
      c.release = (err) => {
        row.destroy = !!err;
        release(err);
        row.released = elapsed(t);
        s.finish();
      };
      return c;
    } catch (e) {
      row.acquireError = elapsed(t);
      row.newTimeout = e?.message === 'Connection terminated due to connection timeout';
      row.newClient = row.idle === 0 && row.total < pool.options.max;
      row.state = knownState(e);
      row.waitTimeout =
        e?.message === 'timeout exceeded when trying to connect';
      throw e;
    }
  };
}
export function observe(fn, store, op, args) {
  if (!op.delivery) return fn.call(store, op, ...args);
  const { wave, seq } = marks.get(op.delivery) || {
    wave: 'other',
    seq: samples.length + 1,
  };
  const row = {
    wave,
    seq,
    start: performance.now(),
    state: null,
    acquired: null,
    released: null,
    phase: op.result ? 'result' : op.revision ? 'final' : 'claim',
    sql: [],
  };
  const s = { t: performance.now(), row };
  s.waitReleased = new Promise((resolve) => {
    s.finish = resolve;
  });
  samples.push(row);
  return timing.run(s, async () => {
    try {
      const ret = await fn.call(store, op, ...args);
      row.outcome = 'ok';
      return ret;
    } catch (e) {
      row.outcome = typeof e === 'number' ? e : 'other';
      throw e;
    } finally {
      row.totalMs = elapsed(s.t);
      const begin = row.sql.find((q) => q.kind === 'BEGIN');
      row.beforeBegin = begin ? +(begin.begin - row.acquired).toFixed(3) : null;
      row.state ??= row.sql.find((q) => q.error)?.state ?? null;
      row.txn = row.sql.some((q) => q.kind === 'COMMIT' && !q.error)
        ? 'commit'
        : row.sql.some((q) => q.kind === 'ROLLBACK' && !q.error)
          ? 'rollback'
          : row.destroy
            ? 'discard'
            : row.acquired === null
              ? 'none'
              : 'unknown';
      const writes = row.sql.filter((q) => q.kind === '005');
      row.insertAttempts = writes.length;
      row.existing = row.sql.find((q) => q.kind === 'consumed')?.existing ?? null;
      row.inserted = writes.some((q) => q.error) ? null :
        writes.reduce((count, q) => count + q.inserted, 0);
      row.targetStatus = op.result?.lastStatus ?? null;
      if (wave === 'other' && (row.outcome === 503 || row.outcome === 412))
        console.log(JSON.stringify({ name: 'stage', ...row }));
    }
  });
}
