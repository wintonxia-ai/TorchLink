// Independent clock and backend sampler for isolated, synthetic concurrency tests.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import pg from 'pg';

const words = new Int32Array(new SharedArrayBuffer(128 * 4));
const timeline = [];
const turns = [];
const clients = [];
const clocks = [];
const stamp = () => performance.now();
let worker, heartbeat, completion;
export const light = process.env.W25_OBSERVATION !== 'original';
export function track(c, replica) {
  const slot = clients.length;
  assert(slot < words.length - 2);
  clients.push({ pid:c.processID, replica, at:stamp() });
  Atomics.store(words,slot+2,c.processID);
  Atomics.store(words,1,slot+1);
}
export async function startProbe(config, anchor) {
  worker = new Worker(new URL('./wave25-backend.mjs',import.meta.url), {
    execArgv:[],workerData:{ config, words, anchor },
  });
  completion = once(worker,'exit').catch(()=>[-1]);
  const [ready] = await once(worker,'message');
  assert.equal(ready,'ready');
  heartbeat = setInterval(()=>{
    if (turns.length < 60000) turns.push(stamp());
  },1);
  heartbeat.unref();
}
export function windowStart(label) {
  timeline.push({ label, at:stamp() });
  Atomics.store(words,0,timeline.length);
  Atomics.notify(words,0);
}
export function windowEnd() {
  if (Atomics.load(words,0) > 0) {
    Atomics.store(words,0,0);
    timeline.at(-1).end = stamp();
  }
}
export async function stopProbe(temp) {
  if (!worker) return;
  windowEnd();
  clearInterval(heartbeat);
  worker.postMessage({timeline,turns,clients,temp});
  Atomics.store(words,0,-1);
  Atomics.notify(words,0);
  const [exit] = await completion;
  assert.equal(exit,0);
  assert(turns.length < 60000);
}

// Observe only registered backends for this new restricted role and database.
// No text, values, messages, credentials, or unrelated blockers in the trace.
const scan = `
  WITH ours AS MATERIALIZED (
    SELECT pid, state, wait_event_type, wait_event,
           extract(epoch FROM xact_start)*1000 AS x,
           extract(epoch FROM query_start)*1000 AS q,
           extract(epoch FROM state_change)*1000 AS s
    FROM pg_stat_activity
    WHERE datname=current_database() AND usename=current_user AND pid=ANY($1::int[])
  ), locks AS MATERIALIZED (
    SELECT pid, json_agg(json_build_array(locktype,mode,granted,transactionid,
      CASE WHEN relation='bot_identities'::regclass THEN 'bot' END)) AS held
    FROM pg_locks WHERE pid IN (SELECT pid FROM ours)
      AND (locktype IN ('transactionid','tuple') OR relation='bot_identities'::regclass)
    GROUP BY pid
  )
  SELECT (extract(epoch FROM clock_timestamp())*1000)::float8 AS server,
    (SELECT json_agg(json_build_array(pid,state,wait_event_type,wait_event,x,q,s,held,
       CASE WHEN wait_event_type='Lock' THEN
         ARRAY(SELECT unnest(pg_blocking_pids(pid)) INTERSECT SELECT pid FROM ours)
       END))
     FROM ours LEFT JOIN locks USING (pid)) AS activity`;

async function sample() {
  const {config,words,anchor} = workerData;
  assert(config.host==='127.0.0.1' && config.port===55432);
  assert(/^wh_test_[a-f0-9]{16}$/.test(config.database));
  assert.equal(config.user,config.database.replace('_test_', '_run_'));
  const observer = new pg.Client(config);
  const frames = [];
  const details = once(parentPort,'message');
  await observer.connect();
  try {
    const facts = await observer.query(`SELECT current_setting('server_version_num') AS v,
      inet_server_port() AS port,inet_server_addr()::text AS addr,
      NOT pg_is_in_recovery() AND current_user=$1 AND current_database()=$2 AS ok`,
      [config.user,config.database]);
    const [server] = facts.rows;
    assert(server.v==='160016' && server.port===55432 && server.addr==='127.0.0.1/32' && server.ok);
    const calibrate = async () => {
      for (let n=0;n<8;n++) {
        const sent=stamp();
        const {rows:[{at}]} = await observer.query('SELECT (extract(epoch FROM clock_timestamp())*1000)::float8 AS at');
        clocks.push([sent,at,stamp()]);
      }
    };
    await calibrate();
    parentPort.postMessage('ready');
    let overflow = false;
    for (;;) {
      const wave = Atomics.load(words,0);
      if (wave < 0) break;
      const size = Atomics.load(words,1);
      if (!wave || !size || overflow) {
        Atomics.wait(words,0,wave,2);
        continue;
      }
      const pids = Array.from(words.slice(2,2+size));
      const begin=stamp();
      const {rows:[{server,activity}]} = await observer.query({name:'watch',text:scan,values:[pids]});
      frames.push([wave,begin,server,stamp(),activity]);
      overflow = frames.length >= 32000;
    }
    await calibrate();
    const [{temp,...local}] = await details;
    const label = process.env.W25_SAMPLE ?? 'isolated';
    assert(/^[a-zA-Z0-9-]{1,48}$/.test(label));
    const file = join(temp,label+'.observer.json');
    writeFileSync(file,JSON.stringify({light,overflow,anchor,origin:performance.timeOrigin,
      ...local,clocks,frames}),{flag:'wx'});
    assert(!overflow);
  } finally {
    await observer.end();
  }
}

if (!isMainThread && workerData?.words) {
  sample().catch(()=>{
    parentPort.postMessage('failed');
    process.exitCode=1;
    parentPort.close();
  });
}
