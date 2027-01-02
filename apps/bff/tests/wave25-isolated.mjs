// Run with tsx on the isolated test host only. No production data or external DNS.
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { createDecipheriv, createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { Resolver } from 'node:dns/promises';
import { once } from 'node:events';
import { readFileSync, readdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as secureServer } from 'node:https';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import pg from 'pg';
import { lifecycle, plans, checkouts, changes, shortSave } from './wave25-repair.mjs';
import { light, startProbe, stopProbe, windowStart, windowEnd, track } from './wave25-backend.mjs';
import { profile, observe, drain, capturedChecks, samples, marks, receipts, inflight } from './wave25-stages.mjs';
import { createBffServer } from '../src/server.ts';
import { PgBffStore } from '../src/store/pg-store.ts';
import { WebhookStore } from '../src/store/bot-inbound-webhooks.ts';
import { BotInbound } from '../src/webhooks/bot-inbound.ts';
import { ResendInboundClient } from '../src/webhooks/resend-inbound-client.ts';
import { Deadline, target } from '../src/webhooks/inbound-target.ts';
import { TorchLinkGatewayClient, dispatchToolCall } from '../../../packages/mcp-server/src/index.ts';

const report = (name,data) => {
  if (hot && light) {
    assert(deferred.length < 1024);
    deferred.push([name,data]);
    return;
  }
  console.log(JSON.stringify({name,...data}));
};
const hex = data => createHash('sha256').update(data).digest('hex');
const hash = data => hex(JSON.stringify(data));
const random = () => randomBytes(24).toString('hex');
const env = process.env;
const local = '127.0.0.1';
const temp = env.W25_TEST_DIR;
assert.equal(env.NODE_ENV, 'test');
assert.equal(env.NODE_EXTRA_CA_CERTS, join(temp, 'receiver.crt'));
assert(!env.NODE_TLS_REJECT_UNAUTHORIZED && !env.DATABASE_URL && !env.TORCHLINK_OGW_MODE);
const cfg = JSON.parse(readFileSync(env.W25_PG_FILE, 'utf8').replace(/^\uFEFF/, ''));
assert(cfg.scope === 'LOCAL_SANDBOX_ONLY' && cfg.postgres.host === local && cfg.postgres.port === 55432);
const admin = {
  host: local, port: 55432, user: cfg.postgres.superuser.username,
  password: cfg.postgres.superuser.password, connectionTimeoutMillis: 3000,
};
const key = random().slice(0, 16);
const database = 'wh_test_' + key;
const role = 'wh_run_' + key;
const secret = random();
const master = new pg.Client({ ...admin, database: 'postgres' });
const db = new pg.Pool({ ...admin, database });
const sql = async (query, values) => (await db.query(query, values)).rows;
const scalar = async (query, values) => Object.values((await sql(query, values))[0])[0];
const token = 'tlbot_' + random();
const scope = ['tenant', 'entity', 'project'];
const bot = 'bot_sample';
const box = 'robot@inbox.example.test';
const owner = [...scope, bot];
const sqlFiles = new URL('../migrations/', import.meta.url);
const ids = ['manager', 'operator', 'ops_admin', 'mixed', 'extra'];
const keyPath = join(temp, 'url-' + key + '.bin');
const mounted = randomBytes(32);
const host = 'hooks.example.test';
const origin = 'https://console.example.test';
const ip = Object.values(networkInterfaces()).flat().find(n => !n.internal && n.family === 'IPv4' &&
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(n.address))?.address;
assert(ip);
const url = 'https://' + host + '/events/' + random() + '?proof=' + random();
const responseMarker = random();
const signer = randomBytes(32);
let created = false, granted = false, keyMade = false;
const servers = [];
const instances = [];
const inbound = new Map();
const posts = [];
const snapshots = new Map();
const starts = new Map();
let records = [ip], dnsQueries = 0, pulls = 0, mode = 204, peerOK = true, proxyHits = 0;
const queries={A:0,AAAA:0};
const dns = createSocket('udp4');


// Re-run a bound visibility check on each surviving prepared session after drain.
// Report counters before replay. Replays cannot recover the duration of an earlier plan.
async function replayVisibility(pool) {
  const held = [];
  try {
    for (let i=0, n=pool.idleCount; i<n; i++) held.push(await pool.connect());
    for (const client of held) {
      const {rows:[stats]}=await client.query(`SELECT generic_plans,custom_plans,
        current_setting('plan_cache_mode') AS cache,current_setting('jit') AS jit
        FROM pg_prepared_statements WHERE name='w25-visible'`);
      if (!stats) continue;
      const sample = samples.filter(s=>s.wave==='burst' && s.pid===client.processID)
        .flatMap(s=>s.sql.filter(e=>e.kind==='visibility' && e.rows===1).map(e=>({seq:s.seq,ms:e.end-e.begin})))
        .sort((a,b)=>b.ms-a.ms)[0];
      if (!sample) continue;
      const d = offers.find(o=>marks.get(o)?.wave==='burst' && marks.get(o)?.seq===sample.seq);
      assert(d && d.times.length);
      const args = [...d.key,d.threadId,d.messageId,d.times[0],d.fresh].map(x=>pg.escapeLiteral(String(x)));
      args.push('ARRAY['+d.times.map(v=>pg.escapeLiteral(String(v))).join(',')+']::timestamptz[]');
      const {rows} = await client.query('EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE "w25-visible" ('+args.join(',')+')');
      const plan = JSON.parse(JSON.stringify(rows[0]['QUERY PLAN'][0],(_key,value)=>typeof value==='string' ?
        value.replace(/'(?:''|[^'])*'/g,"'<parameter>'") : value));
      const {rows:[after]} = await client.query("SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name='w25-visible'");
      report('visibilityReplay',{pid:client.processID,sample,stats,after,plan});
    }
  } finally {
    for (const client of held) client.release();
  }
}

const deferred = [], scans = [], overhead = [];
let hot = false;
function beginWindow(label) {
  windowStart(label);
  hot = true;
}

function drained(label, pools) {
  hot = false;
  windowEnd();
  drain(label);
  for (const chunk of scans) if (forbidden.some(s=>String(chunk).includes(s))) leak=true;
  scans.length=0;
  for (const [name,data] of deferred) report(name,data);
  deferred.length=0;
  report('window',{label,light,anchor,overhead:overhead.splice(0),pools:pools.map(p=>({
    total:p.totalCount,idle:p.idleCount,waiting:p.waitingCount,
  }))});
}

async function init() {
  await master.connect();
  const { rows: [facts] } = await master.query(
    `SELECT current_setting('server_version_num') AS version, inet_server_addr()::text AS addr,
            inet_server_port() AS port, pg_is_in_recovery() AS standby`);
  assert(facts.version === '160016' && facts.addr === local + '/32' && facts.port === 55432 && !facts.standby);
  await master.query('CREATE DATABASE ' + database + " ENCODING 'UTF8' TEMPLATE template0");
  created = true;
  await master.query(`CREATE ROLE ${role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '${secret}'`);
  granted = true;
  const files = readdirSync(sqlFiles).filter(f => /^(?:00[1-9]|010)_.*\.sql$/.test(f)).sort();
  await lifecycle(db, files.map(file => readFileSync(new URL(file, sqlFiles))));
  await sql(`GRANT USAGE ON SCHEMA public TO ${role};
    GRANT SELECT ON tenants_legal_entities, principals, enterprise_profiles TO ${role};
    GRANT INSERT ON bot_gateway_credentials TO ${role};
    GRANT SELECT,UPDATE ON bot_binding_tokens,bot_certificates,calendar_delegations TO ${role};
    GRANT SELECT,UPDATE ON bot_identities, bot_gateway_credentials TO ${role};
    GRANT SELECT,INSERT,UPDATE ON auth_sessions,inbound_webhook_events,mail_threads,mail_messages,
      bot_inbound_webhooks,internal_idempotency_keys,synced_inbound_messages TO ${role};
    GRANT SELECT,INSERT ON audit_event_chain TO ${role};
    GRANT SELECT ON mail_send_outbox TO ${role};
    GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ${role}`);
  await sql(`INSERT INTO tenants_legal_entities VALUES ('tenant','entity','Dev','inbox.example.test','local')`);
  for (const id of ids) {
    const primary = id === 'mixed' ? 'manager' : id === 'extra' ? 'operator' : id;
    const roles = [primary, id === 'mixed' ? 'ops_admin' : 'approval_lead'];
    await sql(`INSERT INTO principals (principal_id,user_id,tenant_id,legal_entity_id,username,password_hash,
      display_name,title,avatar_text,primary_role,roles,authorized_project_ids,mailbox_id,mailbox_address,corp_email)
      VALUES ($1,$1,'tenant','entity',$1,'unused',$1,'Dev','T',$2,$3,'{project}',$1,$4,$4)`,
      [id, primary, roles, id + '@staff.example.test']);
  }
  for (const [id,mail] of [[bot,box],['other','other@inbox.example.test']]) {
    await sql(`INSERT INTO bot_identities(bot_id,internal_agent_id,tenant_id,legal_entity_id,project_id,
      name,role_label,mailbox_address,lifecycle_state,approver,since_label,national_aic_json,acps_sandbox_json,e2_public_card_json)
      VALUES ($1,$1,'tenant','entity','project',$1,'dev',$2,'active','manager','dev','{}','{}','{"knownRevocationHistory":[]}')`,
      [id, mail]);
  }
  await sql(`INSERT INTO bot_gateway_credentials(credential_id,bot_id,tenant_id,legal_entity_id,project_id,
      token_sha256,token_hint,fencing_epoch,issued_by) VALUES ('independent',$1,'tenant','entity','project',$2,'****',1,'manager')`,
    [bot, hex(token)]);
  writeFileSync(keyPath, mounted, { flag: 'wx' });
  keyMade = true;
  Object.assign(env, {
    BFF_W25_ENABLED:'1', BFF_W25_KEY_V1_FILE:keyPath, BFF_W25_SANDBOX:'1',
    BFF_W25_SANDBOX_ALLOW: JSON.stringify([{ host, ip, port:443, prefix:'/events' }]),
  });
  delete env.BFF_BOT_INBOUND_WEBHOOK_MAP_JSON;
  report('pg', { version:facts.version, port:facts.port, migrations:files.length, restricted:true });
}

async function serve(server, address = local, port = 0) {
  server.listen({ host:address, port, exclusive:true });
  await once(server, 'listening');
  servers.push(server);
  return 'http://' + address + ':' + server.address().port;
}

async function networks() {
  dns.bind(0, local);
  await once(dns, 'listening');
  dns.on('message', (packet, peer) => {
    dnsQueries++;
    if (records === null) return;
    const end = packet.indexOf(0,12) + 1;
    const type=packet.readUInt16BE(end);
    if(type===1)queries.A++;
    if(type===28)queries.AAAA++;
    const a = type === 1 ? records : [];
    const header = Buffer.from(packet.subarray(0, end + 4));
    header.writeUInt16BE(0x8180,2);
    header.writeUInt16BE(a.length,6);
    header.fill(0,8,12);
    const data = a.map(addr => Buffer.from([192,12,0,1,0,1,0,0,0,60,0,4,...addr.split('.').map(Number)]));
    dns.send(Buffer.concat([header,...data]),peer.port,local);
  });
  const configured = new WeakSet();
  for (const method of ['resolve4','resolve6']) {
    const fn = Resolver.prototype[method];
    Resolver.prototype[method] = function (name) {
      assert(name.endsWith('.'));
      if (!configured.has(this)) {
        this.setServers([local + ':' + dns.address().port]);
        configured.add(this);
      }
      return fn.call(this,name);
    };
  }
  const proxy = createServer((_req,res) => {
    proxyHits++;
    res.writeHead(502).end();
  });
  proxy.on('connect', (_req,socket) => {
    proxyHits++;
    socket.destroy();
  });
  env.HTTPS_PROXY = await serve(proxy);
  env.https_proxy = env.HTTPS_PROXY;
  const receiving = await serve(createServer((req,res) => {
    pulls++;
    assert.equal(req.method,'GET');
    const data = inbound.get(req.url.split('/').at(-1));
    res.writeHead(data ? 200 : 404, {'Content-Type':'application/json'});
    res.end(JSON.stringify({ data }));
  }));
  const firstByte = new WeakMap();
  const receiver = secureServer({
    cert:readFileSync(join(temp,'receiver.crt')), key:readFileSync(join(temp,'receiver.key')),
  }, async (req,res) => {
    const first = firstByte.get(req.socket) ?? now();
    if (req.socket.remoteAddress !== ip) return req.destroy();
    peerOK &&= req.socket.servername === host && req.headers.host === host && req.method === 'POST' &&
      req.headers['content-type'] === 'application/json' && !req.headers.authorization && !req.headers.cookie;
    let body = '';
    for await (const chunk of req) body += chunk;
    posts.push({ first, measured:firstByte.get(req.socket) === first, event:JSON.parse(body), addressed:url.endsWith(req.url) });
    if (mode === 'hang') return;
    if (mode === 'disconnect') return req.socket.destroy();
    res.writeHead(mode, { Location:'/next', 'X-Private':responseMarker });
    res.end(responseMarker);
  });
  receiver.on('secureConnection', socket => {
    socket.prependOnceListener('data', () => firstByte.set(socket, now()));
  });
  await serve(receiver, ip, 443);
  return receiving;
}

const urlBase = '/api/v1/bots/' + bot + '/inbound-webhook';
const route = '/api/v1/webhooks/resend/inbound';
const anchor = Date.now() - performance.now();
const now = () => Math.round((anchor + performance.now()) * 1000) / 1000;
const trace = {};
let faulty = '', threadWrites = 0, insertions = 0, dispatch, pauseFinal = false;
let onHold, resume;
const finalizeHeld = new Promise(resolve => { onHold = resolve; });
const resumeFinal = new Promise(resolve => { resume = resolve; });
const normalOffer = BotInbound.prototype.tryOffer;
const originalRun = WebhookStore.prototype.run;
const originalSend = BotInbound.prototype.send;
BotInbound.prototype.send = function (op, limit) {
  const id = op.delivery?.provider;
  const marked = op.delivery && marks.get(op.delivery);
  if (marked) marked.send=performance.now();
  limit.signal.addEventListener('abort', () => {
    if (marked) marked.abort=performance.now();
    if (id && snapshots.has(id)) snapshots.get(id).done = now();
  }, {once:true});
  return originalSend.call(this,op,limit);
};
const offers = [];
BotInbound.prototype.tryOffer = function (data) {
  dispatch = this;
  offers.push(data);
  const receipt=receipts.get(data.messageId);
  if(receipt) receipt.offer=performance.now();
  if(inflight.has(data.provider)) marks.set(data,inflight.get(data.provider));
  snapshots.set(data.provider, { ...trace, offer: now() });
  if (faulty !== 'capture') normalOffer.call(this,data);
};
WebhookStore.prototype.run = async function (op, ...rest) {
  const id = op.delivery?.provider;
  if (id && !op.revision) starts.set(id, now());
  const begin = now();
  const out = await observe(originalRun,this,op,rest).catch(code => {
    if (id && (code !== 409 || op.revision)) report('storeError',{ code, final:Boolean(op.revision),elapsed:now()-begin });
    throw code;
  });
  if (id && op.result && snapshots.has(id)) snapshots.get(id).recorded = now();
  return out;
};

async function instance(receiving) {
  const connection = `postgresql://${role}:${secret}@${local}:55432/${database}`;
  const store = new PgBffStore(connection);
  const pools = [];
  const makePool = store.notificationPool;
  store.notificationPool = () => {
    const pool = makePool();
    assert.equal(pool.options.max,2);
    assert.equal(pool.options.connectionTimeoutMillis,150);
    assert.equal(pool.options.statement_timeout,150);
    assert.equal(pool.options.lock_timeout,50);
    profile(pool);
    pools.push(pool);
    return pool;
  };
  const transactions = new WeakMap();
  store.pool.on('connect', client => {
    track(client,0);
    const query = client.query.bind(client);
    client.query = function (text,...args) {
      if (typeof args.at(-1) === 'function') return query(text,...args);
      if (/INSERT INTO mail_threads/i.test(text)) threadWrites++;
      if (/INSERT INTO mail_messages/i.test(text)) {
        if (faulty === 'rollback') throw new Error('synthetic rollback');
        transactions.set(client,args[0][0]);
      }
      return query(text,...args).then(out => {
        if (/INSERT INTO mail_messages/i.test(text)) {
          insertions += out.rowCount;
          receipts.set(transactions.get(client),{inserted:out.rowCount,pid:client.processID});
        }
        if (text==='COMMIT') store.commitSeen=out.command==='COMMIT';
        if (text === 'COMMIT' && transactions.has(client)) {
          trace.commit = now();
          receipts.get(transactions.get(client)).commit=performance.now();
          if (faulty === 'unconfirmed') return { ...out, command:'UNKNOWN' };
        }
        return out;
      });
    };
  });
  store.pool.on('release', (_err,client) => {
    const receipt=receipts.get(transactions.get(client));
    if(receipt)receipt.release=performance.now();
    if (transactions.delete(client)) trace.release = now();
  });
  const finalize = store.finalizeInboundWebhookEvent.bind(store);
  store.finalizeInboundWebhookEvent = async data => {
    if (pauseFinal) {
      onHold();
      await resumeFinal;
    }
    return finalize(data);
  };
  const { app, inboundMailNotifier } = await createBffServer({
    store, logger:true,
    security:{ allowedOrigins:[origin] },
    inboundWebhook:{
      webhookSecret:'whsec_' + signer.toString('base64'),
      resendApiBaseUrl:receiving, resendApiKey:random(), allowUnsafeLoopbackForTest:true,
    },
  });
  app.addHook('onRequest', async req => {
    if (req.url === route) trace.enter = now();
  });
  const obj = { app, store, pools, inboundMailNotifier };
  instances.push(obj);
  obj.address = await app.listen({host:local,port:0});
  return obj;
}

async function close(instance) {
  await instance.app.close();
  assert.equal(instance.store.invalidations.size,0);
  await instance.store.close();
  instances.splice(instances.indexOf(instance),1);
}

async function waitFor(fn, label, ms=2200) {
  const until = Date.now() + ms;
  while (!(await fn())) {
    if (Date.now() > until) throw new Error(label);
    await sleep(10);
  }
}

async function idle() {
  await waitFor(() => !dispatch || !dispatch.active.size && !dispatch.pending.size, 'not idle', 4200);
}

const count = async () => Number(await scalar(
  "SELECT count(*) FROM internal_idempotency_keys WHERE route_key='mail.inbound'"));
const delivery = p => 'whd_' + hash(['mail.inbound',...scope,'resend',p,bot]);
const challenge = () => 'evt_' + randomUUID();
const mail = async (app, opts={}) => {
  const p = opts.p ?? challenge();
  const time = new Date().toISOString();
  const original = {
    id:p, created_at:time, from:'Sender <sender@remote.example.test>', to:[box],
    subject:'Subject ' + p, text:'body ' + p, headers:{}, ...opts.email,
  };
  inbound.set(p,original);
  const body = JSON.stringify({
    type:opts.type ?? 'email.received', created_at:opts.eventTime ?? time,
    data:{ email_id:p, to:[box], ...opts.data },
  }, null, 1);
  const id = challenge();
  const ts = String(Math.floor(Date.now()/1000) + (opts.offset ?? 0));
  const sig = createHmac('sha256',signer).update(id + '.' + ts + '.' + body).digest('base64');
  if (opts.envelope) Object.assign(opts.envelope,{ body, ts, sig });
  trace.enter = now();
  const res = await app.inject({
    method:'POST',url:route,payload:body + (opts.bad ? ' ' : ''),
    headers:{'content-type':'application/json','svix-id':id,'svix-timestamp':ts,'svix-signature':'v1,'+sig},
  });
  assert.equal(res.statusCode,opts.status ?? 200);
  return { p, time, value:res.json(), id, status:res.statusCode };
};

const six = ['event','botId','threadId','messageId','receivedAtIso','deliveryId'].sort();
async function positive(server, opts={}) {
  const n = posts.length;
  const out = await mail(server.app,opts);
  assert(out.value.ingested);
  await idle();
  assert.equal(posts.length,n+1);
  const {event,first,addressed} = posts[n];
  assert(addressed && peerOK);
  assert.deepEqual(Object.keys(event).sort(),six);
  assert.deepEqual(event,{
    event:'mail.inbound', botId:bot, threadId:out.value.threadId, messageId:out.value.messageId,
    receivedAtIso:opts.utc ?? out.time, deliveryId:delivery(out.p),
  });
  const mark = snapshots.get(out.p);
  assert(mark.commit <= mark.release && mark.release <= mark.offer && mark.offer <= starts.get(out.p));
  assert(posts[n].measured && first >= starts.get(out.p) && first <= mark.done);
  const client = new TorchLinkGatewayClient({botCredential:token,bffUrl:server.address,timeoutMs:2000});
  const back = await dispatchToolCall(client,'torchlink_read_thread',{threadId:event.threadId});
  assert(!back.isError && JSON.stringify(back).includes(event.messageId));
  report('positive', { deliveryId: event.deliveryId, T0:event.receivedAtIso, Te:out.time,
    T1:mark.enter, T2:mark.commit, release:mark.release, offer:mark.offer,
    start:starts.get(out.p), T3:first, firstByte:posts[n].measured, T4:mark.done, recorded:mark.recorded, mcp:true });
  return out;
}

// Synthetic sent history only. A reference may find it, the inbound Message-ID must not match it.
async function sentHistory(ownerId, outbox = false) {
  const suffix = `${Date.now()}_${random().slice(0,6)}`;
  const thread = `m_bot_sent_${suffix}`;
  const rfc = `<sent-${suffix}@message.example.test>`;
  const msg = { id:`msg_bot_${suffix}`, outgoing:true, senderEmail:box, rfcMessageId:rfc, bodyText:'old' };
  await sql(`INSERT INTO mail_threads (thread_id,tenant_id,legal_entity_id,project_id,mailbox_id,folder,
      from_name,from_email,time_label,subject,snippet,verification_level,verify_label,bot_id,
      labels_json,messages_json,security_details_json)
    VALUES ($1,$2,$3,$4,'mbx_default','sent','Sender',$5,'old',$1,'old','E2','sent',$6,
      '[{"id":"tag-bot-sent"}]',$7,'{}')`, [thread,...scope,box,ownerId,JSON.stringify([msg])]);
  if (outbox) {
    await sql(`INSERT INTO approval_snapshots (approval_id,action_id,tenant_id,legal_entity_id,project_id,
        principal_id,mailbox_address,sender_mode,bot_id,fencing_epoch,recipient_email,subject,body_digest,
        attachments_digest,quoted_digest,isolated_thread_scope,binding_digest,frozen_payload_json,expires_at)
      VALUES ($1,$1,$2,$3,$4,'manager',$5,'bot',$6,1,$5,'old','a','b','c',$1,'d','{}',now())`,
      [thread,...scope,box,ownerId]);
    await sql(`INSERT INTO mail_send_outbox (action_id,approval_id,idempotency_key,tenant_id,legal_entity_id,
        project_id,thread_id,recipient_email,subject,sender_display,sender_mode,bot_id,fencing_epoch,
        state,rfc822_message_id,status_detail)
      VALUES ($1,$1,$1,$2,$3,$4,$1,$5,'old','Bot','bot',$6,1,'accepted_by_provider',$7,'fixture')`,
      [thread,...scope,box,ownerId,rfc]);
  } else {
    await sql(`INSERT INTO mail_messages (message_id,thread_id,tenant_id,legal_entity_id,project_id,
        rfc822_message_id,outgoing,sender_display,sender_email,time_label,sent_at_iso,body_text)
      VALUES ($1,$2,$3,$4,$5,$6,true,'Bot',$7,'old',now()-interval '1 day','old')`,
      [msg.id,thread,...scope,rfc,box]);
  }
  return { thread, rfc };
}

async function feedbackMatrix(a, b, main, second) {
  const value = '1:fixture:example:AmazonSES';
  const exact = { 'Feedback-ID':value };
  const start = posts.length;
  const prior = await count();
  const providers = new Set();
  const drainedBoth = () => waitFor(() => [main,second].every(d => !d.active.size && !d.pending.size), 'feedback drain',4200);
  const read = ResendInboundClient.prototype.fetchReceivedEmail;
  let parsed;
  ResendInboundClient.prototype.fetchReceivedEmail = async function(id) {
    parsed = await read.call(this,id);
    return parsed;
  };
  async function check(label, order, headers, { send=false, excluded=false, denied=false, email={}, data, eventTime, thread }={}) {
    const p = challenge();
    assert(!providers.has(p));
    providers.add(p);
    const before = posts.length, at = samples.length, seen = pulls, queued = offers.length;
    const envelope = {};
    const opts = { p, data, eventTime, email:{ headers,...email }, envelope };
    const out = await mail(a.app,opts);
    await drainedBoth();
    const { messageId, threadId, ingested, matchStrategy } = out.value;
    assert.equal(messageId,`msg_in_${hex([...scope,p,out.id].join(':')).slice(0,12)}`);
    assert(ingested && parsed.emailId===p && pulls===seen+1);
    assert.deepEqual(Object.keys(parsed.rawHeaders),Object.keys(headers).map(h=>h.toLowerCase()));
    if (thread) {
      assert(out.value.merged && matchStrategy==='rfc_message_id');
      assert.equal(threadId,thread);
    }
    const msg = receipts.get(messageId);
    assert(msg.inserted===1 && msg.commit<=msg.release);
    const stored = () => scalar(`SELECT count(*)::int FROM mail_messages m
      JOIN inbound_webhook_events e ON e.matched_message_id=m.message_id AND e.matched_thread_id=m.thread_id
      WHERE m.message_id=$1 AND m.thread_id=$2 AND NOT m.outgoing AND m.body_text=$3
        AND e.provider_email_id=$4 AND e.status='ingested' AND e.svix_id=$5`,
      [messageId,threadId,`body ${p}`,p,out.id]);
    assert.equal(await stored(),1);
    const actual = posts.length-before;
    const stages = samples.slice(at);
    const keys = () => scalar("SELECT count(*)::int FROM internal_idempotency_keys WHERE route_key='mail.inbound' AND request_hash=$1",
      [hash(['resend',p,bot])]);
    const keysBefore = await keys();
    const duplicate = await b.app.inject({ method:'POST',url:route,payload:envelope.body,headers:{
      'content-type':'application/json','svix-id':out.id,'svix-timestamp':envelope.ts,'svix-signature':`v1,${envelope.sig}`,
    }});
    assert(duplicate.statusCode===200 && duplicate.json().duplicate);
    await drainedBoth();
    const same = posts.length-before-actual;
    const repeat = await mail(b.app,{p,data,email:inbound.get(p),eventTime:eventTime ?? out.time});
    assert(repeat.id!==out.id && repeat.value.duplicate);
    await drainedBoth();
    const replay = posts.length-before-actual-same;
    const offered = offers.length-queued;
    const mark = snapshots.get(p);
    const wire = posts[before];
    const payload = wire ? Object.keys(wire.event).length : 0;
    report('feedback',{ label,order,seq:providers.size,stored:await stored(),excluded:parsed.original.excluded,
      offered,commit:msg.commit,release:msg.release,offer:msg.offer,claim:stages[0]?.outcome,
      actual,payload,keys:keysBefore,same,replay,matchStrategy,first:wire?.first,
      offerAt:mark?.offer,start:starts.get(p),done:mark?.done,status:stages.at(-1)?.targetStatus });
    assert.equal(parsed.original.excluded,excluded);
    assert.equal(offered,Number(send || denied));
    if (offered) {
      assert(offers[queued].provider===p && msg.release<=msg.offer && msg.offer<=stages[0].start);
    }
    if (denied) {
      assert.equal(stages[0].outcome,409);
      assert(stages[0].sql.some(q=>q.kind==='visibility' && q.rows===0));
    }
    if (send) {
      assert(peerOK && wire.measured && wire.addressed);
      assert(mark.offer<=starts.get(p) && starts.get(p)<=wire.first && wire.first<=mark.done);
      assert.deepEqual(Object.keys(wire.event).sort(),six);
      assert.deepEqual(wire.event,{event:'mail.inbound',botId:bot,threadId,messageId,
        receivedAtIso:out.time,deliveryId:delivery(p)});
      assert.equal(stages.at(-1).targetStatus,204);
    }
    assert.equal(actual,Number(send));
    assert.equal(keysBefore,actual);
    assert.equal(await keys(),actual);
    assert.equal(same,0);
    assert.equal(replay,0);
    assert.equal(pulls,seen+1);
    assert.equal(await stored(),1);
  }

  try {
    await check('absent','only',{}, {send:true});
    await check('exact','only',exact,{send:true});
    await check('mixed','only',{'FeEdBaCk-Id':value},{send:true});
    const old = await sentHistory(bot);
    await check('reply','reference',{...exact,'In-Reply-To':old.rfc,References:old.rfc},
      {send:true,thread:old.thread,email:{message_id:'<reply@message.example.test>'}});
    await check('suffix','only',{'Feedback-ID-Extra':value},{excluded:true});
    const stale = await scalar("SELECT enabled_from - interval '1 second' FROM bot_inbound_webhooks WHERE bot_id=$1",[bot]);
    assert(Date.now()-stale.getTime()<300000);
    for (const order of ['before','after']) {
      const pair = (label,h,opts) => check(label,order,order==='before'?{...exact,...h}:{...h,...exact},opts);
      for (const name of ['X-Auto-Response-Suppress','X-Autoreply','X-Loop','X-Failed-Recipients',
        'X-Torchlink-Trace','X-Internal-Forward','X-System-Notice','Resent-From','Feedback-ID-Extra']) {
        await pair(name,{[name]:'fixture'},{excluded:true});
      }
      for (const v of ['auto-replied','auto-generated','auto-notified']) await pair(v,{'Auto-Submitted':v});
      for (const v of ['auto','bulk','junk','list']) await pair(v,{Precedence:v});
      for (const v of ['delivery-status','feedback-report','disposition-notification']) {
        await pair(v,{'Content-Type':`multipart/report; report-type=${v}`});
      }
      await pair('null-path',{'Return-Path':'<>'});
      await pair('empty-path',{'Return-Path':''});
      const neutral = { 'MIME-Version':'1.0' };
      await pair('envelope-path',neutral,{email:{return_path:''}});
      await pair('self',neutral,{email:{from:box}});
      await pair('internal',neutral,{email:{from:'manager@staff.example.test'},denied:true});
      await pair('ambiguous',neutral,{email:{to:[box,'other@inbox.example.test']}});
      const unknown = await sentHistory(null);
      await pair('unowned',{'In-Reply-To':unknown.rfc},{thread:unknown.thread});
      for (const outbox of [false,true]) {
        const sent = await sentHistory(bot,outbox);
        // Normalized equality while preserving the distinct inbound row under the raw unique constraint.
        await pair(outbox?'outbox-rfc':'outgoing-rfc',{'Message-ID':sent.rfc.toUpperCase()},{denied:true});
      }
      await pair('watermark',neutral,{email:{created_at:stale.toISOString()},denied:true});
      await pair('watermark-event',neutral,{eventTime:stale.toISOString(),denied:true});
      await pair('watermark-data',neutral,{data:{created_at:stale.toISOString()},denied:true});
    }
    await drainedBoth();
    const delivered = posts.length-start, keys = await count()-prior;
    assert.equal(delivered,4);
    assert.equal(keys,4);
    report('feedbackTotals',{cases:providers.size,delivered,keys,active:main.active.size+second.active.size,
      pending:main.pending.size+second.pending.size});
  } finally {
    ResendInboundClient.prototype.fetchReceivedEmail = read;
  }
}

async function exercise(receiving) {
  const sentAt = now();
  const serverTime = Number(await scalar('SELECT extract(epoch FROM clock_timestamp()) * 1000'));
  const returnedAt = now();
  report('clock',{ sentAt, serverTime, returnedAt });
  windowStart('cold');
  const a = await instance(receiving);
  const b = await instance(receiving);
  windowEnd();
  const sessions = {};
  for (const id of ids) sessions[id] = await a.store.createSession(await a.store.findPrincipalById(id));
  let etag;
  const adminCall = async (method, status, opts={}) => {
    const session = sessions[opts.user ?? 'manager'];
    const res = await (opts.server ?? a).app.inject({
      method,url:(opts.path ?? urlBase) + (method === 'POST' ? '/test' : ''),
      headers:{
        host:new URL(origin).host, origin, cookie:'tl_session=' + session.sessionId,
        'x-csrf-token':session.csrfToken, ...(etag ? {'if-match':etag} : {}), ...opts.headers,
      },
      payload:opts.body ?? (method === 'PUT' ? {url} : method === 'PATCH' ? {enabled:false} : undefined),
    });
    assert.equal(res.statusCode,status);
    assert.equal(res.headers['cache-control'],'no-store');
    if (status !== 200) {
      assert.equal(res.payload,'');
      return;
    }
    const view = res.json();
    assert.deepEqual(Object.keys(view).sort(),['enabled','lastErrorCategory','lastStatus','masked']);
    assert(view.masked === null || view.masked === '********');
    assert.match(res.headers.etag,/^"[a-f0-9]{64}"$/);
    etag = res.headers.etag;
    return view;
  };
  await adminCall('PUT',428);
  for (const method of ['GET','PUT','PATCH','DELETE','POST']) {
    for (const user of ids.slice(1)) await adminCall(method,403,{user});
    for (const header of ['authorization','x-bot-credential','x-bot-gateway-token','x-torchlink-host-assertion']) {
      await adminCall(method,403,{headers:{[header]:'invalid'}});
    }
    await adminCall(method,403,{headers:{origin:'https://wrong.example.test'}});
  }
  await adminCall('GET',401,{headers:{cookie:''}});
  await adminCall('GET',404,{path:urlBase.replace(bot,'absent')});
  await adminCall('GET',400,{path:urlBase+'?scope=other'});
  const empty = await adminCall('GET',200);
  assert.equal(empty.enabled,false);
  const firstTag=etag;
  await adminCall('POST',409);
  await adminCall('PUT',403,{headers:{'x-csrf-token':'bad','x-torchlink-client':'standalone'}});
  await adminCall('PATCH',400,{body:{enabled:true}});
  await adminCall('PUT',400,{body:{url,extra:1}});
  await adminCall('PUT',413,{body:{url:'x'.repeat(4500)}});
  await adminCall('PUT',415,{body:'text',headers:{'content-type':'text/plain'}});
  await adminCall('PUT',422,{body:{url:'http://'+host+'/events/x'}});
  const before = now();
  assert.equal((await adminCall('PUT',200)).enabled,true);
  const savedAt = now();
  assert.equal(posts.length,0);
  await adminCall('PATCH',412,{headers:{'if-match':firstTag}});
  const clicked = now();
  const test = await adminCall('POST',200);
  const returned = now();
  assert(posts[0].measured && clicked <= posts[0].first && posts[0].first <= returned);
  report('timing',{before,savedAt,clicked,first:posts[0].first,returned});
  assert.equal(test.lastStatus,204);
  assert.equal(posts.length,1);
  assert.deepEqual(Object.keys(posts[0].event).sort(),six);
  assert.equal(posts[0].event.event,'mail.webhook_test');
  for (const f of ['threadId','messageId','deliveryId']) assert.match(posts[0].event[f],/^test_[a-f0-9-]{36}$/);
  await adminCall('POST',429,{server:b});
  await adminCall('PUT',200);
  await adminCall('POST',429);
  assert.equal(await count(),0);
  assert.equal(pulls,0);
  report('admin',{ duration:now()-before, test:204, crossInstance:429, replay:412, keys:0, pulls });
  await sleep(12);
  const first = await positive(a,{data:{to:[box.toUpperCase(),' ' + box + ' ']}});
  await mail(b.app,{p:first.p});
  await idle();
  assert.equal(posts.length,2);
  const record = await sql("SELECT * FROM internal_idempotency_keys WHERE route_key='mail.inbound'");
  assert.equal(record.length,1);
  const d = hash(['resend',first.p,bot]);
  assert.equal(record[0].idempotency_key,'W25 inbound:'+d);
  assert.equal(record[0].request_hash,d);
  assert.equal(record[0].status_code,204);
  assert.deepEqual(record[0].response_json,{});


  const main = dispatch;
  const previous = await positive(a,{email:{message_id:'<sent@message.example.test>'}});
  await sql("UPDATE mail_threads SET folder='sent',mailbox_id='mbx_default',bot_handling=false WHERE thread_id=$1",
    [previous.value.threadId]);
  await sql('UPDATE mail_messages SET outgoing=true WHERE message_id=$1',[previous.value.messageId]);
  const reply = await positive(b,{email:{headers:{'In-Reply-To':'<sent@message.example.test>'}}});
  assert.equal(reply.value.threadId,previous.value.threadId);
  assert.equal(reply.value.merged,true);
  const second = dispatch;
  const micro = new Date().toISOString();
  await positive(a,{email:{created_at:micro.replace('T',' ').replace('Z','321+00')},utc:micro});
  pauseFinal = true;
  const pauseCount = posts.length;
  const inFlight = mail(a.app);
  await finalizeHeld;
  await waitFor(() => posts.length === pauseCount+1,'delayed finalize');
  resume();
  await inFlight;
  pauseFinal = false;
  await idle();
  const beforeNegative = posts.length;
  const old = new Date(Date.now()-301000).toISOString();
  const future = new Date(Date.now()+30000).toISOString();
  const negatives = [
    { bad:true, status:401 }, { offset: -301, status:401 }, { offset:302,status:401 },
    { type:'email.sent' }, { type:'email.received ' }, { email:{id:undefined} }, {email:{id:'other'}},
    { data:{to:undefined,cc:[box]} }, {data:{to:[],received_for:[box]}},
    { data:{to:[box,'other@inbox.example.test']} }, { data:{to:[box,'bad']} },
    { data:{to:['alias@inbox.example.test']} }, { email:{to:[box,'other@inbox.example.test']} },
    { email:{from:box} }, {email:{from:'internal@inbox.example.test'}},
    { email:{from:'manager@staff.example.test'} }, {email:{from:'system@remote.example.test'}},
    { email:{from:'mailER-daEMON@remote.example.test'} }, { email:{from:'broken'} },
    { email:{headers:{'Auto-Submitted':'auto-replied'}} }, { email:{headers:{'X-Autoreply':'yes'}} },
    { email:{headers:{'Return-Path':'<>'}} }, {email:{headers:{'X-Internal-Forward':'true'}}},
    { email:{headers:{'Content-Type':'multipart/report'}} }, {email:{message_id:'SENT@message.example.test'}},
    { email:{created_at:undefined,headers:{date:micro}} }, {email:{created_at:'2024-02-30T10:30:00Z'}},
    { email:{created_at:old} }, {eventTime:old}, {email:{created_at:future}}, {data:{created_at:future}},
    { data:{created_at:'not-a-date'} }, {email:{message_id:'<sent@message.example.test>'}},
  ];
  for (const opts of negatives) await mail(a.app,opts);
  const owned = await positive(a,{email:{message_id:'<owned@message.example.test>'}});
  for (const other of ['other',null]) {
    await sql('UPDATE mail_threads SET bot_id=$1 WHERE thread_id=$2',[other,owned.value.threadId]);
    await mail(a.app,{email:{headers:{'In-Reply-To':'<owned@message.example.test>'}}});
  }
  faulty = 'rollback';
  await mail(a.app,{status:500});
  faulty = 'unconfirmed';
  await mail(a.app);
  faulty = '';
  await idle();
  assert.equal(posts.length,beforeNegative+1);
  report('excluded',{ cases:negatives.length+4, unexpected:0, delayedFinalize:1, reply:true });
  await feedbackMatrix(a,b,main,second);

  faulty = 'capture';
  const captured = await mail(a.app);
  const item = offers.at(-1);
  assert.equal(item.provider,captured.p);
  assert(!JSON.stringify(item).includes('body'));
  faulty = '';

  const inspectSample = async (wave,seq,out) => {
    const records=samples.filter(s=>s.wave===wave && s.seq===seq);
    for(const entry of records) report('stage',entry);
    const first=records.find(s=>s.phase==='claim');
    const last=records.find(s=>s.phase==='result');
    const expected='msg_in_'+hex([...scope,out.p,out.id].join(':')).slice(0,12);
    const wanted=delivery(out.p);
    const sent=posts.filter(post=>post.event.deliveryId===wanted);
    const committed=Number(await scalar(
      'SELECT count(*) FROM mail_messages WHERE message_id=$1 AND thread_id=$2 AND NOT outgoing',
      [expected,out.value.threadId]));
    const keys=Number(await scalar(
      "SELECT count(*) FROM internal_idempotency_keys WHERE route_key='mail.inbound' AND request_hash=$1",
      [hash(['resend',out.p,bot])]));
    const msg=receipts.get(expected);
    const won=first?.outcome==='ok' && first.inserted===1 && first.txn==='commit';
    const matches=sent.length===1 && sent[0].measured && sent[0].addressed &&
      Object.keys(sent[0].event).sort().join()===six.join() &&
      sent[0].event.event==='mail.inbound' && sent[0].event.botId===bot &&
      sent[0].event.threadId===out.value.threadId && sent[0].event.messageId===expected &&
      sent[0].event.receivedAtIso===out.time;
    const targetOffer = wave==='same' ? copies[seq-1] : offers.find(o=>o.provider===out.p);
    const timed = targetOffer && marks.get(targetOffer);
    const result={wave,seq,send:timed?.send,abort:timed?.abort,first:won?sent[0]?.first:null,
      recorded:won?snapshots.get(out.p)?.recorded:null,cas:last?.cas??null,replica:first?.replica,received:out.status,committed,originalId:out.value.messageId===expected,
      msg,claim:first?.outcome??null,state:first?.state??null,won,keys,actual:won?sent.length:0,
      groupPosts:sent.length,matches,target:last?.targetStatus??null};
    report('proof',result);
    return result;
  };
  const proveOriginal = proof => {
    assert.equal(proof.received,200);
    assert(proof.originalId && proof.committed===1 && proof.msg.inserted===1);
    assert(proof.msg.commit<=proof.msg.release && proof.msg.release<=proof.msg.offer);
    const first=samples.find(x=>x.wave===proof.wave && x.seq===proof.seq && x.phase==='claim');
    assert(first && first.start>=proof.msg.offer);
    if(proof.won) {
      assert(proof.matches && proof.actual===1 && proof.keys===1 && proof.target===204);
      assert(first.existing===0 && first.insertAttempts===1 && first.inserted===1);
      assert.deepEqual(samples.filter(s=>s.wave===proof.wave && s.seq===proof.seq).map(s=>[s.phase,s.txn]),
        [['claim','commit'],['final','commit'],['result','commit']]);
    }
  };

  for(const pool of [...a.pools,...b.pools]) {
    report('racePool',{total:pool.totalCount,idle:pool.idleCount,waiting:pool.waitingCount});
    assert.equal(pool.totalCount,2);
    assert.equal(pool.idleCount,2);
    assert.equal(pool.waitingCount,0);
  }
  const beforeRace = await count();
  const oldPosts = posts.length;
  const copies=[];
  beginWindow('same');
  for (let i=0;i<32;i++) {
    const copy=structuredClone(item);
    copies.push(copy);
    marks.set(copy,{wave:'same',seq:i+1});
    normalOffer.call(i%2 ? main : second,copy);
  }
  await waitFor(()=> !main.active.size && !second.active.size, 'race');
  drained('same',[...a.pools,...b.pools]);
  const winners=[];
  for(let i=1;i<=32;i++) winners.push(await inspectSample('same',i,captured));
  for(const proof of winners) {
    proveOriginal(proof);
    if(proof.won)continue;
    const stage=samples.find(s=>s.wave==='same'&&s.seq===proof.seq);
    const conflict=stage.outcome===409 && stage.txn==='rollback' && stage.inserted===0;
    if(conflict) {
      assert(stage.existing===1 && stage.insertAttempts===0);
      assert(!stage.sql.some(q=>q.kind==='visibility'));
    }
    const lock=stage.state==='55P03' && stage.sql.some(q=>q.kind==='bot-lock' && q.error);
    const acquire=stage.waitTimeout && stage.acquired===null;
    assert(conflict || (stage.outcome===503 && (lock || acquire)));
    assert.equal(samples.filter(s=>s.wave==='same'&&s.seq===proof.seq).length,1);
  }
  assert.equal(winners.filter(p=>p.won).length,1);
  assert.equal(samples.filter(s=>s.wave==='same' && s.insertAttempts===1).length,1);
  assert.equal(new Set(winners.map(p=>p.replica)).size,2);
  assert.equal(await count(),beforeRace+1);
  assert.equal(posts.length,oldPosts+1);
  const restarted = await instance(receiving);
  await mail(restarted.app,{p:captured.p});
  assert.equal(posts.length,oldPosts+1);
  await positive(restarted);
  normalOffer.call(dispatch,structuredClone(item));
  await idle();
  assert.equal(posts.length,oldPosts+2);
  await close(restarted);
  report('dedup',{ replicas:2, attempts:32, winners:1, posts:1, restartReplay:0 });



  // Incoming thread references take KEY SHARE. Qualification must not obstruct those inserts.
  const foreignKey=await db.connect();
  try {
    await foreignKey.query('BEGIN');
    await foreignKey.query('SELECT 1 FROM bot_identities WHERE bot_id=$1 FOR KEY SHARE',[bot]);
    const p=challenge();
    inflight.set(p,{wave:'reference',seq:1});
    const result=await mail(a.app,{p});
    await waitFor(()=>!main.active.size,'foreign-key');
    const proof=await inspectSample('reference',1,result);
    proveOriginal(proof);
    assert(proof.won);
    inflight.clear();
  } finally {
    await foreignKey.query('ROLLBACK');
    foreignKey.release();
  }

  // Exercise four active deliveries and up to 32 waiting, all independent provider IDs.
  const initial = posts.length;
  const atStart={...queries};
  beginWindow('burst');
  const originals = Array.from({length:36},(_,i)=>{
    const p=challenge();
    inflight.set(p,{wave:'burst',seq:i+1});
    return mail(a.app,{p});
  });
  const batch = await Promise.all(originals);
  await waitFor(()=>!main.active.size && !main.pending.size,'burst',6000);
  drained('burst',a.pools);
  const burst=[];
  for (const [i,out] of batch.entries()) burst.push(await inspectSample('burst',i+1,out));
  const fresh={A:queries.A-atStart.A,AAAA:queries.AAAA-atStart.AAAA};
  report('burst',{requested:batch.length,posts:posts.length-initial,matched:burst.filter(p=>p.matches).length,...fresh});
  const mutations = samples.filter(s=>s.wave==='burst' && s.txn==='commit').flatMap(s=>
    s.sql.filter(q=>q.kind==='update').map(q=>({seq:s.seq,phase:s.phase,rows:q.rows,t:s.origin+q.begin})))
    .sort((a,b)=>a.t-b.t);
  let latest;
  for (const entry of mutations) {
    if (entry.phase==='claim') latest=entry.seq;
    entry.latest=latest;
  }
  report('casOrder',{mutations});
  await replayVisibility(a.pools[0]);
  assert.deepEqual(fresh,{A:36,AAAA:36});
  assert.equal(new Set(batch.map(out=>out.value.messageId)).size,36);
  assert.equal(new Set(batch.map(out=>delivery(out.p))).size,36);
  assert.equal(posts.length,initial+36);
  for (const proof of burst) {
    proveOriginal(proof);
    assert(proof.won);
  }
  assert.equal(mutations.length,72);
  for (const entry of mutations) assert.equal(entry.rows,Number(entry.seq===entry.latest));
  assert(a.pools.every(pool=>pool.waitingCount===0 && pool.idleCount===pool.totalCount));
  inflight.clear();

  for (const label of ['pool','bot-lock','transaction']) {
    faulty='capture';
    const separate=await mail(a.app);
    const packet=offers.at(-1);
    assert.equal(packet.provider,separate.p);
    faulty='';
    const priorKeys=await count(),seen=posts.length;
    const occupied=[];
    let rowLock;
    try {
      if(label==='pool') {
        occupied.push(await a.pools[0].connect());
        occupied.push(await a.pools[0].connect());
      }
      if(label==='bot-lock') {
        rowLock=await db.connect();
        await rowLock.query('BEGIN');
        await rowLock.query('SELECT 1 FROM bot_identities WHERE bot_id=$1 FOR UPDATE',[bot]);
      }
      marks.set(packet,{wave:label,seq:1});
      normalOffer.call(main,packet);
      await waitFor(()=>!main.active.size,'control-run');
    } finally {
      for(const held of occupied) held.release();
      if(rowLock) {
        await rowLock.query('ROLLBACK');
        rowLock.release();
      }
    }
    const proof=await inspectSample(label,1,separate);
    const oldOffers=offers.length;
    await mail(b.app,{p:separate.p});
    await waitFor(()=> !main.active.size && !second.active.size,'control-replay');
    const replay={wave:label,offers:offers.length-oldOffers,posts:posts.length-seen,keys:await count()-priorKeys};
    report('replay',replay);
    proveOriginal(proof);
    assert.equal(proof.claim,503);
    assert(!proof.won && !proof.keys && !proof.groupPosts && !proof.target);
    assert(!replay.posts && !replay.offers && !replay.keys);
    const records=samples.filter(s=>s.wave===label);
    assert.equal(records.length,1);
    const [sample]=records;
    if(label==='pool')assert(sample.waitTimeout && sample.acquired===null && !sample.sql.length);
    if(label==='bot-lock')assert(sample.sql.some(s=>s.kind==='bot-lock' && s.state==='55P03'));
    if(label==='transaction')assert(sample.destroy && sample.sql[0].afterStall>=sample.released);
    assert.equal(a.pools[0].waitingCount,0);
    assert.equal(a.pools[0].idleCount,a.pools[0].totalCount);
  }
  report('drain',{active:main.active.size+second.active.size,pending:main.pending.size+second.pending.size,
    waiting:a.pools[0].waitingCount+b.pools[0].waitingCount,
    used:[...a.pools,...b.pools].reduce((n,p)=>n+p.totalCount-p.idleCount,0),proxyHits});

  const saved = await scalar('SELECT url_box FROM bot_inbound_webhooks WHERE bot_id=$1',[bot]);
  const rev = await scalar('SELECT revision::text FROM bot_inbound_webhooks WHERE bot_id=$1',[bot]);
  const [version,kid,iv,tag,data] = saved.split('.');
  assert(version==='v1' && kid==='k1');
  const decipher=createDecipheriv('aes-256-gcm',mounted,Buffer.from(iv,'base64url'));
  decipher.setAuthTag(Buffer.from(tag,'base64url'));
  decipher.setAAD(Buffer.from(JSON.stringify(['w25','v1','k1',...owner,'independent','1',rev,hex(box)])));
  assert(Buffer.concat([decipher.update(Buffer.from(data,'base64url')),decipher.final()]).toString()===url);
  const baseline = posts.length;
  const noPost = async (opts={}) => {
    const output = await mail(a.app,opts);
    await idle();
    assert(output.value.ingested);
    assert.equal(posts.length,baseline);
    return output;
  };
  const water = await scalar("SELECT to_char(enabled_from AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM bot_inbound_webhooks");
  await noPost({email:{created_at:water}});
  await noPost({data:{created_at:water}});
  await noPost({eventTime:water});
  writeFileSync(keyPath,randomBytes(32));
  await noPost();
  writeFileSync(keyPath,mounted);
  for (const bad of ['v0'+saved.slice(2), saved+'.', saved.slice(0,15)+'!'+saved.slice(16)]) {
    await sql('UPDATE bot_inbound_webhooks SET url_box=$1',[bad]);
    await noPost();
  }
  await sql('UPDATE bot_inbound_webhooks SET url_box=$1',[saved]);
  await sql('UPDATE bot_gateway_credentials SET expires_at=clock_timestamp()');
  await noPost();
  await adminCall('PUT',409);
  await sql('UPDATE bot_gateway_credentials SET expires_at=NULL');
  await sql('UPDATE bot_identities SET fencing_epoch=2 WHERE bot_id=$1',[bot]);
  await noPost();
  await sql('UPDATE bot_identities SET fencing_epoch=1 WHERE bot_id=$1',[bot]);
  await sql("UPDATE bot_identities SET binding_meta_json='{\"status\":\"unbound\"}' WHERE bot_id=$1",[bot]);
  await noPost();
  await sql('UPDATE bot_identities SET binding_meta_json=NULL WHERE bot_id=$1',[bot]);
  await sql('UPDATE bot_gateway_credentials SET revoked_at=clock_timestamp()');
  await noPost();
  await adminCall('POST',409);
  await sql('UPDATE bot_gateway_credentials SET revoked_at=NULL');
  delete env.BFF_W25_KEY_V1_FILE;
  await noPost();
  await adminCall('PUT',503);
  assert.equal((await adminCall('PATCH',200)).masked,'********');
  assert.equal((await adminCall('DELETE',200)).masked,null);
  await noPost();
  env.BFF_W25_KEY_V1_FILE = keyPath;
  await adminCall('PUT',200);
  await sleep(5);
  await positive(a);
  report('binding',{ aad:true, watermarkEquality:3, missingOrBadKey:2, tamper:3, revoked:1, disabled:1 });



  await sql("INSERT INTO tenants_legal_entities VALUES ('other_t','other_l','Other','other.example.test','local')");
  await sql(`INSERT INTO bot_identities(bot_id,internal_agent_id,tenant_id,legal_entity_id,project_id,
      name,role_label,mailbox_address,lifecycle_state,approver,since_label,national_aic_json,acps_sandbox_json,e2_public_card_json)
    VALUES ('outside','outside','other_t','other_l','other_p','Outside','dev','outside@other.example.test',
      'active','manager','dev','{}','{}','{}')`);
  for (const method of ['GET','PUT','PATCH','POST','DELETE']) {
    await adminCall(method,404,{path:urlBase.replace(bot,'outside')});
  }
  await sql(`INSERT INTO bot_gateway_credentials(credential_id,bot_id,tenant_id,legal_entity_id,project_id,
    token_sha256,token_hint,fencing_epoch,issued_by) VALUES
    ('foreign','outside','other_t','other_l','other_p',$1,'****',1,'manager')`,[hex(random())]);
  await sql(`INSERT INTO bot_inbound_webhooks(bot_id,tenant_id,legal_entity_id,project_id,credential_id,enabled_from,url_box)
    SELECT 'outside','other_t','other_l','other_p','foreign',enabled_from,url_box
      FROM bot_inbound_webhooks WHERE bot_id=$1`,[bot]);
  const beforeMove = posts.length;
  await mail(a.app,{email:{to:['outside@other.example.test']},data:{to:['outside@other.example.test']}});
  await idle();
  assert.equal(posts.length,beforeMove);
  assert.equal(await scalar("SELECT last_error_category FROM bot_inbound_webhooks WHERE bot_id='outside'"),'key');
  await sql("DELETE FROM bot_inbound_webhooks WHERE bot_id='outside'");

  faulty='capture';
  const verifiable=await mail(a.app);
  const proof=offers.at(-1);
  assert.equal(proof.provider,verifiable.p);
  faulty='';
  const beforeProof=await count();
  // A missing owner cannot acquire the Bot row. A matching owner is not a grant.
  for (const timing of ['before-lock','after-lock']) {
    const copy=structuredClone(proof);
    const move=()=>sql('UPDATE mail_messages SET outgoing=true WHERE message_id=$1',[copy.messageId]);
    marks.set(copy,{wave:timing,seq:1,afterLock:timing==='after-lock'?move:undefined});
    if (timing==='before-lock') await move();
    try {
      normalOffer.call(main,copy);
      await waitFor(()=>!main.active.size,'owner-change');
      const denied=await inspectSample(timing,1,verifiable);
      const st=samples.find(s=>s.wave===timing);
      const early=timing==='before-lock';
      assert.equal(denied.claim,409);
      assert.equal(st.txn,'rollback');
      assert.equal(st.sql.find(e=>e.kind==='bot-lock').rows,early?0:1);
      if (early) assert.deepEqual(st.sql.map(e=>e.kind),['BEGIN','bot-lock','ROLLBACK']);
      else assert.equal(st.sql.find(e=>e.kind==='visibility').rows,0);
      assert.equal(await count(),beforeProof);
      assert.equal(posts.length,beforeMove);
    } finally {
      await sql('UPDATE mail_messages SET outgoing=false WHERE message_id=$1',[copy.messageId]);
    }
  }
  const messageCreated=await scalar('SELECT created_at::text FROM mail_messages WHERE message_id=$1',[proof.messageId]);
  const checkBlocked = async () => {
    normalOffer.call(main,structuredClone(proof));
    await waitFor(()=>!main.active.size,'evidence');
    assert.equal(await count(),beforeProof);
    assert.equal(posts.length,beforeMove);
  };
  await sql('UPDATE mail_messages SET created_at=(SELECT enabled_from FROM bot_inbound_webhooks) WHERE message_id=$1',
    [proof.messageId]);
  await checkBlocked();
  await sql('UPDATE mail_messages SET created_at=$2 WHERE message_id=$1',[proof.messageId,messageCreated]);
  const threadBase=await scalar('SELECT row_to_json(t) FROM mail_threads t WHERE thread_id=$1',[proof.threadId]);
  for (const change of [
    "bot_id='other'", "mailbox_id='mbx_default'", "messages_json='[]'",
    'messages_json=messages_json||messages_json', "internal_forward_meta_json='{}'",
  ]) {
    await sql('UPDATE mail_threads SET '+change+' WHERE thread_id=$1',[proof.threadId]);
    await checkBlocked();
    await sql(`UPDATE mail_threads SET bot_id=$2, mailbox_id=$3, messages_json=$4, internal_forward_meta_json=NULL
      WHERE thread_id=$1`,[proof.threadId,bot,threadBase.mailbox_id,JSON.stringify(threadBase.messages_json)]);
  }
  await adminCall('PUT',200);
  await checkBlocked();
  report('scope',{wrongScope:5,movedCiphertext:0,blockedEvidence:7});

  const failedStatus = () => scalar('SELECT last_error_category FROM bot_inbound_webhooks WHERE bot_id=$1',[bot]);
  const resetTest = () => sql("UPDATE bot_inbound_webhooks SET last_test_at=clock_timestamp()-interval '61 seconds'");
  const sendFailure = async expected => {
    const sent = await mail(a.app);
    assert(sent.value.ingested);
    await idle();
    const category=await failedStatus();
    if (category!==expected) report('mismatch',{category,expected,elapsed:now()-starts.get(sent.p)});
    assert.equal(category,expected);
    return sent;
  };
  const gateBase = posts.length;
  const allow = env.BFF_W25_SANDBOX_ALLOW;
  for (const variant of ['mixed','off','no-list','production','drift','wrong-path']) {
    if (variant==='mixed') records = [ip,'203.0.113.5'];
    if (variant==='drift') records = ['203.0.113.5'];
    if (variant==='off') env.BFF_W25_SANDBOX = '0';
    if (variant==='no-list') env.BFF_W25_SANDBOX_ALLOW='[]';
    if (variant==='wrong-path') env.BFF_W25_SANDBOX_ALLOW=allow.replace('/events','/event');
    if (variant==='production') env.NODE_ENV = 'production';
    if (variant==='production') {
      const limit = new Deadline();
      try {
        await assert.rejects(target(url,limit),err=>err==='policy');
      } finally {
        limit.cancel();
      }
    } else {
      await adminCall('PUT',422);
      await resetTest();
      assert.equal((await adminCall('POST',200)).lastErrorCategory,'policy');
      await sendFailure('policy');
    }
    records=[ip];
    env.NODE_ENV = 'test';
    env.BFF_W25_SANDBOX = '1';
    env.BFF_W25_SANDBOX_ALLOW = allow;
  }
  const wrongName = 'wrong.example.test';
  env.BFF_W25_SANDBOX_ALLOW = allow.replace(host,wrongName);
  await adminCall('PUT',200,{body:{url:url.replace(host,wrongName)}});
  await resetTest();
  assert.equal((await adminCall('POST',200)).lastErrorCategory,'tls');
  await sendFailure('tls');
  assert.equal(posts.length,gateBase);
  env.BFF_W25_SANDBOX_ALLOW=allow;
  await adminCall('PUT',200);
  await sleep(4);
  for (const [status,category] of [[302,'redirect'],[429,'http'],[503,'http'],['disconnect','network']]) {
    const size = posts.length;
    mode=status;
    const bad = await sendFailure(category);
    await mail(b.app,{p:bad.p});
    assert.equal(posts.length,size+1);
    const view = await adminCall('GET',200);
    assert.equal(view.lastStatus,typeof status==='number'?status:null);
  }
  mode=204;
  report('transport',{ policyVariants:6, certMismatch:1, leaked:0, statuses:[302,429,503,null], redirects:0 });

  const frozen = posts.length;
  const checkWrite = async app => {
    const writes = threadWrites, inserted = insertions;
    const result = await mail(app);
    assert.equal(threadWrites,writes+1);
    assert.equal(insertions,inserted+1);
    assert(result.value.ingested);
    const expected = 'msg_in_' + hex([...scope,result.p,result.id].join(':')).slice(0,12);
    assert.equal(result.value.messageId,expected);
    await idle();
    assert.equal(posts.length,frozen);
    return result;
  };
  for (const flag of ['0','1']) {
    env.BFF_W25_ENABLED=flag;
    if (flag==='1') env.BFF_BOT_INBOUND_WEBHOOK_MAP_JSON = JSON.stringify({[box]:url});
    const isolated = await instance(receiving);
    assert(!isolated.inboundMailNotifier);
    await checkWrite(isolated.app);
    await close(isolated);
    delete env.BFF_BOT_INBOUND_WEBHOOK_MAP_JSON;
  }
  await sql('REVOKE INSERT ON internal_idempotency_keys FROM '+role);
  const failedClaim = await checkWrite(a.app);
  await sql('GRANT INSERT ON internal_idempotency_keys TO '+role);
  await mail(b.app,{p:failedClaim.p});
  assert.equal(posts.length,frozen);
  const keyCount = await count();
  await sql('REVOKE SELECT ON bot_inbound_webhooks FROM '+role);
  const failedConfig = await checkWrite(b.app);
  await adminCall('GET',503);
  await sql('GRANT SELECT ON bot_inbound_webhooks TO '+role);
  await mail(a.app,{p:failedConfig.p});
  await idle();
  assert.equal(posts.length,frozen);
  assert.equal(await count(),keyCount);
  report('isolation',{ off:1, conflict:1, unavailable:1, configuration:1, originalIds:true, additionalWrites:0 });

  let unlock, atGate;
  const hold = new Promise(resolve=>{unlock=resolve;});
  const reached = new Promise(resolve=>{atGate=resolve;});
  const prev = WebhookStore.prototype.run;
  WebhookStore.prototype.run = async function (op,...args) {
    if (op.delivery && op.revision && !op.result) {
      atGate();
      await hold;
    }
    return prev.call(this,op,...args);
  };
  const blocked = await mail(a.app);
  await Promise.race([reached,sleep(1500).then(()=>{throw Error('gate');})]);
  await adminCall('PUT',200,{server:b});
  unlock();
  await idle();
  WebhookStore.prototype.run=prev;
  await mail(a.app,{p:blocked.p});
  assert.equal(posts.length,frozen);
  assert.equal((await adminCall('GET',200)).lastStatus,null);

  mode='hang';
  const stalled = await mail(a.app);
  await waitFor(()=>posts.length===frozen+1,'pending receipt');
  assert(a.pools.every(pool=>pool.waitingCount===0 && pool.idleCount===pool.totalCount));
  await adminCall('PATCH',200,{server:b});
  await idle();
  const late = await adminCall('GET',200);
  assert(!late.enabled && late.lastStatus===null && late.lastErrorCategory===null);
  const end = snapshots.get(stalled.p).done;
  await adminCall('PUT',200);
  mode=204;
  await sleep(4);
  const noRetry = posts.length;
  await mail(a.app,{p:stalled.p});
  assert.equal(posts.length,noRetry);
  records=null;
  const lost = await sendFailure('timeout');
  records=[ip];
  assert.equal(posts.length,noRetry);
  assert(end-starts.get(stalled.p)<=3000 && snapshots.get(lost.p).done-starts.get(lost.p)<=3000);
  report('deadline',{ readMs:end-starts.get(stalled.p),dnsMs:snapshots.get(lost.p).done-starts.get(lost.p),
    checkedOut:0,lateOverwrite:0,retarget:0 });

  faulty='capture';
  const backlog = [];
  for (let i=0;i<37;i++) {
    await mail(a.app);
    backlog.push(offers.at(-1));
  }
  faulty='';
  const beforeDrop = main.dropped;
  mode='hang';
  for (const item of backlog) normalOffer.call(main,item);
  assert.equal(main.active.size,4);
  assert.equal(main.pending.size,32);
  assert.equal(main.dropped,beforeDrop+1);
  await waitFor(()=>posts.length===noRetry+4,'parallel');
  assert(a.pools.every(pool=>pool.idleCount===pool.totalCount && !pool.waitingCount));
  await waitFor(()=>!main.active.size && !main.pending.size,'drained',7000);
  const durations = backlog.slice(0,4).map(x=>snapshots.get(x.provider).done-starts.get(x.provider));
  assert(durations.every(n=>n>0 && n<=3000));
  assert(!posts.some(p=>p.event.deliveryId===delivery(backlog.at(-1).provider)));
  mode=204;
  const beforeBurst=posts.length;
  await Promise.all([mail(a.app),mail(a.app)]);
  await idle();
  assert.equal(posts.length,beforeBurst+2);
  report('queue',{initial:37, active:4, waiting:32, dropped:main.dropped-beforeDrop,
    durations,final:main.active.size+main.pending.size, recovered:2 });


  for (const moment of ['before','after','receipt']) {
    const p = challenge();
    const id = challenge();
    const time = new Date().toISOString();
    const firstCount = posts.length;
    const firstKeys = await count();
    const child = fork(new URL('./wave25-interrupt.mjs',import.meta.url), [], {
      execArgv:['--import','tsx'],windowsHide:true,stdio:['ignore','ignore','ignore','ipc'],
      env:{
        SystemRoot:env.SystemRoot,PATH:env.PATH,TEMP:temp,TMP:temp,NODE_ENV:'test',
        NODE_EXTRA_CA_CERTS:env.NODE_EXTRA_CA_CERTS, BFF_W25_ENABLED:'1',
        BFF_W25_SANDBOX:'1',BFF_W25_SANDBOX_ALLOW:allow,BFF_W25_KEY_V1_FILE:keyPath,
      },
    });
    let marker;
    child.on('message',m=>{marker=m;});
    const ended = once(child,'exit');
    try {
      child.send({
        connection:`postgresql://${role}:${secret}@${local}:55432/${database}`,
        signer:'whsec_'+signer.toString('base64'),receiving,moment,port:dns.address().port,
      });
      await waitFor(()=>marker?.address,'child startup',10000);
      assert(new URL(marker.address).hostname===local);
      const body = JSON.stringify({type:'email.received',created_at:time,data:{to:[box],email_id:p}});
      const ts = String(Math.floor(Date.now()/1000));
      const sig = createHmac('sha256',signer).update(id+'.'+ts+'.'+body).digest('base64');
      inbound.set(p,{id:p,from:'test@remote.example.test',subject:p,text:'test',to:[box],created_at:time});
      mode='hang';
      const sent = fetch(marker.address+route,{
        method:'POST',body,redirect:'error',signal:AbortSignal.timeout(6000),
        headers:{'Content-Type':'application/json','svix-id':id,'svix-timestamp':ts,'svix-signature':'v1,'+sig},
      }).then(r=>r.text()).catch(()=>null);
      await waitFor(()=>moment==='receipt'?posts.length===firstCount+1:marker===moment,'transition',5500);
      child.kill('SIGKILL');
      await ended;
      await sent;
    } finally {
      if (child.exitCode===null && child.signalCode===null) child.kill('SIGKILL');
      await ended;
      mode=204;
    }
    const wanted='msg_in_'+hex([...scope,p,id].join(':')).slice(0,12);
    const rows=Number(await scalar('SELECT count(*) FROM mail_messages WHERE message_id=$1',[wanted]));
    assert.equal(rows,moment==='before'?0:1);
    await sleep(80);
    const delta=moment==='receipt'?1:0;
    assert.equal(posts.length-firstCount,delta);
    assert.equal((await count())-firstKeys,delta);
    report('abrupt',{moment,rows,post:delta,keys:delta});
  }

  const sample = async (wave,hook,server=a) => {
    const task = server===a ? main : second;
    const prior = task.db.run;
    let reached = false;
    if (hook) {
      task.db.run = async function (op,...args) {
        if (op.delivery && op.revision && !op.result) {
          reached = true;
          return hook(args,()=>prior.call(this,op,...args));
        }
        return prior.call(this,op,...args);
      };
    }
    try {
      const p = challenge();
      inflight.set(p,{wave,seq:1});
      const out = await mail(server.app,{p});
      await waitFor(()=>!task.active.size && !task.pending.size,'sample',4200);
      assert(out.value.ingested && (!hook || reached));
      const result = await inspectSample(wave,1,out);
      assert.equal(result.committed,1);
      assert(result.originalId && result.msg.release <= result.msg.offer);
      return out;
    } finally {
      task.db.run = prior;
    }
  };
  await plans({sql,pool:a.pools[0],captured:capturedChecks,sample,posts,stages:samples,count});

  await shortSave({main,pool:a.pools[0],adminCall,scalar,posts});
  await changes({a,b,mail,adminCall,sql,scalar,main,posts,waitFor,resetTest,
    mode:value=>{mode=value;},challenge,hex,bot,scope,sample,stages:samples,offers,
    afterRemote:()=>checkouts({a,b,sample,posts,main,second,stages:samples,waitFor})});

  const row = await scalar("SELECT row_to_json(w)::text FROM bot_inbound_webhooks w WHERE bot_id=$1",[bot]);
  assert(!row.includes(url.split('/').at(-1)) && !row.includes(responseMarker));
  assert(!row.includes(mounted.toString('hex')));
  const logs = await scalar("SELECT coalesce(string_agg(payload_json::text,''),'') FROM audit_event_chain");
  assert(!logs.includes(url.split('/').at(-1)) && !logs.includes(responseMarker));
  assert(peerOK);
  assert.equal(proxyHits,0);
  report('delivery',{ posts:posts.length, dnsQueries, proxyHits, pulls, threadWrites, insertions, keys:await count() });
}

const originalWrite = process.stdout.write.bind(process.stdout);
let leak = false;
const forbidden = [url, url.split('/').at(-1).split('?')[0], url.split('=').at(-1), responseMarker,
  token,secret,mounted.toString('base64'),mounted.toString('hex'),signer.toString('base64')];
process.stdout.write = function (chunk, ...args) {
  if (hot && light) {
    assert(scans.length<2048 && chunk.length<65536);
    scans.push(chunk);
    const cb=args.at(-1);
    if (typeof cb==='function') cb();
    return true;
  }
  const started = hot && performance.now();
  if (forbidden.some(s => String(chunk).includes(s))) {
    leak = true;
    return true;
  }
  if (hot && overhead.length<2048) overhead.push([started,performance.now()]);
  if (String(chunk).startsWith('{"name"')) return originalWrite(chunk,...args);
  const cb = args.at(-1);
  if (typeof cb === 'function') cb();
  return true;
};

async function cleanup() {
  if (hot) drained('unfinished',[]);
  const probe = await stopProbe(temp).then(()=>true,()=>false);
  resume();
  for (const obj of [...instances]) await close(obj);
  for (const s of servers) {
    s.closeAllConnections();
    await new Promise(resolve => s.close(resolve));
  }
  try { dns.close(); } catch {}
  if (keyMade) unlinkSync(keyPath);
  await db.end();
  try {
    if (created) await master.query('DROP DATABASE '+database);
    if (granted) await master.query('DROP ROLE '+role);
    if (created) {
      const result = await master.query(
        'SELECT datname FROM pg_database WHERE datname=$1 UNION ALL SELECT rolname FROM pg_roles WHERE rolname=$2',
        [database,role]);
      assert.equal(result.rowCount,0);
      report('cleanup',{ remaining:result.rowCount, servers:servers.filter(s=>s.listening).length, leak });
    }
  } finally {
    await master.end();
    assert(probe);
  }
}

function failed(e) {
  const line = String(e?.stack).match(/wave25-(?:isolated|repair)\.mjs:\d+/)?.[0];
  report('failure',{line,code:/^[A-Z0-9_]+$/.test(e?.code)?e.code:'unknown',
    actual:typeof e?.actual === 'number'?e.actual:undefined,
    expected:typeof e?.expected === 'number'?e.expected:undefined});
  process.exitCode = 1;
}

try {
  await init();
  await startProbe({host:local,port:55432,user:role,password:secret,database},anchor);
  await exercise(await networks());
  assert.equal(leak,false);
} catch (e) {
  failed(e);
} finally {
  await cleanup().catch(failed);
}
