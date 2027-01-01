import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { getEventListeners } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';

const digest = data => createHash('sha256').update(data).digest('hex');
const index = 'idx_principals_tenant_legal_corp_email_lower';
const objects = ['bot_inbound_webhooks', index];
const report = (name, data) => console.log(JSON.stringify({ name, ...data }));
const ms = started => +(performance.now() - started).toFixed(3);
const known = e => /^[A-Z0-9]{5}$/.test(e?.code) ? e.code : null;

// Disposable test schemas only. The release runner and seed process are separate controls.
export async function lifecycle(db, scripts) {
  assert.equal(scripts.length, 10);
  assert.equal(digest(scripts[8]), 'aaf1cf4578c3a356a73e86cafdb056cd4263387c843a032fdc67af8518f83f8e');
  assert.equal(digest(scripts[9]), '99bb5f25737e1f5f880564e0bc3ac5e3945af7c7ce9b54cef0a53519070d0e6c');
  const conn = async schema => {
    const c = await db.connect();
    try {
      await c.query('SET search_path TO ' + schema);
      const [guard] = (await c.query(`SELECT current_schema() AS s, current_database() AS d,
          current_setting('server_version_num') AS v, inet_server_port() AS port`)).rows;
      assert.equal(guard.s, schema);
      assert(guard.v === '160016' && guard.port === 55432 && /^wh_test_[a-f0-9]{16}$/.test(guard.d));
      await c.query("SET lock_timeout='50ms'; SET statement_timeout='3s'");
      return c;
    } catch (e) {
      c.release(true);
      throw e;
    }
  };
  const describe = async (c, v) => {
    const name = objects[v - 9];
    const { rows: [obj] } = await c.query(
      'SELECT oid::text AS id FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relname=$1', [name]);
    if (!obj) return null;
    if (v === 10) {
      const [row] = (await c.query(`SELECT indisvalid, indisready, indisunique, indnkeyatts,
        indrelid='principals'::regclass AS correct_table, pg_get_indexdef(indexrelid,1,true) AS first,
        pg_get_indexdef(indexrelid,2,true) AS second, pg_get_indexdef(indexrelid,3,true) AS expr,
        pg_get_expr(indpred,indrelid,true) AS predicate, pg_get_indexdef(indexrelid) AS definition
        FROM pg_index WHERE indexrelid=$1`,[obj.id])).rows;
      assert(row.indisvalid && row.indisready && row.correct_table && !row.indisunique);
      assert.deepEqual([row.indnkeyatts,row.first,row.second,row.expr,row.predicate],
        [3,'tenant_id','legal_entity_id','lower(corp_email)','corp_email IS NOT NULL']);
      return { ...obj, ...row };
    }
    const cols = (await c.query(`SELECT attname,format_type(atttypid,atttypmod),attnotnull
      FROM pg_attribute WHERE attrelid=$1 AND attnum>0 AND NOT attisdropped ORDER BY attnum`,[obj.id])).rows;
    const constraints = (await c.query(`SELECT contype,pg_get_constraintdef(oid) AS def
      FROM pg_constraint WHERE conrelid=$1 ORDER BY contype,def`,[obj.id])).rows;
    assert.equal(cols.length, 12);
    assert.equal(cols[5].format_type,'xid8');
    assert.deepEqual(constraints.map(q=>q.contype),['c','c','c','c','f','f','f','p']);
    return { ...obj, structure:digest(JSON.stringify([cols,constraints])) };
  };
  const visit = async (c,v,resume=false) => {
    const [record] = (await c.query('SELECT * FROM fixture_versions WHERE version=$1',[v])).rows;
    const bytes = scripts[v-1];
    const hash = digest(bytes);
    const [item] = (await c.query('SELECT to_regclass($1) IS NOT NULL AS live',[objects[v-9]])).rows;
    if (resume) {
      assert(v===10 && record.state==='pending' && record.hash===hash && !item.live);
      await c.query("UPDATE fixture_versions SET prior='55P03-verified-absent' WHERE version=10");
    } else if (record) {
      if (record.state !== 'complete' || record.hash !== hash || !item.live ||
          record.snapshot !== JSON.stringify(await describe(c,v))) throw Error('unverified');
      return 'verified-skip';
    }
    if (item.live) throw Error('unknown');
    if (!resume) await c.query("INSERT INTO fixture_versions(version,hash,state) VALUES ($1,$2,'pending')",[v,hash]);
    const res = await c.query(bytes.toString());
    assert.equal(Array.isArray(res) ? res.at(-1).command : res.command, v===9?'COMMIT':'CREATE');
    const state = await describe(c,v);
    assert(state);
    await c.query("UPDATE fixture_versions SET state='complete', snapshot=$2 WHERE version=$1",
      [v,JSON.stringify(state)]);
    report('physical',{ schema:(await c.query('SELECT current_schema() AS s')).rows[0].s,v,hash,...state,id:undefined });
    return 'applied';
  };
  await db.query('CREATE SCHEMA upgrade');
  for (const schema of ['public','upgrade']) {
    let c = await conn(schema);
    try {
      await c.query('CREATE TABLE fixture_versions(version int primary key, hash text, state text, snapshot text, prior text)');
      for (const body of scripts.slice(0,8)) await c.query(body.toString());
      if (schema === 'upgrade') {
        await c.query("INSERT INTO tenants_legal_entities VALUES ('legacy','entity','Dev','legacy.example.test','local')");
        c.release(true);
        c = null;
        c = await conn(schema);
      }
      await c.query('SELECT pg_advisory_lock(512510)');
      if (schema === 'upgrade') {
        for (const v of [9,10]) {
          await c.query('BEGIN');
          await c.query('CREATE TABLE ' + objects[v-9] + ' (a int)');
          await assert.rejects(visit(c,v), /unknown/);
          await c.query('ROLLBACK');
          report('unknown',{v,executions:0});
        }
      }
      assert.equal(await visit(c,9),'applied');
      const original = await describe(c,9);
      if (schema === 'upgrade') {
        const blocker = await conn(schema);
        let fault;
        try {
          await blocker.query('BEGIN');
          await blocker.query('LOCK TABLE principals IN ROW EXCLUSIVE MODE');
          const exclusive = (await blocker.query('SELECT pg_try_advisory_lock(512510) AS got')).rows[0].got;
          assert.equal(exclusive,false);
          const t = performance.now();
          await visit(c,10).catch(e => { fault = known(e); });
          report('migration-interrupt',{fault,ms:ms(t),exclusive,lockMs:50});
          assert.equal(fault,'55P03');
          await assert.rejects(visit(c,10), /unverified/);
        } finally {
          await blocker.query('ROLLBACK');
          blocker.release(true);
        }
        assert.deepEqual(await describe(c,9),original);
        assert.equal(await describe(c,10),null);
        assert.equal(await visit(c,9),'verified-skip');
        // Only this known lock failure with no index may be cleared for the supervised continuation.
      }
      assert.equal(await visit(c,10,schema === 'upgrade'),'applied');
      const physical = await describe(c,10);
      c.release(true);
      c = null;
      c = await conn(schema);
      await c.query('SELECT pg_advisory_lock(512510)');
      const second = [await visit(c,9),await visit(c,10)];
      assert.deepEqual(second,['verified-skip','verified-skip']);
      await c.query('BEGIN');
      await c.query("UPDATE fixture_versions SET hash='mismatch' WHERE version=10");
      await assert.rejects(visit(c,10), /unverified/);
      await c.query('ROLLBACK');
      assert.deepEqual(await describe(c,9),original);
      assert.deepEqual(await describe(c,10),physical);
      const legacy = (await c.query('SELECT * FROM tenants_legal_entities')).rowCount;
      report('migration-restart',{schema,second,legacy,retained:true,mismatchStopped:true});
      assert.equal(legacy,schema==='public'?0:1);
    } finally {
      c?.release(true);
    }
  }
}

// Capture only the two real query configurations for a newly signed sample.
// The driver rebinds each captured argument vector on the restricted pool.
export async function plans({sql, pool, captured, sample, posts, stages, count}) {
  await sql(`INSERT INTO tenants_legal_entities VALUES
    ('tenant','second','B','sibling.example.test','local'),
    ('second','entity','C','tenant.example.test','local')`);
  await sql(`INSERT INTO principals (principal_id,user_id,tenant_id,legal_entity_id,username,password_hash,
      display_name,title,avatar_text,primary_role,roles,authorized_project_ids,mailbox_id,mailbox_address,corp_email)
    SELECT k,k,CASE WHEN i>55000 THEN 'second' ELSE 'tenant' END,
      CASE WHEN i>50000 AND i<=55000 THEN 'second' ELSE 'entity' END,
      k,'unused',k,'Dev','T','operator','{operator}','{project}',k,k||'@staff.example.test',
      CASE WHEN i IN (50001,55001) THEN 'SENDER@remote.example.test'
        WHEN i%5=0 THEN null ELSE 'Corp'||i||'@company.example.test' END
      FROM generate_series(1,60000) i CROSS JOIN LATERAL (SELECT 'staff'||i AS k) q`);
  await sql('ANALYZE principals');
  const [sizes] = await sql(`SELECT count(*)::int AS total,
    count(*) FILTER (WHERE tenant_id='tenant' AND legal_entity_id='entity')::int AS local,
    count(*) FILTER (WHERE corp_email IS NULL)::int AS missing,
    count(*) FILTER (WHERE lower(corp_email)='sender@remote.example.test')::int AS external
    FROM principals`);
  report('population',sizes);
  assert.deepEqual(sizes,{total:60005,local:50005,missing:12000,external:2});
  const before = posts.length;
  const initial = await count();
  const good = await sample('plans');
  const real = stages.filter(s=>s.wave==='plans');
  assert.equal(captured.length,2);
  const c = await pool.connect();
  try {
    const settings = (await c.query(`SELECT name,setting,boot_val,source FROM pg_settings
      WHERE name IN ('enable_seqscan','enable_indexscan','enable_bitmapscan','enable_indexonlyscan','plan_cache_mode')
      ORDER BY name`)).rows;
    report('planner',{settings});
    assert.equal(settings.length,5);
    assert(settings.every(s=>s.setting===s.boot_val));
    for (const [i, {phase,text,values}] of captured.entries()) {
      const {rows} = await c.query('EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) '+text,values);
      const plan = rows[0]['QUERY PLAN'][0];
      const nodes = [];
      function traverse(node) {
        nodes.push(node);
        node.Plans?.forEach(traverse);
      }
      traverse(plan.Plan);
      const tree = JSON.parse(JSON.stringify(plan,(_key,value)=>typeof value==='string' ?
        value.replace(/'(?:''|[^'])*'/g,"'<parameter>'") : value));
      const scans = nodes.filter(n=>n['Relation Name']==='principals');
      const match = nodes.find(n=>n['Index Name']===index);
      const row = real[i];
      const lock = row.sql.find(q=>q.kind==='bot-lock');
      const check = row.sql.find(q=>q.kind==='visibility');
      const summary = {phase,statement:digest(text),parameters:values.length,
        realMs:row.totalMs,lockedUpperMs:+(row.released-lock.begin).toFixed(3),
        checkMs:+(check.end-check.begin).toFixed(3),finished:row.txn,
        hits:match?.['Shared Hit Blocks'],reads:match?.['Shared Read Blocks'],
        rows:match?.['Actual Rows'],loops:match?.['Actual Loops'],ms:plan['Execution Time'],
        scans:scans.map(n=>n['Node Type'])};
      report('explain',{...summary,plan:tree});
      report('point',summary);
      assert.equal(phase,['claim','final'][i]);
      assert.equal(phase,row.phase);
      assert.equal(row.txn,'commit');
      assert(row.totalMs<150 && summary.lockedUpperMs<150);
      assert.equal(plan.Plan['Actual Rows'],1);
      assert(scans.length>=2 && scans.every(n=>n['Node Type'].includes('Index') || n['Node Type']==='Bitmap Heap Scan'));
      assert(match && match['Actual Rows']===0 && match['Actual Loops']===1);
      for(const part of ['tenant_id =','legal_entity_id =','lower(corp_email) =']) {
        assert(match['Index Cond'].includes(part));
      }
    }
  } finally {
    c.release();
    captured.length=0;
  }
  const firstDelta = posts.length-before;
  const hit = "UPDATE principals SET corp_email='SENDER@remote.example.test' WHERE principal_id='staff5'";
  const clear = 'UPDATE principals SET corp_email=null WHERE principal_id=\'staff5\'';
  await sql(hit);
  await sample('same-domain');
  await sql(clear);
  await sample('changed-domain',async(_args,resume)=>{ await sql(hit); return resume(); });
  await sql(clear);
  await sample('null-domain');
  const rows = stages.filter(s=>['same-domain','changed-domain','null-domain'].includes(s.wave));
  const deltas = [firstDelta,posts.length-before,(await count())-initial];
  report('corp',{deltas,crossScope:posts[before]?.event.messageId===good.value.messageId,
    checks:rows.map(q=>[q.wave,q.phase,q.outcome])});
  assert.deepEqual(deltas,[1,2,3]);
  assert.equal(posts[before].event.messageId,good.value.messageId);
  assert.deepEqual(rows.map(q=>q.outcome),[409,'ok',409,'ok','ok','ok']);
}

export async function checkouts({a, b, sample, posts, main, second, stages, waitFor}) {
  const before = posts.length;
  for (const wave of ['tail','cancel','shutdown']) {
    const owner = wave==='shutdown' ? b : a;
    const service = owner===b ? second : main;
    const [pool] = owner.pools;
    let evidence;
    let closing;
    await sample(wave,async ([ready,signal,end],resume)=>{
      assert(ready);
      const clients = [];
      try {
        clients.push(await pool.connect());
        clients.push(await pool.connect());
        if (wave==='tail') await sleep(Math.max(0,end-performance.now()-100));
        const remaining = +(end-performance.now()).toFixed(3);
        const t = performance.now();
        const prior = getEventListeners(signal,'abort').length;
        const task = resume().then(()=>0,e=>e);
        const waiting = pool.waitingCount;
        const triggered = ms(t);
        if (wave==='cancel') service.cancel('bot_sample');
        if (wave==='shutdown') closing = owner.app.close();
        const code = await task;
        const rejected = ms(t);
        evidence = {wave,remaining,waiting,code,triggered,rejected,
          aborted:signal.aborted,prior,listeners:getEventListeners(signal,'abort').length};
        throw code;
      } finally {
        for (const client of clients) client.release();
      }
    },owner);
    if (closing) await closing;
    await waitFor(()=>pool.waitingCount===0 && pool.totalCount===pool.idleCount,'pending checkout');
    const row = stages.find(x=>x.wave===wave && x.phase==='final');
    report('checkout',{...evidence,began:row?.sql.length,acquired:row?.acquired,released:row?.released,
      state:row?.state,waitTimeout:row?.waitTimeout??false,posts:posts.length-before,
      active:service.active.size,waitingAfter:pool.waitingCount,held:pool.totalCount-pool.idleCount,
      subscribers:owner.store.invalidations.size});
    assert.equal(evidence.code,503);
    assert.equal(row.sql.length,0);
    assert.equal(posts.length,before);
    assert.equal(service.active.size,0);
    assert(evidence.rejected<150);
    if (wave==='tail') {
      assert(evidence.remaining>0 && evidence.remaining<150 && !evidence.aborted);
      assert.equal(evidence.waiting,0);
      assert.equal(row.request,undefined);
      assert.equal(evidence.listeners,evidence.prior);
    } else {
      assert.equal(evidence.waiting,1);
      assert(evidence.aborted && evidence.listeners<=evidence.prior);
      if (wave==='cancel') assert(row.released>=row.acquired && row.acquired!==null && row.released!==null);
      if (wave==='shutdown') assert.equal(owner.store.invalidations.size,0);
    }
  }
}

export async function changes({a,b,mail,adminCall,sql,scalar,main,posts,waitFor,resetTest,mode,
  challenge,hex,bot,scope,sample,stages,offers,afterRemote}) {
  const [tenantId,legalEntityId,projectId] = scope;
  const identity = {tenantId,legalEntityId,projectId};
  const issue = async (botId,id=challenge())=>a.store.issueBotGatewayCredentialAtomic({
    ...identity,botId,credentialId:id,tokenSha256:hex(challenge()),tokenHint:'****',
    label:'test',issuedBy:'manager',issuedAt:new Date().toISOString(),fencingEpoch:1,
  });
  const stamp = ()=>new Date().toISOString();
  const stop = ()=>a.store.beginBotRevocationAtomic(identity,bot,stamp());
  const revoke = ()=>a.store.revokeBotGatewayCredentials(identity,bot,stamp());
  const hooks = [];
  const query = a.store.pool.query;
  a.store.pool.query = async function(text,...args) {
    const result = await query.call(this,text,...args);
    if (/UPDATE bot_gateway_credentials\s+SET revoked_at/.test(text)) {
      a.store.commitSeen=result.command==='UPDATE' && result.rowCount===1;
    }
    return result;
  };
  const unregister = [
    a.store.onBotInvalidated(()=>{throw Error('synthetic listener');}),
    a.store.onBotInvalidated(async()=>{throw Error('async listener');}),
    a.store.onBotInvalidated(id=>hooks.push({correct:id===bot,commit:a.store.commitSeen})),
  ];
  const save = async path=>{
    await adminCall('GET',200,{path});
    await adminCall('PUT',200,{path});
    await sleep(8);
  };
  try {
    const before = posts.length;
    let remoteAborted;
    await sample('cross',async([,signal],resume)=>{
      assert.equal(await revoke(),1);
      remoteAborted = signal.aborted;
      return resume();
    },b);
    const auth = stages.find(s=>s.wave==='cross'&&s.phase==='final');
    report('remote',{remoteAborted,code:auth?.outcome,txn:auth?.txn,posts:posts.length-before});
    assert(!remoteAborted && auth.outcome===409 && auth.txn==='rollback' && posts.length===before);
    assert.equal(await revoke(),0);
    assert.equal(hooks.length,1);
    assert((await issue(bot)).ok);
    await save();
    await afterRemote();
    assert((await issue('other')).ok);
    await save('/api/v1/bots/other/inbound-webhook');
    const sibling = ['other@inbox.example.test'];
    const sendSibling = ()=>mail(a.app,{data:{to:sibling},email:{to:sibling}});
    for(const change of ['rotate','revoke','handover']) {
      if (change==='handover') assert((await issue(bot)).ok);
      await save();
      await resetTest();
      const first = posts.length;
      mode('hang');
      const single = await sendSibling();
      await waitFor(()=>posts.length===first+1,'other active');
      for(let i=0;i<3;i++) await mail(a.app);
      await waitFor(()=>posts.length===first+4,'initial slots');
      const queued = await mail(a.app);
      const deferred = await sendSibling();
      const test = adminCall('POST',503).then(()=>true,()=>false);
      await waitFor(()=>posts.length===first+5,'control');
      assert.equal(main.active.size,4);
      assert.equal(main.pending.size,2);
      const work = [...main.active].filter(([,id])=>id===bot).map(([limit])=>limit);
      const other = [...main.active].find(([,id])=>id==='other')[0];
      const control = main.control.limit;
      const n = hooks.length;
      const unused = await scalar("SELECT credential_id FROM bot_gateway_credentials WHERE bot_id=$1 AND revoked_at IS NULL",[bot]);
      let rollback;
      try { await issue(bot,unused); } catch(e) { rollback=known(e); }
      report('rollback',{change,rollback,delta:hooks.length-n,pending:main.pending.size,
        signals:[...work,control,other].filter(l=>l.signal.aborted).length});
      assert(rollback==='23505' && hooks.length===n && main.pending.size===2);
      assert(![...work,control,other].some(l=>l.signal.aborted));
      assert.equal(await scalar('SELECT revoked_at FROM bot_gateway_credentials WHERE credential_id=$1',[unused]),null);
      a.store.commitSeen=false;
      mode(204);
      const start=performance.now();
      if(change==='rotate') assert.equal((await issue(bot)).revokedCount,1);
      if(change==='revoke') assert.equal(await revoke(),1);
      if(change==='handover') assert.equal((await stop()).revokedGatewayCredentialCount,1);
      const notified=ms(start);
      const cancelled=work.filter(l=>l.signal.aborted).length;
      const oldPending=[...main.pending.keys()].filter(d=>d.key[3]===bot).length;
      const managed=await test;
      await waitFor(()=>main.active.size===1 && !main.pending.size && !main.control && posts.length===first+6,'local drain');
      const drained=ms(start);
      const siblingLive=!other.signal.aborted;
      const siblingIds=posts.slice(first).filter(x=>x.event.botId==='other').map(x=>x.event.messageId);
      const late=posts.slice(first).filter(x=>x.event.messageId===queued.value.messageId).length;
      const delta=hooks.length-n;
      const visible = await scalar('SELECT count(*)::int FROM bot_gateway_credentials WHERE credential_id=$1 AND revoked_at IS NOT NULL',[unused]);
      assert.equal(visible,1);
      report('invalidate',{change,visible,notified,drained,cancelled,oldPending,control:control.signal.aborted,
        siblingLive,siblings:siblingIds.length,late,delta,confirmed:hooks.at(-1)?.commit,managed,
        listeners:a.store.invalidations.size});
      assert.equal(delta,1);
      assert(hooks.at(-1).correct && hooks.at(-1).commit);
      assert(managed && control.signal.aborted && siblingLive && cancelled===3 && !oldPending && !late);
      assert.deepEqual(siblingIds,[single.value.messageId,deferred.value.messageId]);
      main.cancel('other');
      await waitFor(()=>!main.active.size,'other cleanup');
      await sleep(60);
      assert.equal(posts.length,first+6);
      if(change==='handover') {
        assert.equal(await stop(),null);
        assert.equal(hooks.length,n+1);
      }
    }
  } finally {
    mode(204);
    a.store.pool.query=query;
    for(const unsubscribe of unregister) unsubscribe();
  }
  assert.equal(a.store.invalidations.size,1);
  report('listeners',{remaining:a.store.invalidations.size,automated:main.active.size,queued:main.pending.size,
    controls:Number(Boolean(main.control)),captured:offers.length});
}

// Save performs DNS before the last DB visit. Keep the original revision on a short budget.
export async function shortSave({main,pool,adminCall,scalar,posts}) {
  const current = ()=>scalar("SELECT revision::text FROM bot_inbound_webhooks WHERE bot_id='bot_sample'");
  const revision = await current();
  await adminCall('GET',200);
  const before = posts.length;
  const prev = main.db.run;
  let outcome;
  main.db.run = async function (op,ready,signal,end) {
    if (!op.save) return prev.call(this,op,ready,signal,end);
    const held=[];
    try {
      held.push(await pool.connect());
      held.push(await pool.connect());
      await sleep(Math.max(0,end-performance.now()-100));
      const t=performance.now();
      const pending=prev.call(this,op,ready,signal,end);
      const waiting=pool.waitingCount;
      const code=await pending.then(()=>0,e=>e);
      outcome={remaining:+(end-t).toFixed(3),waiting,code,aborted:signal.aborted,elapsed:ms(t)};
      throw code;
    } finally {
      for(const client of held) client.release();
    }
  };
  try {
    await adminCall('PUT',503);
    const same=revision===await current();
    report('short-save',{...outcome,same,posts:posts.length-before,control:Number(Boolean(main.control))});
    assert(same && !main.control && posts.length===before);
    assert(outcome.remaining>0 && outcome.remaining<150 && outcome.code===503 && !outcome.aborted);
    assert.equal(outcome.waiting,0);
  } finally {
    main.db.run=prev;
  }
}
