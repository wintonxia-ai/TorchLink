// Run from this workspace with tsx. Only an isolated database and the native loopback sandbox.
import assert from "node:assert/strict";
import { watchRepair } from "./wave2-windows.mjs";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { createBffServer } from "../src/server.ts";
import { InboundMailWebhookDispatcher } from "../src/webhooks/inbound-mail-notifier.ts";
import { PgBffStore } from "../src/store/pg-store.ts";
import { StalwartKernelAdapter } from "../src/kernel/stalwart-kernel-adapter.ts";
import { InMemoryStalwartAdapter } from "../src/kernel/in-memory-stalwart-adapter.ts";
import { bindingGuard, offboard, openBatch, registerBox } from "../src/kernel/gateway.ts";
import { dispatchToolCall, TORCHLINK_MCP_TOOLS } from "../../../packages/mcp-server/src/tools.ts";
import { TorchLinkGatewayClient } from "../../../packages/mcp-server/src/gateway-client.ts";
import { key, settings, sender, receiver } from "../../../packages/outbound-gateway/runtime/test/fixtures.mjs";
import { scope, exercise, bare } from "../../../packages/outbound-gateway/runtime/test/v2-fixture.mjs";
import { setTimeout as pause } from "node:timers/promises";
import { reportRecipients, verifyRecord, verifyReads } from "../../../packages/outbound-gateway/runtime/test/recipients.mjs";
import { assertWire } from "../../../packages/outbound-gateway/runtime/test/wire.mjs";

process.chdir(fileURLToPath(new URL("../../../packages/outbound-gateway/runtime", import.meta.url)));
const { postgres: pgConfig, stalwart } = settings();
const gateway = "/api/v1/internal/bot-gateway/execute";
const { tenantId, legalEntityId, projectId } = scope;
const credential = "tlbot_" + key();
const digest = createHash("sha256").update(credential).digest("hex");
async function controlPlane(run) {
  const name = "bff_dev_" + key().slice(0, 20);
  const params = {
    host: pgConfig.host,
    port: pgConfig.port,
    user: pgConfig.superuser.username,
    password: pgConfig.superuser.password,
  };
  assert(params.host === "127.0.0.1" && params.port === 55432);
  const master = new pg.Client({ ...params, database: "postgres" });
  const db = new pg.Pool({ ...params, database: name });
  let created = false;
  await master.connect();
  try {
    assert((await master.query("show server_version_num")).rows[0].server_version_num === "160016");
    await master.query("create database " + name + " encoding 'UTF8' template template0");
    created = true;
    const migrations = new URL("../migrations/", import.meta.url);
    const files = readdirSync(migrations)
      .filter((x) => /^00[1-8]_.*\.sql$/.test(x))
      .sort();
    assert.equal(files.length, 8);
    for (const file of files) await db.query(readFileSync(new URL(file, migrations), "utf8"));
    await db.query("insert into tenants_legal_entities values($1,$2,'Dev',$3,'local')", [
      tenantId,
      legalEntityId,
      stalwart.primaryJmapDomain,
    ]);
    await db.query(
      `insert into principals (principal_id,user_id,tenant_id,legal_entity_id,username,password_hash,display_name,
    title,avatar_text,primary_role,roles,authorized_project_ids,mailbox_id,mailbox_address,corp_email)
    values ('human','dev',$1,$2,'dev','!','Manager','Dev','M','manager','{manager}',array[$3],'local',$4,$4)`,
      [tenantId, legalEntityId, projectId, sender],
    );
    for (const [id, mail] of [
      ["dev", sender],
      ["other", stalwart.accounts.jmapBot2.email],
    ]) {
      await db.query(
        `insert into bot_identities(bot_id,internal_agent_id,tenant_id,legal_entity_id,project_id,name,role_label,
    mailbox_address,lifecycle_state,approver,since_label,national_aic_json,acps_sandbox_json,e2_public_card_json)
    values ($1,$1,$2,$3,$4,$1,'dev',$5,'active','human','dev','{}','{}','{"knownRevocationHistory":[]}')`,
        [id, tenantId, legalEntityId, projectId, mail],
      );
    }
    await db.query(
      `insert into bot_gateway_credentials(credential_id,bot_id,tenant_id,legal_entity_id,project_id,token_sha256,
    token_hint,fencing_epoch,issued_by) values ('dev','dev',$1,$2,$3,$4,'****',1,'human')`,
      [tenantId, legalEntityId, projectId, digest],
    );
    await run(db);
  } finally {
    await db.end();
    if (created) await master.query("drop database " + name);
    const remaining = (await master.query("select 1 from pg_database where datname=$1", [name])).rowCount;
    await master.end();
    console.log("BFF cleanup", remaining);
    assert.equal(remaining, 0);
  }
}
async function seedDraft(db, subject = "local") {
  const id = key();
  await db.query(
    `insert into compose_drafts(draft_id, tenant_id,legal_entity_id,project_id,principal_id,mode,
       sender_mode,to_addr,subject,body,updated_at)
     values($1,$2,$3,$4,'human','new','human',$5,$6,'hello','2027-01-01 02:04:06.123456+00')`,
    [id, tenantId, legalEntityId, projectId, receiver, subject],
  );
  return id;
}

// Record only an anonymous stage and a SQLSTATE, never text, SQL or request values.
async function exerciseDrafts(db, store) {
  const faults = [];
  function observed(label) {
    return new PgBffStore({
      query: db.query.bind(db),
      async connect() {
        const client = await db.connect();
        return { release: () => client.release(), async query(sql, ...args) {
          try { return await client.query(sql, ...args); }
          catch (e) {
            const stage = sql.startsWith("LOCK TABLE") ? "lock" : "other";
            const state = /^[A-Z0-9]{5}$/.test(e.code) ? e.code : "unknown";
            console.log("draft-fault", label, stage, state);
            faults.push([label, stage, state]);
            throw e;
          }
        }};
      }
    });
  }
  const count = async (id) => (await db.query("select 1 from compose_drafts where draft_id=$1",[id])).rowCount;
  const get = (id) => store.getDraftRecord(scope, id);
  const one = await seedDraft(db);
  const competing = observed("race");
  const [v1,v2] = await Promise.all([competing.getDraftRecord(scope,one), competing.getDraftRecord(scope,one)]);
  const races = await Promise.all([v1.consumeFrozen(),v2.consumeFrozen()]);
  assert.equal(races.filter(Boolean).length,1);
  assert.equal(await v1.consumeFrozen(),false);
  assert.equal(await count(one),0);

  console.log("draft-race", races.filter(Boolean).length, "conflicts", faults.length);
  assert(faults.length <= 1 && faults.every(([,stage,code]) => stage === "lock" && code === "55P03"));
  const held = await seedDraft(db);
  const frozen = await observed("held").getDraftRecord(scope,held);
  const blocker = await db.connect();
  try {
    await blocker.query("BEGIN");
    await blocker.query("LOCK TABLE compose_drafts IN SHARE UPDATE EXCLUSIVE MODE");
    assert.equal(await frozen.consumeFrozen(), false);
    assert.deepEqual(faults.at(-1), ["held", "lock", "55P03"]);
    assert.equal(await count(held), 1);
  } finally {
    await blocker.query("ROLLBACK");
    blocker.release();
  }
  const edited = await seedDraft(db);
  const source = await get(edited);
  const writer = await db.connect();
  try {
    await writer.query("begin");
    await writer.query("update compose_drafts set body='edit' where draft_id=$1",[edited]);
    const second = await new PgBffStore(writer).getDraftRecord(scope,edited);
    await writer.query("update compose_drafts set body='other' where draft_id=$1",[edited]);
    const deleting = source.consumeFrozen();
    await pause(100);
    await writer.query("commit");
    assert.equal(await deleting,false);
    assert.equal(await second.consumeFrozen(),false);
  } finally {
    await writer.query("rollback");
    writer.release();
  }
  assert.equal((await get(edited)).draft.body,"other");
  const micro = await get(edited);
  await db.query("update compose_drafts set updated_at=updated_at+interval '1 microsecond' where draft_id=$1",[edited]);
  assert.equal(micro.draft.updatedAt,(await get(edited)).draft.updatedAt);
  assert.equal(await micro.consumeFrozen(),false);
  assert.equal(await store.getDraftRecord({...scope,projectId:"foreign"},edited),null);
  const cross = await get(edited);
  await db.query("update compose_drafts set bot_id='dev' where draft_id=$1",[edited]);
  assert.equal(await cross.consumeFrozen(),false);
  assert.equal(await (await get(edited)).consumeFrozen(),false);
  await db.query("update compose_drafts set sender_mode='bot' where draft_id=$1",[edited]);
  const reassigned = await get(edited);
  await db.query("update compose_drafts set bot_id='other' where draft_id=$1",[edited]);
  assert.equal(await reassigned.consumeFrozen(),false);
  assert.equal(await (await get(edited)).consumeFrozen(),true);

  const linked = await seedDraft(db);
  await db.query("update compose_drafts set thread_id='linked' where draft_id=$1",[linked]);
  assert.equal(await (await get(linked)).consumeFrozen(),false);
  assert.equal(await count(linked),1);
  for (const operation of ["vacuum (freeze) compose_drafts","vacuum full compose_drafts"]) {
    const id = await seedDraft(db);
    const old = await get(id);
    await db.query(operation);
    assert.equal(await old.consumeFrozen(),false);
    assert.equal(await count(id),1);
  }
  const lost = await seedDraft(db);
  let deletes = 0;
  const injected = new PgBffStore({
    query: db.query.bind(db), async connect() {
      const client = await db.connect();
      return { release: () => client.release(), async query(sql, ...args) {
        if (sql.startsWith("DELETE")) deletes++;
        const result = await client.query(sql,...args);
        if (sql === "COMMIT") {
          console.log("draft-fault injected commit SQLSTATE=none command", result.command);
          throw Error("injected acknowledgement loss");
        }
        return result;
      }};
    },
  });
  const uncertain = await injected.getDraftRecord(scope,lost);
  assert.equal(await uncertain.consumeFrozen(),false);
  assert.equal(await uncertain.consumeFrozen(),false);
  assert.equal(deletes,1);
  assert.equal(await count(lost),0);
  console.log("draft CAS one winner; unchanged timestamp, same transaction, microsecond, owner, linked, FREEZE and FULL retained; lost commit injected, deletes=1 unconfirmed");
}

async function suite({ admin, env, keys, bindings, bind, boxes, domain, state: { events, n } }, db) {
  await windows?.start(events);
  for (const p of bindings) {
    await bind(p, 201);
    await windows?.cut("initial binding", "bind");
  }
  const base = "https://" + env.OGW_LISTEN;
  Object.assign(process.env, {
    TORCHLINK_OGW_MODE: "enforce",
    OGW_BASE_URL: base,
    OGW_CA_PEM: env.OGW_TLS_CERT,
    OGW_ISSUER: env.OGW_ISSUER,
    OGW_CONTROL: "controller",
    OGW_MESSAGE_ID_DOMAIN: domain,
  });
  for (const [scope, k] of Object.entries(keys))
    process.env["OGW_SIGN_" + scope.replace(":", "_").toUpperCase()] = k.export({ format: "pem", type: "pkcs8" });
  const store = new PgBffStore(db);
  if (!repair) await exerciseDrafts(db,store);
  const p = await store.findPrincipalById("human");
  const session = await store.createSession(p);
  const session2 = await store.createSession(p);
  const headers = {
    "x-torchlink-client": "dev",
    "x-csrf-token": session.csrfToken,
    cookie: "tl_session=" + session.sessionId,
  };
  const kernel = new StalwartKernelAdapter({
    baseUrl: new URL(stalwart.jmapSessionUrl).origin,
    jmapSessionUrl: stalwart.jmapSessionUrl,
    serviceAuthHeader: boxes[0].authorization,
    adminAuthHeader: "",
  });
  let direct = 0,
    kernelCalls = 0;
  for (const name of ["submitEmail", "submitCalendarInvitationEmail"])
    kernel[name] = () => {
      direct++;
      throw Error("direct");
    };
  const provider = kernel.providerRecheck.bind(kernel);
  kernel.providerRecheck = async (...args) => {
    kernelCalls++;
    return provider(...args);
  };
  // Only the six management channels are simulated. Never change sandbox credentials.
  const channels = new InMemoryStalwartAdapter();
  kernel.revokeBotCredentialsParallel = (input) => channels.revokeBotCredentialsParallel(input);
  const publishMailbox = async (owner, candidate) => {
    assert.equal(candidate, undefined);
    assert.equal(owner.caller_subject, bindings[0].caller_subject);
    const { account_id, identity_id, policy_id } = bindings[0];
    return { account_id, identity_id, policy_id };
  };
  const observer = repair ? repairHarness(store, db, kernel, bindings[0].account_id) : undefined;
  await windows?.cut("before BFF");
  const { app } = await createBffServer({ store, kernel, publishMailbox, inboundMailNotifier: observer?.notifier });
  await windows?.cut("BFF initialization", "ready");
  let paramsSeen = { count: 0 };
  if (repair) app.addHook("preHandler", async req => {
    if (req.url === gateway && req.body?.action === "send_email") {
      const { bodyHtml, attachments } = req.body.params;
      paramsSeen = { count: paramsSeen.count + 1, html: bodyHtml === "",
        emptyFiles: Array.isArray(attachments) && attachments.length === 0 };
    }
  });
  const web = (url, payload, idem) =>
    app.inject({
      method: "POST",
      url: "/api/v1/" + url,
      headers: { ...headers, ...(idem ? { "idempotency-key": idem } : {}) },
      payload,
    });
  const execute = (action, params) =>
    app.inject({
      method: "POST",
      url: gateway,
      headers: { "x-bot-credential": credential },
      payload: { action, params },
    });
  async function ok(r, code = 200) {
    const res = await r;
    if (res.statusCode !== code) {
      const { blockedBy, reason, code: tag } = res.json();
      const category = [tag, blockedBy, reason].map((s) => (/^[\w-]{1,50}$/.test(s) ? s : "unknown"));
      console.log("unexpected", res.statusCode, category);
    }
    assert.equal(res.statusCode, code);
    return res.json();
  }
  const mail = () => ({ to: [receiver], subject: "native " + key().slice(0, 10), bodyText: "hello" });
  async function sendWeb(source) {
    const subject = source?.subject ?? mail().subject;
    const result = await ok(
      web("mail/actions/pre-send-check", {
        senderMode: "human",
        recipients: [receiver],
        subject,
        draftId: source?.id,
        body: "hello",
        attachments: [],
      }),
    );
    await windows?.cut("human preview");
    const { actionId, approvalId, bindingDigest, fencingEpoch } = result.isolatedPreviews[0].approvalFreeze;
    if (source) {
      const payload = { approval_id: approvalId, expected_binding_digest: bindingDigest, fencing_epoch: fencingEpoch };
      const route = "mail/actions/" + actionId + "/send";
      const before = n("batch");
      const reserved = "ogw:" + key();
      const bad = await web(route, { ...payload, idempotency_key: reserved });
      const header = await web(route, payload, reserved);
      const conflict = await web(route, { ...payload, idempotency_key: key() }, key());
      console.log("web keys", bad.statusCode, header.statusCode, conflict.statusCode, "writes", n("batch") - before);
      assert.deepEqual([bad.statusCode,header.statusCode,conflict.statusCode,n("batch")-before], [400,400,409,0]);
      assert.equal(bad.json().reason, "invalid_idempotency_key");
    }
    return web("mail/actions/" + actionId + "/send", {
      approval_id: approvalId,
      expected_binding_digest: bindingDigest,
      fencing_epoch: fencingEpoch,
      idempotency_key: key(),
    });
  }
  async function calendar(bot) {
    const payload = {
      title: mail().subject,
      startIso: "2027-08-04T10:00:00Z",
      endIso: "2027-08-04T10:30:00Z",
      tzid: "UTC",
      attendees: [{ email: receiver }],
      attendeeVisibility: "isolated",
      method: "REQUEST",
    };
    const { icalUid, sequence, previewDigest } = bot
      ? (await ok(execute("preview_calendar_invitation", payload))).result
      : await ok(web("calendar/invitations/preview", payload));
    const confirm = { ...payload, icalUid, sequence, previewDigest };
    const submit = () => bot
      ? execute("confirm_calendar_invitation", { ...confirm, idempotencyKey: key() })
      : web("calendar/invitations/confirm", confirm, key());
    const response = await submit();
    const dto = bot ? response.json().result : response.json();
    const sent = dto?.attendees?.[0];
    const counted = /^[a-f0-9]{64} [a-f0-9-]{36} /.test(sent?.deliveryError);
    console.log("calendar", response.statusCode, dto?.pendingCount, sent?.deliveryStatus, "receipt", counted);
    assert.equal(response.statusCode,200);
    if (process.env.OGW_BASE_URL === base) {
      assert.equal(dto.pendingCount,0);
      assert.equal(sent.deliveryStatus,"sent");
      assert(counted);
      const before = [n("batch"),n("readOnly"),kernelCalls];
      const replay = await submit();
      const deltas = [n("batch")-before[0], n("readOnly")-before[1], kernelCalls-before[2]];
      console.log("calendar alias replay",replay.statusCode,"post/get/provider",deltas);
      assert.deepEqual(deltas,[0,1,0]);
      assert.equal(replay.statusCode,200);
      assert.equal(replay.json().result.first,false);
      assert.equal(replay.json().result.pendingCount,0);
    } else {
      assert.equal(dto.pendingCount,1);
      assert.equal(sent.deliveryStatus,"pending");
      assert.equal(dto.status,"preview");
      const stored = await db.query("SELECT status FROM calendar_invitations WHERE ical_uid=$1 AND sequence=$2",[icalUid,sequence]);
      assert.deepEqual(stored.rows,[{status:"preview"}]);
    }
    return response;
  }
  const actions = async () =>
    (await admin.query("select * from tl_ogw.outbound_actions order by created_at desc")).rows;
  async function verify(name, fn, size = 1, expectedHtml) {
    await pause(3100);
    const start = events.length;
    const before = (await actions()).length;
    const response = await fn();
    await windows?.cut(name, name.startsWith("ics-") ? "invite" : "send");
    if (repair) console.log("result", name, "mcpError", Boolean(response.isError), "batch", n("batch"));
    verifyRecord(events,"accepted",size);
    const rows = await actions();
    assert.equal(rows.length, before + 1);
    assertWire(events.slice(start),1,2);
    reportRecipients(events.slice(start), size);
    assert(rows[0].state === "accepted" && rows[0].jmap_email_id && rows[0].jmap_submission_id);
    assert(rows[0].wire_id === bare(rows[0].effect_key, domain));
    const audit = await admin.query(
      "select reason,event_type from tl_ogw.audit_events where action_id=$1 and state_version=$2",
      [rows[0].action_id,rows[0].state_version],
    );
    assert.deepEqual(audit.rows,[{reason:"R2:"+"A".repeat(size),event_type:"accepted_direct"}]);
    const { raw, m } = await boxes[1].inbox(rows[0].wire_id);
    if (name.startsWith("draft-")) {
      if (expectedHtml !== undefined) {
        const parts = (m.htmlBody ?? []).map(part => m.bodyValues[part.partId]?.value ?? "");
        const html = parts.some(value => value.includes("<p>local</p>"));
        const mime = /^Content-Type:\s*text\/html/im.test(raw);
        console.log(name, "html/mime/attachments", html, mime, m.attachments?.length ?? 0);
        assert.deepEqual([html, mime, m.attachments?.length ?? 0], [expectedHtml, expectedHtml, 0]);
      }
      const to = m.to?.map(x => x.email);
      const cc = (m.cc ?? []).map(x => x.email);
      console.log(name,"header counts",to?.length,cc.length,"ledger counts",rows[0].to_list.length,rows[0].cc_list.length);
      assert.deepEqual(to,[receiver]);
      assert.deepEqual(cc,size===2?[boxes[2].sender_address]:[]);
      assert.deepEqual(rows[0].to_list,to);
      assert.deepEqual(rows[0].cc_list,cc);
      assert.deepEqual(rows[0].bcc_list,[]);
      if (size===2) {
        const copy=await boxes[2].inbox(rows[0].wire_id);
        assert.deepEqual(copy.m.cc.map(x=>x.email),cc);
        console.log(name,"copy inbox=1");
      }
    }
    if (name.includes("ics")) assert(raw.includes("text/calendar") && raw.includes("application/ics"));
    assert.equal(direct, 0);
    console.log(name, "single=1 accepted ids=2 inbox=1 direct=0");
    return response;
  }
  let complete = false;
  try {
    const address = await app.listen({ port: 0, host: "127.0.0.1" });
    const client = new TorchLinkGatewayClient({ botCredential: credential, bffUrl: address, timeoutMs: 12000 });
    const tool = (name, args) => dispatchToolCall(client, "torchlink_" + name, args);
    if (repair) {
      await windows.cut("before approvals");
      await repairedApproval({ web, store, db, n, observer, execute,
        takeover: () => verify("human-pending", () => ok(sendWeb())) });
      await repairDrafts({ db, store, observer, tool, verify, copy: boxes[2].sender_address, n, mail,
        readParams: () => paramsSeen });
      await repairCalendar({ tool, mail, n, verify, observer, providerCalls: () => kernelCalls, events, db });
      complete = true;
      return;
    }
    const root = "ogw:" + key();
    const names = ["ogw:" + key(),"ogw:" + key()];
    const winners = await Promise.all(names.map(alias => store.reserveOutbound(scope, [alias,root], key(), { nonce:key() })));
    const reserved = await store.outboundSlots(scope,[...names,root]);
    const nonceCount = new Set(reserved.map(row => row.responseJson.nonce)).size;
    console.log("reservation", winners.filter(Boolean).length, reserved.length, nonceCount);
    assert.equal(winners.filter(Boolean).length,1);
    assert.equal(reserved.length,2);
    assert.equal(nonceCount,1);
    assert(reserved.some(r=>r.idempotencyKey===names[winners.indexOf(true)]));
    assert(reserved.some(r=>r.idempotencyKey===root));

    // The control plane here is private to this test. Both mailbox slots were bound before approval.
    const bot = await store.getBot(scope,"dev");
    bot.stalwartAccountId = bindings[0].account_id;
    const outbound = bindingGuard(bot);
    await db.query("UPDATE bot_identities SET lifecycle_state='pending_approval' WHERE bot_id='dev'");
    const approval = () => store.commitBotApprovalAtomic({scope, bot, outbound, bindingToken:{
      ...scope, botId:bot.record.id, tokenId:key(), tokenSha256:key(), tokenHint:"****", fencingEpoch:bot.fencingEpoch,
      issuedAt:new Date(), expiresAt:new Date(Date.now()+60000)
    }});
    const results = await Promise.all([approval(), approval()]);
    const marked = await store.getInternalIdempotencyKey(scope,outbound.idempotencyKey);
    console.log("approval CAS",results.filter(x=>x.ok).length,"guard",marked?.statusCode);
    assert.equal(results.filter(x=>x.ok).length,1);
    assert.equal(marked.statusCode,0);
    await assert.rejects(registerBox(store,bot,async()=>{throw Error("injected");}),/UNAVAILABLE/);
    const again=new PgBffStore(db);
    const assertPending=await again.getInternalIdempotencyKey(scope,outbound.idempotencyKey);
    assert.equal(assertPending.requestHash,outbound.requestHash);
    assert.equal(assertPending.statusCode,0);
    const postedBefore=n("batch");
    await assert.rejects(openBatch({store,bot,scope},sender,"send_email",{}, {effect:key()},{}),/REVOKED/);
    const verified = await web("bots/dev/confirm-binding",{});
    console.log("manager verification",verified.statusCode,"post",n("batch")-postedBefore);
    assert.equal(verified.statusCode,200);
    assert.equal(verified.json().bound,true);
    assert.equal((await again.getInternalIdempotencyKey(scope,outbound.idempotencyKey)).statusCode,200);
    assert.equal(n("batch"),postedBefore);
    const legacy = await verify("no-key", () => ok(execute("send_email", mail())));
    const stable = legacy.result.submissions[0].effect_key;
    assert(/^[0-9a-f]{64}$/.test(stable));
    const threads = async () => Number((await db.query("select count(*) from mail_threads")).rows[0].count);
    const initial = await threads();
    const request = { ...mail(), effect_key: key() };
    await verify("explicit16", async () => {
      const replies = await Promise.all(Array.from({ length: 16 }, () => execute("send_email", request)));
      assert(replies.every((r) => [200, 202].includes(r.statusCode)));
      assert(replies.some((r) => r.statusCode === 200));
    });
    assert.equal(await threads(),initial+1);
    const posted=n("batch"),lookups=n("readOnly");
    const replay=await ok(execute("send_email",request));
    assert.equal(replay.result.first,false);
    assert.equal(n("batch"),posted);
    assert.equal(n("readOnly"),lookups+1);
    assert.equal(await threads(),initial+1);
    console.log("explicit16 thread=1 replay GET=1 new post=0");
    assert.equal((await execute("send_email", { ...request, subject: "changed" })).statusCode, 409);
    assert.equal((await execute("send_email", { ...mail(), effect_key: "bad" })).statusCode, 400);
    await verify("mcp", async () => {
      const result = await tool("send_email", { ...mail(), effect_key: key() });
      assert(!result.isError && result.content[0].text.includes("effect_key"));
    });
    const writes = async () => {
      const clients = await Promise.all(Array.from({ length: 10 }, () => db.connect()));
      try {
        await Promise.all(clients.map((c) => c.query("select pg_stat_force_next_flush()")));
      } finally {
        for (const c of clients) c.release();
      }
      await new Promise((resolve) => setTimeout(resolve, 1150));
      const sql = "select sum(n_tup_ins+n_tup_upd+n_tup_del) as n from pg_stat_user_tables";
      return [(await db.query(sql)).rows[0].n, (await admin.query(sql)).rows[0].n];
    };
    const snapshot = await writes();
    const readStart = events.length;
    const count = n("jmap"),
      read = n("readOnly");
    const last = await store.findBotGatewayCredentialBySha256(digest);
    assert.equal(TORCHLINK_MCP_TOOLS.length, 20);
    assert(TORCHLINK_MCP_TOOLS[19].annotations.readOnlyHint);
    const found = await tool("lookup_action", { effect_key: stable });
    assert.equal(found.isError,false);
    assert(!found.isError && found.structuredContent.effect_key === stable);
    assert.deepEqual(JSON.parse(found.content[0].text), found.structuredContent);
    assert.equal(Object.keys(found.structuredContent).length,5);
    const byId = await execute("lookup_action", { action_id: found.structuredContent.action_id });
    assert.equal(byId.headers["cache-control"], "no-store");
    assert.deepEqual(byId.json().result, found.structuredContent);
    const miss = await tool("lookup_action", { effect_key: key() });
    assert(miss.isError && JSON.parse(miss.content[0].text).code === "NOT_FOUND");
    assert.equal((await store.findBotGatewayCredentialBySha256(digest)).lastUsedAt, last.lastUsedAt);
    verifyReads(events.slice(readStart),"tool",2,1,1);
    assert.equal(n("jmap"), count);
    assert.equal(n("readOnly") - read, 3);
    const after = await writes();
    console.log(
      "tuple deltas",
      after.map((v, i) => Number(v) - Number(snapshot[i])),
    );
    assert.deepEqual(after, snapshot);
    console.log("lookup 20 reader=3 tuples=0+0 lastUsed unchanged JMAP=0");
    for (const [tag, copy, clear] of [["original",true,false],["cleared",true,true],["plain",false,false]]) {
      const draft = await seedDraft(db,mail().subject);
      await db.query("update compose_drafts set sender_mode='bot',bot_id='dev',cc_addr=$2 where draft_id=$1",
        [draft,copy?boxes[2].sender_address:null]);
      const input = {draftId:draft, effect_key:key(), ...(clear?{cc:""}:{})};
      const count = copy && !clear ? 2 : 1;
      const initialThreads = await threads();
      const response = await verify("draft-"+tag,()=>ok(execute("send_email",input)),count);
      const result=response.result;
      const remaining=Number(!!await store.getDraftRecord(scope,draft));
      const consumed=Number(result.draftIdConsumed===draft);
      const created=(await threads())-initialThreads;
      console.log("draft",tag,"copies",result.cc.length,"remaining",remaining,"consumed",consumed,"threads",created);
      assert.equal(result.deliveryStatus,"accepted");
      assert.deepEqual(result.cc,count===2?[boxes[2].sender_address]:[]);
      assert.equal(result.draftIdConsumed,clear?null:draft);
      assert.deepEqual([remaining,consumed,created],[Number(clear),Number(!clear),1]);
      const sent = n("batch");
      const replay=await ok(execute("send_email",input));
      assert.equal(replay.result.first,false);
      assert.equal(n("batch"),sent);
      assert.equal(await threads(),initialThreads+1);
      assert.equal(Number(!!await store.getDraftRecord(scope,draft)),remaining);
    }
    const subject = mail().subject;
    const id = await seedDraft(db,subject);
    const webMail = await verify("web", () => ok(sendWeb({id,subject})));
    assert.equal(webMail.createdThreads.length,1);
    assert.equal(await store.getDraftRecord(scope,id),null);
    console.log("web draft consumed=1 threads=1");
    const fwd = { sourceThreadId: legacy.result.threadId, targetBotId: "other" };
    const prior = [n("jmap"), n("writerAction"), n("readOnly"), kernelCalls, direct];
    await ok(execute("internal_forward", fwd));
    await ok(web("mail/actions/internal-forward", { ...fwd, sourceThreadId: webMail.createdThreads[0].id }));
    assert.deepEqual([n("jmap"), n("writerAction"), n("readOnly"), kernelCalls, direct], prior);
    console.log("internal_forward x2 delta=0");
    for (const bot of [false, true]) await verify(bot ? "bot-ics" : "web-ics", () => ok(calendar(bot)));
    const before = n("batch");
    process.env.OGW_BASE_URL = "https://127.0.0.1:1";
    for (const fn of [() => execute("send_email", mail()), sendWeb, () => calendar(false), () => calendar(true)]) {
      const r = await fn();
      assert([200, 202, 503].includes(r.statusCode));
      assert(/pending|in_flight_unknown|UNAVAILABLE/.test(r.body));
    }
    process.env.OGW_BASE_URL = base;
    assert.equal(n("batch"), before);
    assert.equal(direct, 0);
    console.log("unreachable x4 batch=0 direct=0");
    const stopped = await ok(web("bots/dev/stop", { successorType: "none" }));
    assert(stopped.mailboxRemainsHumanUsable && stopped.ogwConfirmed && stopped.revocations.length === 6);
    const epoch = await store.getBotFencingEpoch(scope, "dev");
    await ok(web("bots/dev/stop-and-handover", { successorType: "none" }));
    assert.equal(await store.getBotFencingEpoch(scope, "dev"), epoch);
    const denied = await ok(execute("send_email", mail()), 403);
    assert(denied.code === "REVOKED");
    assert.equal(n("batch"), before);
    await verify("human takeover", () => ok(sendWeb()));
    await ok(web("auth/logout", {}));
    assert(!(await store.getSession(session.sessionId)) && (await store.getSession(session2.sessionId)));
    assert(await offboard(store, scope, "human", "human"));
    assert.equal(
      (await admin.query("select count(*) from tl_ogw.revocations where target_kind='caller_subject'")).rows[0].count,
      "2",
    );
    headers.cookie = "tl_session=" + session2.sessionId;
    assert.equal((await sendWeb()).statusCode, 403);
    console.log("logout isolated; offboard caller-only");
  } finally {
    await app.close();
    if (complete) {
      await windows.cut("after close");
      console.log("repair totals", n("batch"), n("readOnly"), direct, observer.seen);
      const businessReads = windows.finish();
      assert.deepEqual([n("batch"), businessReads, direct, observer.seen.revoke], [11, 13, 0, 0]);
    }
  }
}
const repair = process.argv.includes("--stage22r3");
const windows = repair ? watchRepair() : undefined;
exercise((ctx) => controlPlane((db) => suite(ctx, db))).then(() => windows?.checkTail()).catch((e) => {
  console.error(
    "BFF_DEV_FAIL",
    e.code ?? e.name,
    e.stack
      ?.split("\n")
      .filter((l) => l.includes("at ") && l.includes("wave2-native.mjs:"))
      .map((l) => l.split(".mjs:").pop()),
  );
  if (typeof e.actual === "number" && typeof e.expected === "number") console.error(e.actual, e.expected);
  process.exitCode = 1;
});

// Only explicit repair runs use these observers. Provision and revocation never reach management APIs.
function repairHarness(store, db, kernel, account) {
  const seen = { notify: 0, provision: 0, revoke: 0, commit: 0, rollback: 0, discard: 0, reread: 0,
    delete: 0, deleted: 0, prior: 0, latest: 0, create: 0, versions: 0 };
  const notifier = new InboundMailWebhookDispatcher();
  notifier.hasMailbox = mailbox => mailbox === receiver;
  notifier.notifyMailReceived = () => { seen.notify++; };
  let unblock;
  const together = new Promise(resolve => { unblock = resolve; });
  kernel.provisionBotAccount = async () => {
    seen.provision++;
    if (seen.provision === 2) unblock();
    const timer = AbortSignal.timeout(5000);
    await Promise.race([together, new Promise((_, reject) =>
      timer.addEventListener("abort", () => reject(Error("approval barrier"))))]);
    return { stalwartAccountId: account, provisionedMailbox: sender, fresh: false };
  };
  kernel.revokeBotCredentialsParallel = async () => { seen.revoke++; throw Error("unexpected compensation"); };
  store.commitBotApprovalAtomic = input => new PgBffStore({
    async connect() {
      const c = await db.connect();
      let lost = false;
      return {
        async query(sql, ...args) {
          if (lost && sql === "ROLLBACK") {
            seen.rollback++;
            throw Error("rollback disconnected");
          }
          const result = await c.query(sql, ...args);
          if (sql === "COMMIT" && result.command === "COMMIT") {
            seen.commit++;
            lost = true;
            throw Error("commit reply lost");
          }
          return result;
        },
        release(discard) {
          if (lost && discard) seen.discard++;
          c.release(discard);
          if (lost) throw Error("discard acknowledgement lost");
        },
      };
    },
  }).commitBotApprovalAtomic(input);
  const getBot = store.getBot.bind(store);
  store.getBot = async (...args) => {
    if (seen.discard) seen.reread++;
    return getBot(...args);
  };
  const drafts = new PgBffStore({
    query: db.query.bind(db),
    async connect() {
      const c = await db.connect();
      return {
        release: () => c.release(),
        async query(sql, ...args) {
          const r = await c.query(sql, ...args);
          if (sql.startsWith("DELETE FROM compose_drafts")) {
            seen.delete++;
            seen.deleted += r.rowCount;
          }
          return r;
        },
      };
    },
  });
  let edit;
  store.getDraftRecord = async (...args) => {
    const record = await drafts.getDraftRecord(...args);
    if (record && args[1] === edit) {
      edit = undefined;
      const change = await db.query(
        "UPDATE compose_drafts SET body='revision', updated_at=updated_at WHERE draft_id=$1", [args[1]]);
      seen.edited = change.rowCount;
    }
    return record;
  };
  for (const [method, name] of [["claimInternalIdempotencyKey", "prior"],
    ["getLatestCalendarInvitationByUidInScope", "latest"], ["createCalendarInvitationTransactional", "create"],
    ["previewVersions", "versions"]]) {
    const call = store[method].bind(store);
    store[method] = (...args) => { seen[name]++; return call(...args); };
  }
  return { seen, notifier, race(id) { edit = id; } };
}

async function repairedApproval({ web, store, db, n, observer, execute, takeover }) {
  const { seen } = observer;
  await db.query("UPDATE bot_identities SET lifecycle_state='pending_approval' WHERE bot_id='dev'");
  const approve = () => web("bots/dev/approve", {}, key());
  const pair = await Promise.all([approve(), approve()]);
  await windows.cut("concurrent approval");
  const statuses = pair.map(r => r.statusCode).sort();
  const review = pair.some(r => r.statusCode === 503 && r.json().code === "APPROVAL_UNCONFIRMED" &&
    r.json().review === "BINDING_PENDING" && !r.json().oneTimeBindingToken);
  const tokens = await store.listBotBindingTokens(scope, "dev");
  const again = new PgBffStore(db);
  const bot = await again.getBot(scope, "dev");
  const guard = bindingGuard(bot);
  const marker = () => again.getInternalIdempotencyKey(scope, guard.idempotencyKey);
  const pending = await marker();
  console.log("approval", statuses, "review", review, "tokens", tokens.length, "guard", pending?.statusCode, seen);
  assert.deepEqual(statuses, [409, 503]);
  assert(review && pending?.statusCode === 0 && pending.requestHash === guard.requestHash);
  assert.deepEqual([seen.provision, seen.commit, seen.rollback, seen.discard, seen.reread, seen.revoke, tokens.length],
    [2, 1, 1, 1, 1, 0, 1]);
  const posted = n("batch");
  const unavailable = await execute("send_email", { to: [receiver], subject: key(), bodyText: "test", effect_key: key() });
  await windows.cut("blocked send");
  const repeat = await approve();
  await windows.cut("repeat approval");
  console.log("blocked before review", unavailable.statusCode, repeat.statusCode, n("batch") - posted);
  assert.deepEqual([unavailable.statusCode, repeat.statusCode, n("batch") - posted], [403, 409, 0]);
  await takeover();
  const confirmation = await web("bots/dev/confirm-binding", {});
  await windows.cut("admin review", "review");
  const after = await marker();
  const final = (await store.listBotBindingTokens(scope, "dev")).length;
  console.log("approval recheck", unavailable.statusCode, repeat.statusCode, confirmation.statusCode,
    "guard", after.statusCode, "tokens", final, "batch", n("batch") - posted);
  assert.deepEqual([unavailable.statusCode, repeat.statusCode, confirmation.statusCode], [403, 409, 200]);
  assert(confirmation.json().bound && after.requestHash === guard.requestHash && after.statusCode === 200);
  assert.deepEqual([seen.provision, seen.revoke, final, n("batch") - posted], [2, 0, 1, 1]);
}

async function repairDrafts({ db, store, observer, tool, verify, copy, n, mail, readParams }) {
  const { seen } = observer;
  const threads = async () => Number((await db.query("select count(*) from mail_threads")).rows[0].count);
  for (const field of ["draftId", "templateId", "replyToThreadId"]) {
    const prior = readParams().count;
    const blocked = await tool("send_email", { ...mail(), [field]: " " }).then(() => false, e => e.name === "InvalidToolParamsError");
    await windows.cut("blank " + field);
    console.log("invalid input", field, blocked, "requests", readParams().count - prior);
    assert(blocked && readParams().count === prior);
  }
  let ordinal = 1; // The human takeover is first.
  for (const [name, override, copies, consume] of [
    ["clear-html", { bodyHtml: "" }, 0, 0],
    ["empty-files", { attachments: [] }, 0, 0],
    ["duplicate-to", {}, 0, 0],
    ["duplicate-cc", {}, 1, 0],
    ["regroup", { to: [receiver], cc: [copy] }, 1, 0],
    ["same-time", {}, 0, 0],
    ["original", {}, 0, 1],
  ]) {
    const draftId = await seedDraft(db, mail().subject);
    const to = name === "duplicate-to" ? receiver + "; " + receiver.toUpperCase() : name === "regroup" ? copy : receiver;
    const cc = name === "duplicate-cc" ? copy + ", " + copy.toUpperCase() : name === "regroup" ? receiver : null;
    const metadata = JSON.stringify({ __torchlink_draft_meta__: { bodyHtml: "<p>local</p>" } });
    await db.query("UPDATE compose_drafts SET sender_mode='bot',bot_id='dev',to_addr=$2,cc_addr=$3," +
      "per_vendor_overrides_json=$4 WHERE draft_id=$1", [draftId, to, cc, metadata]);
    const frozen = await store.getDraftRecord(scope, draftId);
    assert(frozen.draft.bodyHtml === "<p>local</p>" && frozen.draft.to === to && (frozen.draft.cc ?? null) === cc);
    const params = { draftId, effect_key: key(), ...override };
    const before = { ...seen, threads: await threads(), http: readParams().count };
    const racing = name === "same-time";
    if (racing) observer.race(draftId);
    const send = () => tool("send_email", params);
    const answer = await verify("draft-" + name, send, 1 + copies, name !== "clear-html");
    const dto = JSON.parse(answer.content[0].text);
    const left = await store.getDraftRecord(scope, draftId);
    const deltas = async () => [seen.notify - before.notify, seen.delete - before.delete,
      seen.deleted - before.deleted, (await threads()) - before.threads];
    const facts = await deltas();
    const http = readParams();
    const consumed = Number(dto.draftIdConsumed === draftId);
    console.log("draft", name, "input", http.count - before.http, http.html, http.emptyFiles,
      "accepted", dto.deliveryStatus === "accepted", "remain", Number(!!left), "consumed", consumed,
      "notify/delete/rows/thread", facts);
    assert(!answer.isError && dto.deliveryStatus === "accepted" && dto.draftIdConsumed === (consume ? draftId : null));
    assert.deepEqual([http.count - before.http, http.html, http.emptyFiles], [1, name === "clear-html", name === "empty-files"]);
    assert.deepEqual(facts, [1, Number(racing || consume), consume, 1]);
    assert.equal(Number(!!left), 1 - consume);
    if (racing) assert(seen.edited === 1 && left.draft.body === "revision");
    else if (left) assert.deepEqual(left.draft, frozen.draft);
    assert.deepEqual(dto.to, [receiver]);
    assert.deepEqual(dto.cc, copies ? [copy] : []);
    await windows.cut(name + " before replay");
    const posted = n("batch"), gets = n("readOnly");
    const replay = await send();
    await windows.cut(name + " replay", "draft", ++ordinal);
    const result = JSON.parse(replay.content[0].text);
    const same = result.first === false && result.submissions?.[0]?.effect_key === params.effect_key;
    const now = await deltas();
    console.log("draft replay", name, same, "post/get", n("batch") - posted, n("readOnly") - gets, now);
    assert(same && replay.isError && result.submissions[0].state === "accepted");
    assert.deepEqual([n("batch") - posted, n("readOnly") - gets], [0, 1]);
    assert.deepEqual(now, facts);
    assert.deepEqual((await store.getDraftRecord(scope, draftId))?.draft, left?.draft);
  }
}

async function repairCalendar({ tool, mail, n, verify, observer, providerCalls, events, db }) {
  const entries = [];
  const { seen } = observer;
  let invitationId;
  const counts = () => [n("batch"), n("readOnly"), providerCalls(), seen.prior, seen.latest, seen.create, seen.versions];
  for (const mode of ["create", "update", "cancel"]) {
    const payload = mode === "create" ? {
      mode, title: mail().subject, startIso: "2027-08-04T10:00:00Z", endIso: "2027-08-04T10:30:00Z",
      timeZone: "UTC", attendees: [{ email: receiver }], attendeeVisibility: "isolated",
    } : { mode, invitationId, ...(mode === "update" ? { title: mail().subject } : {}) };
    const preview = await tool("preview_calendar_invitation", payload);
    await windows.cut(mode + " preview");
    const { icalUid, previewDigest, sequence } = JSON.parse(preview.content[0].text);
    console.log("preview", mode, !preview.isError, sequence, Boolean(icalUid && previewDigest));
    assert(!preview.isError && icalUid && previewDigest && sequence === entries.length);
    const submit = () => tool("confirm_calendar_invitation", { ...payload, icalUid, previewDigest, idempotencyKey: key() });
    const before = counts();
    const result = await verify("ics-" + mode, submit);
    const dto = JSON.parse(result.content[0].text);
    const first = counts().map((x, i) => x - before[i]);
    const effect = dto.attendees?.[0]?.deliveryError?.split(" ")[0];
    const valid = /^[0-9a-f]{64}$/.test(effect);
    console.log("first missing sequence", mode, dto.sequence, dto.pendingCount, valid, first);
    assert(!result.isError && valid && dto.invitationId && dto.pendingCount === 0 && dto.sequence === sequence);
    assert.equal(dto.method, mode === "cancel" ? "CANCEL" : "REQUEST");
    assert.equal(dto.status, mode === "cancel" ? "cancelled" : "sent");
    assert.deepEqual(first, [1, 0, 1, 1, 1, 1, 1]);
    entries.push({ mode, submit, effect, ordinal: 9 + entries.length });
    invitationId = dto.invitationId;
  }
  const versions = async () => (await db.query("SELECT sequence,method,status FROM calendar_invitations ORDER BY sequence")).rows;
  const initial = await versions();
  assert.deepEqual(initial.map(r => r.sequence), [0, 1, 2]);
  for (const { mode, submit, effect, ordinal } of entries) {
    await windows.cut(mode + " before history");
    const start = events.length;
    const before = counts();
    const concurrent = await Promise.all([submit(), submit()]);
    await windows.cut(mode + " history", "history", ordinal);
    const replay = concurrent.map(r => JSON.parse(r.content[0].text));
    const deltas = counts().map((x, i) => x - before[i]);
    const confirmed = replay.every(v => v.first === false && v.pendingCount === 0 && v.effect_key === effect &&
      v.submissions?.length === 1 && v.submissions[0].effect_key === effect && v.submissions[0].state === "accepted");
    console.log("historical replay", mode, "confirmed", confirmed, "post/get/provider/legacy/latest/create/preview", deltas);
    verifyReads(events.slice(start), "tool", 2, 0);
    assert(confirmed);
    assert.deepEqual(deltas, [0, 2, 0, 0, 0, 0, 2]);
    assert.deepEqual(await versions(), initial);
  }
}
