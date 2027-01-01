import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { setTimeout as pause } from "node:timers/promises";
import { hash } from "../dist/rich.js";
import { key, receiver } from "./fixtures.mjs";
import { reportRecipients, verifyReads, verifyRecord } from "./recipients.mjs";
import { bare, exercise, report } from "./v2-fixture.mjs";
import { assertWire } from "./wire.mjs";

exercise(async ({ admin, call, bind, boxes, bindings, domain, state: { events, n, arm, wait } }) => {
  const [bot, second, human] = bindings;
  const [, to, cc, bcc] = boxes;
  const send = (p, q, status) => call(p, "send", "/v2/outbound/send", q, status, "r2");
  const query = async (q) =>
    (await admin.query("select * from tl_ogw.outbound_actions where effect_key=$1", [q.effect_key])).rows[0];
  const uid = key();
  function message(p, method) {
    const parent = key() + "@" + domain;
    const sequence = method === "CANCEL" ? 1 : 0;
    const ics = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//local//EN",
      "METHOD:" + method,
      "BEGIN:VEVENT",
      "UID:" + uid,
      "SEQUENCE:" + sequence,
      "DTSTAMP:20270101T053000Z",
      "DTSTART:20270104T050000Z",
      "DTEND:20270104T053000Z",
      "ORGANIZER:mailto:" + p.sender_address,
      "ATTENDEE:mailto:" + receiver,
      "SUMMARY:development",
      "END:VEVENT",
      "END:VCALENDAR",
      "",
    ].join("\r\n");
    const files = method ? [] : [randomBytes(504), randomBytes(4080)];
    const intent = {
      sender: p.sender_address,
      from_display: "Local",
      to_display: "Target",
      to: [receiver],
      cc: method ? [] : [cc.sender_address],
      bcc: method ? [] : [bcc.sender_address],
      subject: "development " + key().slice(0, 12),
      body_text: "local receipt test",
      body_html: "<p>local receipt test</p>",
      in_reply_to: method ? null : parent,
      references: method ? [] : [parent],
      attachments: files.map((b, i) => ({
        id: "binary" + i,
        name: "binary" + i + ".bin",
        content_type: "application/octet-stream",
        size_bytes: b.length,
        sha256: createHash("sha256").update(b).digest("hex"),
      })),
      imip: method ? { method, uid, sequence, ics, filename: "invite.ics" } : null,
    };
    return {
      effect_key: key(),
      intent_sha256: hash("TL-INTENT/v2", intent),
      intent,
      blobs: files.map((b) => b.toString("base64")),
    };
  }
  async function checkMail(p, q, method) {
    const id = bare(q.effect_key, domain);
    const row = await query(q);
    assert(row.state === "accepted" && row.wire_id === id && row.jmap_email_id && row.jmap_submission_id);
    for (const target of method ? [to] : [to, cc, bcc]) {
      const { m, raw, download } = await target.inbox(id);
      assert(m.from[0].email === p.sender_address && m.to.length === 1 && m.to[0].email === receiver);
      if (method) {
        assert(raw.includes("text/calendar") && raw.includes("method=" + method) && raw.includes("application/ics"));
        const encoded = Buffer.from(q.intent.imip.ics).toString("base64");
        assert.equal(raw.replaceAll("\r\n", "").split(encoded).length - 1, 2);
      } else {
        assert(m.cc.length === 1 && m.cc[0].email === cc.sender_address);
        assert(m.inReplyTo[0] === q.intent.in_reply_to && m.references[0] === q.intent.references[0]);
        assert(m.bodyValues[m.htmlBody[0].partId].value.includes(q.intent.body_html));
        assert.equal(m.attachments.length, 2);
        for (const [j, a] of m.attachments.entries()) {
          const bytes = await download(a.blobId);
          assert(bytes.equals(Buffer.from(q.blobs[j], "base64")));
        }
      }
    }
    console.log(
      method ?? "rich",
      "wire_id=real ids=2 inbox_each=1 bcc_header=0",
      method ? "calendar_bytes=2" : "to+cc+bcc html thread binary=2",
    );
  }
  await send(bot, message(bot), 503);
  await bind(bot, 201);
  await bind(bot, 200);
  await bind({ ...bot, identity_id: key() }, 409);
  await bind(second, 201);
  await bind(human, 201);
  console.log("bind missing=503 create=201 repeat=200 conflict=409 hot=201");
  async function deliver(p, q, method, parallel = 1, drop = false) {
    await pause(3100);
    const start = events.length;
    if (drop) await arm("dropReceipt");
    const responses = await Promise.all(Array.from({ length: parallel }, () => send(p, q)));
    console.log(
      "send",
      method ?? "rich",
      responses.map((r) => r.status).join(","),
      responses.find((r) => r.body.code)?.body.code ?? "action",
    );
    verifyRecord(events, drop ? "reconcile_pending" : "accepted", method ? 1 : 3);
    const span = events.slice(start);
    assertWire(span, 1, 2);
    reportRecipients(span, method ? 1 : 3, drop);
    assert.deepEqual(
      span.filter((e) => ["session", "upload", "rpc", "claimed", "batch"].includes(e)),
      ["session", "rpc", "upload", ...(method ? [] : ["upload"]), "claimed", "batch"],
    );
    const first = responses.filter((r) => r.body.first);
    assert.equal(first.length, 1);
    assert(responses.every((r) => [200, 202].includes(r.status) && r.body.action.effect_key === q.effect_key));
    assert(first[0].body.rfc_message_id === bare(q.effect_key, domain));
    const submitted = n("batch"),
      size = method ? 1 : 3;
    const summary = { accepted: size, failed: 0, unknown: 0, result: "all_accepted" };
    assert.deepEqual(first[0].body.recipient_summary, drop ? null : summary);
    if (drop) {
      assert.equal(first[0].status, 202);
      assert.equal(n("receiptDropped"), 1);
      await arm("normal");
      const row = await query(q);
      assert(!row.jmap_email_id && !row.jmap_submission_id);
      const proof = await call(p, "reconcile", "/v1/outbound/actions/" + q.effect_key + "/reconcile", {});
      const recoveryRead = events.length;
      const settled = await call(p, "lookup", "/v1/outbound/actions/" + q.effect_key, undefined, 200, "r2");
      verifyRecord(events, "accepted", size, "get");
      verifyReads(events.slice(recoveryRead), "recovered", 1, 0);
      assert.deepEqual(settled.body.recipient_summary, summary);
      console.log("proof", proof.status, proof.body.error_code);
      assert.equal(proof.status, 200);
      assert.equal(Object.keys(proof.body).length, 5);
      const proofEvents = events.slice(start + span.length);
      assert.deepEqual(
        proofEvents.filter((e) => e === "scanA" || e === "scanB"),
        ["scanA", "scanB", "scanA", "scanB"],
      );
      assert.equal(proofEvents.filter((e) => e === "proofGet").length, 2);
      const observations = proofEvents.filter((e) => e.startsWith("proof|"));
      assert.equal(observations.length, 2);
      for (const e of observations) console.log("evidence", e);
    } else {
      assert.equal(first[0].status, 200);
      assert(first[0].body.jmap_submission_id);
      assert.equal(Object.keys(first[0].body.uploaded_blob_ids).length, method ? 0 : 2);
    }
    await checkMail(p, q, method);
    const row = await query(q);
    const audit = await admin.query(
      "select reason,event_type from tl_ogw.audit_events where action_id=$1 and state_version=$2",
      [row.action_id, row.state_version],
    );
    assert.deepEqual(audit.rows, [
      { reason: "R2:" + "A".repeat(size), event_type: drop ? "accepted_lookup" : "accepted_direct" },
    ]);
    const replay = (await send(p, q, 200)).body;
    assert.equal(replay.first, false);
    assert.deepEqual(replay.uploaded_blob_ids, {});
    assert.deepEqual(replay.recipient_summary, summary);
    const at = events.length;
    for (const suffix of [q.effect_key, "by-id/" + row.action_id]) {
      const path = "/v1/outbound/actions/" + suffix;
      const full = await call(p, "lookup", path, undefined, 200, "r2");
      const brief = await call(p, "lookup", path, undefined, 200);
      assert.deepEqual(full.body, { action: brief.body, recipient_summary: summary });
      assert.deepEqual(brief.body, replay.action);
      assert.equal(Object.keys(brief.body).length, 5);
    }
    const reads = events.slice(at);
    verifyReads(reads, "dual", 2, 2);
    assert.equal(reads.filter((e) => e === "readOnly").length, 4);
    assert(!reads.some((e) => ["jmap", "writerAction", "otherReader"].includes(e)));
    const mcpAt = events.length;
    for (const ref of [{ effect_key: q.effect_key }, { action_id: row.action_id }]) {
      const response = await call(
        p,
        "lookup",
        "/mcp",
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "torchlink_lookup_action", arguments: ref },
        },
        200,
      );
      const result = response.body.result;
      assert(!result.isError);
      assert.deepEqual(result.structuredContent, replay.action);
      assert.deepEqual(JSON.parse(result.content[0].text), replay.action);
    }
    verifyReads(events.slice(mcpAt), "mcp", 1, 1);
    console.log(
      "single=1 extra=" + span.filter((e) => e === "extraRead").length,
      "all A=" + size,
      "same-version dual-view=4 replay first=false",
    );
    assert.equal(n("batch"), submitted);
  }
  // W3R runs only the distinct unfinished business cases. No reference to any earlier action survives.
  const resume = process.env.OGW_CASE === "W3R";
  const [lead, other] = resume ? [second, bot] : [bot, second];
  const q = message(lead);
  if (resume) await deliver(second, q, null, 1, true);
  else await deliver(bot, q, null, 16);
  const start = events.length;
  await call(lead, "lookup", "/v1/outbound/actions/" + q.effect_key, undefined, 200);
  await call(other, "lookup", "/v1/outbound/actions/" + q.effect_key, undefined, 404);
  await call(lead, "lookup", "/v1/outbound/actions/" + q.effect_key, undefined, 403, "other");
  await call(lead, "reconcile", "/v1/outbound/actions/" + q.effect_key + "/reconcile", {}, 403, "r2");
  verifyReads(events.slice(start), "authority", 2, 0, 1);
  assert(!events.slice(start).some((x) => ["jmap", "writerAction"].includes(x)));
  for (const change of [{ cc: [] }, { body_html: null }, { references: [] }]) {
    const intent = { ...q.intent, ...change };
    await send(lead, { ...q, intent, intent_sha256: hash("TL-INTENT/v2", intent) }, 409);
  }
  if (!resume) await deliver(second, message(second), null, 1, true);
  for (const method of ["REQUEST", "CANCEL"]) await deliver(bot, message(bot, method), method);
  const before = n("jmap");
  for (const status of [201, 200])
    await call(bot, "revoke:caller", "/v1/outbound/revocations", { caller_subject: bot.caller_subject }, status);
  assert.equal((await send(bot, message(bot), 403)).body.code, "REVOKED");
  assert.equal(n("jmap"), before);
  console.log("bot=403 REVOKED jmap_delta=0");
  await deliver(human, message(human), null);
  console.log("takeover=accepted");

  // Isolate W from (7710,2). Both injections hold the callback and discard the frame locally.
  for (const [mode, lock] of [
    ["lossW", 1],
    ["lossLeader", 2],
  ]) {
    await pause(3100);
    const f = message(human);
    Object.assign(f.intent, { cc: [], bcc: [], attachments: [] });
    f.blobs = [];
    f.intent_sha256 = hash("TL-INTENT/v2", f.intent);
    const before = events.length;
    await arm(mode);
    const index = n("callbackPending");
    const response = send(human, f);
    await wait("callbackPending", index);
    assert(/^ogw_dev_[a-f0-9]{20}$/.test(admin.database));
    const held = await admin.query(`select pid,objid from pg_locks join pg_stat_activity using(pid)
      where datname=current_database() and usename='tl_ogw_writer' and locktype='advisory'
      and granted and classid=7710 and objid in (1,2) and objsubid=2 order by objid`);
    assert.deepEqual(
      held.rows.map((r) => Number(r.objid)),
      [1, 2],
    );
    assert.notEqual(held.rows[0].pid, held.rows[1].pid);
    const target = held.rows[lock - 1].pid;
    const killed = await admin.query(
      `select pg_terminate_backend(pid) ok from pg_stat_activity
      where pid=$1 and datname=current_database() and usename='tl_ogw_writer'`,
      [target],
    );
    assert(killed.rows[0].ok);
    const res = await response;
    const prior = await query(f);
    const span = events.slice(before);
    console.log(
      mode,
      "http",
      res.status,
      "closed",
      span.filter((e) => e === "destroyed:2").length,
      "state",
      prior.state,
    );
    assertWire(span, 1, 2);
    assert.equal(span.filter((e) => e === "destroyed:2").length, 1);
    assert.equal(res.status, 202);
    assert.equal(res.body.action.error_code, "UNCONFIRMED");
    assert.equal(prior.state, "reconcile_pending");
    assert(!prior.jmap_email_id && !prior.jmap_submission_id);
    if (lock === 1) {
      await arm("slotAbsent");
      const pos = events.length;
      const failure = await call(human, "reconcile", "/v1/outbound/actions/" + f.effect_key + "/reconcile", {});
      const row = await query(f);
      const audit = await admin.query(
        "select event_type,reason from tl_ogw.audit_events where action_id=$1 and state_version=$2",
        [row.action_id, row.state_version],
      );
      console.log(
        "slot failure",
        failure.status,
        row.error_code,
        "version delta",
        Number(row.state_version) - Number(prior.state_version),
        "events",
        audit.rowCount,
      );
      assert.equal(failure.status, 202);
      assert.equal(row.error_code, "LOOKUP_FAILED");
      assert.equal(Number(row.state_version), Number(prior.state_version) + 1);
      assert.deepEqual(audit.rows, [{ event_type: "unresolved", reason: "LOOKUP_FAILED" }]);
      assert.equal(n("slotUnavailable"), 1);
      assert(!events.slice(pos).some((e) => ["jmap", "wireWrite", "upload", "session", "rpc"].includes(e)));
    }
    await arm("normal");
  }
}).catch(report);
