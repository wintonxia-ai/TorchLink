import assert from "node:assert/strict";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

// Only report indexed protocol facts. Neither the SMTP explanation nor an address crosses IPC.
function status(row) {
  if (!row || typeof row !== "object") return "missing";
  const delivered = ["yes", "no", "queued", "unknown"].includes(row.delivered) ? row.delivered : "?";
  const code =
    typeof row.smtpReply === "string" && /^([245]\d{2})(?: ([245]\.\d{1,3}\.\d{1,3}))?(?: |$)/.exec(row.smtpReply);
  return [code?.[1] ?? "?", code?.[2] ?? "?", delivered].join("/");
}
export function facts(data, expected) {
  const rows = data.methodResponses?.filter(([method, , tag]) => method === "EmailSubmission/set" && tag === "c1");
  const s = rows?.length === 1 && rows[0][1]?.created?.s;
  const map = s?.deliveryStatus;
  const extra = Object.keys(map ?? {}).filter((k) => !expected.includes(k)).length;
  return ["rcpt", s?.id ? "created" : "unknown", extra, ...expected.map((k) => status(map?.[k]))].join("|");
}

export function collected(source, s, expected) {
  const undo = ["final", "canceled", "pending"].includes(s?.undoStatus) ? s.undoStatus : "missing";
  const map = s?.deliveryStatus;
  const extra = Object.keys(map ?? {}).filter((k) => !expected.includes(k)).length;
  const item = (k) => {
    const v = map?.[k];
    return status(v) + (v?.smtpReply === "250 2.1.5 Queued" ? "/exact" : "");
  };
  return [source, undo, extra, ...expected.map(item)].join("|");
}
export function capture(socket, frame, event, allowed, context = {}, get) {
  const body = JSON.parse(frame.subarray(frame.indexOf("\r\n\r\n") + 4));
  if (get) {
    const [, args, tag] = get;
    assert(
      context.sid &&
        args.accountId === context.account &&
        tag === "q" &&
        args.ids.length === 1 &&
        args.ids[0] === context.sid,
    );
    assert.deepEqual(args.properties, [
      "id",
      "emailId",
      "threadId",
      "identityId",
      "envelope",
      "deliveryStatus",
      "undoStatus",
    ]);
  } else {
    const submission = body.methodCalls[1][1];
    const targets = submission.create.s.envelope.rcptTo.map((x) => x.email);
    assert(targets.length && targets.every((v, i) => v === allowed[i]), "unexpected target");
    Object.assign(context, { addresses: targets, account: submission.accountId, sid: undefined });
    event("targets:" + targets.length);
  }
  const { addresses } = context;
  let raw = Buffer.alloc(0);
  function inspect(bytes) {
    try {
      if (raw.length + bytes.length > 1024 * 1024) throw Error();
      raw = Buffer.concat([raw, bytes]);
      const end = raw.indexOf("\r\n\r\n");
      if (end < 0) return;
      const length = Number(/^content-length: *(\d+) *\r?$/im.exec(raw.toString("latin1", 0, end))?.[1]);
      const reply = raw.subarray(end + 4);
      if (reply.length < length) return;
      if (reply.length !== length) throw Error();
      const data = JSON.parse(reply);
      if (get) {
        const row = data.methodResponses[0][1].list[0];
        assert(row.id === context.sid);
        event(collected("extra", row, addresses));
      } else {
        event(facts(data, addresses));
        const s = data.methodResponses.find(([method, , tag]) => method === "EmailSubmission/set" && tag === "c1")?.[1]
          .created?.s;
        context.sid = s?.id;
        if (context.typed) {
          event(collected("direct", s, addresses));
          if (s?.undoStatus == null || addresses.some((k) => s?.deliveryStatus?.[k] == null)) event("needRead");
        }
      }
    } catch {
      event("unreadableReply");
    }
    socket.off("data", inspect);
  }
  socket.on("data", inspect);
}

const bindingSql = "select * from tl_ogw.v2_bindings where space_key=$1 and caller_subject=$2 and sender_address=$3";
const same = (args, expected) =>
  args.length === 1 &&
  Array.isArray(args[0]) &&
  args[0].length === expected.length &&
  expected.every((v, i) => typeof v === "string" && v.length > 0 && args[0][i] === v);

function actionSql(space, column) {
  return `select x.*,e.reason as r2 from (select effect_key,action_id,state,state_version,error_code,intent_sha256,recipient,
  to_list,cc_list,bcc_list,jmap_submission_id,coalesce(wire_id,rfc_message_id) as rfc_message_id,
  state='claimed' and statement_timestamp() >= claimed_at + interval '30 seconds' as expired from tl_ogw.outbound_actions where caller_subject=$1 and sender_address=$2 and account_id=$3 and identity_id=$4 and space_key='${space}' and ${column}=$5) x left join tl_ogw.audit_events e
    on e.action_id=x.action_id and e.state_version=x.state_version and e.event_type in ('accepted_direct','accepted_lookup')`;
}

// The fixture passes verified ownership tuples in memory. No parameter or query text crosses IPC.
export function readObserver(owners, emit) {
  const active = new WeakMap();
  return (client, sql, args) => {
    if (client.user !== "tl_ogw_reader") return emit("writerAction");
    const tx = active.get(client);
    if (!tx && sql === "BEGIN READ ONLY" && !args.length) {
      active.set(client, {});
      return emit("readOnly");
    }
    if (!tx) return emit("otherReader");
    if ((sql === "COMMIT" || sql === "ROLLBACK") && !args.length) {
      active.delete(client);
      return emit(!tx.selected ? "otherReader" : sql === "COMMIT" ? "readCommit" : "readRollback");
    }
    if (!tx.owner && sql === bindingSql) {
      const owner = owners.find((o) => same(args, [o.space_key, o.caller_subject, o.sender_address]));
      if (!owner || !/^[a-f0-9]{64}$/.test(owner.space_key)) return emit("otherReader");
      tx.owner = owner;
      return emit("bindingRead");
    }
    if (!tx.owner || tx.selected) return emit("otherReader");
    const o = tx.owner;
    const value = args[0]?.[4];
    if (!same(args, [o.caller_subject, o.sender_address, o.account_id, o.identity_id, value]))
      return emit("otherReader");
    const byKey = /^[a-f0-9]{64}$/.test(value);
    if (!byKey && !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value))
      return emit("otherReader");
    if (sql !== actionSql(o.space_key, byKey ? "effect_key" : "action_id")) return emit("otherReader");
    tx.selected = true;
    emit(byKey ? "keyRead" : "idRead");
    return emit("readerSelect");
  };
}

export function readCounts(events) {
  const names = [
    "readOnly",
    "bindingRead",
    "readerSelect",
    "keyRead",
    "idRead",
    "readCommit",
    "readRollback",
    "otherReader",
    "writerAction",
    "jmap",
  ];
  return Object.fromEntries(names.map((name) => [name, events.filter((e) => e === name).length]));
}
export function verifyReads(events, path, keyRead, idRead, readRollback = 0) {
  const actual = readCounts(events);
  const n = keyRead + idRead;
  const expected = {
    readOnly: n,
    bindingRead: n,
    readerSelect: n,
    keyRead,
    idRead,
    readCommit: n - readRollback,
    readRollback,
    otherReader: 0,
    writerAction: 0,
    jmap: 0,
  };
  if (process.env.OGW_CASE) {
    assert(["dual", "mcp", "authority", "tool", "recovered"].includes(path));
    const file = join(process.env.OGW_TEMP, process.env.OGW_CASE + ".jsonl");
    appendFileSync(file, JSON.stringify({ at: new Date().toISOString(), path, expected, actual }) + "\n", {
      flush: true,
    });
  }
  for (const name of Object.keys(expected)) assert.equal(actual[name], expected[name], path + " " + name);
  console.log(
    "reads",
    path,
    "begin/bind/select/end",
    n,
    "by key",
    keyRead,
    "by id",
    idRead,
    "rollback",
    readRollback,
    "other/writer/jmap=0",
  );
}

export function verifyRecord(events, state, count, route = "send") {
  const code = process.env.OGW_CASE;
  if (!code) return;
  const path = join(process.env.OGW_TEMP, code + ".jsonl");
  const rows = readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .map((s) => JSON.parse(s));
  const seq = events.filter((e) => e === "batch").length;
  const current = rows.filter((r) => r.seq === seq);
  assert(current.some((r) => r.evidence));
  assert(!current.some((r) => r.evidence?.includes("|452/") || r.evidence === "unreadableReply"));
  const actual = current.find((r) => r.route === route && r.state === state);
  assert(actual, "missing durable gateway evidence");
  console.log("checkpoint", code, seq, route, state, JSON.stringify(actual.summary));
  if (count === 0) assert.equal(actual.summary, "not_selected");
  else if (state === "reconcile_pending") assert.equal(actual.summary, null);
  else assert.deepEqual(actual.summary, { accepted: count, failed: 0, unknown: 0, result: "all_accepted" });
}
export function reportRecipients(events, count, dropped = false) {
  assert.deepEqual(
    events.filter((e) => e.startsWith("targets:")),
    ["targets:" + count],
  );
  for (const e of events) if (/^(direct|extra|proof)\|/.test(e)) console.log("evidence", e);
  const replies = events.filter((e) => e.startsWith("rcpt|"));
  console.log("recipient evidence", replies[0] ?? (dropped ? "reply dropped" : "unknown"), "targets", count);
  assert.equal(replies.length, dropped ? 0 : 1);
  if (!dropped) assert.equal(replies[0].split("|")[1], "created");
}
