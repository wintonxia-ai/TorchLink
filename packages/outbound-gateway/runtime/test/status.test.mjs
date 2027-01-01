import assert from "node:assert/strict";
import test from "node:test";
import { cas } from "../dist/ledger.js";
import { lookup, lookupTool, view } from "../dist/lookup.js";
import { fields, prove, statuses } from "../dist/proof.js";
import { parse } from "../dist/protocol.js";

import { readObserver, verifyReads } from "./recipients.mjs";

const all = ["t", "copy", "blind"];
const fresh = () => ({
  effect_key: "a".repeat(64),
  action_id: "f613c8f4-48fc-482b-8180-2316e87020af",
  state_version: "2",
  state: "accepted",
  error_code: null,
  to_list: [all[0]],
  cc_list: [all[1]],
  bcc_list: [all[2]],
  recipient: "t",
  rfc_message_id: "message",
});
const p = {
  sub: "subject",
  caller_subject: "subject",
  box: { sender_address: "from", accountId: "acc", identityId: "me" },
  space: "b".repeat(64),
  upgraded: true,
  claims: { view: "r2" },
};
const yes = { delivered: "yes", smtpReply: "250" };
const queued = { delivered: "queued", smtpReply: "250 2.1.5 ok" };
const no = { delivered: "no", smtpReply: "452 4.4.5 failed" };
const packet = (deliveryStatus, undoStatus = "final") => ({ deliveryStatus, undoStatus });
test("verified immediate CE profile is pinned by deployment, never by response metadata", async (t) => {
  const previous = { ...process.env };
  t.after(() => {
    for (const k of ["OGW_VERIFIED_JMAP", "OGW_PROFILE"]) {
      if (previous[k] === undefined) delete process.env[k];
      else process.env[k] = previous[k];
    }
  });
  const exact = "250 2.1.5 Queued";
  const known = "stalwart-ce/0.13.3:immediate";
  const report = { delivered: "unknown", smtpReply: exact };
  const instant = packet({ t: yes, copy: queued, blind: no }, "pending");
  const snapshot = packet({ t: report, copy: report, blind: report });
  for (const [index, profile] of [
    "",
    "stalwart-ce/0.13.2:immediate",
    "stalwart-ce/0.13.3:hold",
    "stalwart-ce/0.13.3:cancel",
    "other:immediate",
    known,
  ].entries()) {
    process.env.OGW_PROFILE = "v2";
    process.env.OGW_VERIFIED_JMAP = profile;
    const { statuses: classify } = await import("../dist/proof.js?profile=" + index);
    process.env.OGW_VERIFIED_JMAP = profile === known ? "" : known;
    const decision = (...packets) => {
      const a = fresh();
      for (const row of packets) classify(a, { ...row, version: known });
      return a.r2.replaceAll("?", "U");
    };
    assert.equal(decision(instant), profile === known ? "AAR" : "UUR");
    assert.equal(decision(snapshot), profile === known ? "AAA" : "UUU");
    assert.equal(decision(packet({ t: yes, copy: no, blind: queued })), "ARA");
    if (profile !== known) continue;
    assert.equal(decision(instant, snapshot), "AAR");
    assert.equal(decision(snapshot, instant), "AAR");
    assert.equal(decision({ ...snapshot, undoStatus: "pending" }), "UUU");
    for (const undo of [null, undefined, 1, "Pending", "cancelled", "canceled", {}, false]) {
      assert.equal(decision({ ...instant, undoStatus: undo }), "UUR");
    }
    for (const invalid of [
      exact + " ",
      exact + "!",
      exact.toLowerCase(),
      " " + exact,
      exact + "\n",
      "250  2.1.5 Queued",
      "250 2.1.5 queued",
      "250",
      "250 ok",
      "250 2.1.5 Queued.",
      {},
      250,
    ]) {
      assert.equal(decision(packet({ t: { ...report, smtpReply: invalid }, copy: no, blind: queued })), "URA");
    }
    for (const reply of ["200", "299", "250 ok", "250 ", "250"]) {
      assert.equal(decision(packet({ t: { ...yes, smtpReply: reply }, copy: report, blind: no }, "pending")), "AUR");
    }
    for (const reply of [
      "199",
      "300",
      "250-",
      "250\t",
      "250\n",
      "2500",
      "２５０",
      " 250",
      "452 4.4.5",
      "250ok",
      250,
      null,
    ]) {
      assert.equal(decision(packet({ t: { ...yes, smtpReply: reply }, copy: no, blind: queued }, "pending")), "URA");
    }
    assert.equal(decision(packet({ t: { delivered: "yes" } }), packet({ t: { smtpReply: "250" } })), "UUU");
    assert.equal(
      decision(instant, packet({ t: report, copy: { delivered: "unknown", smtpReply: "250" }, blind: yes })),
      "AUR",
    );
    const legacy = { recipient: "t" };
    classify(legacy, packet({ t: yes }, "pending"));
    assert.equal(legacy.r2, "U");
    process.env.OGW_PROFILE = "v1";
    assert.equal(decision(instant), "UUR");
  }
});
test("freeze To Cc Bcc order, strict SMTP and undo status, reject extra addresses and duplicate keys", () => {
  const a = fresh();
  assert.equal(statuses(a, packet({ blind: no, copy: queued, t: yes })), false);
  assert.equal(a.r2, "AAR");
  for (const undo of ["pending", "canceled", "unknown", "", 4]) {
    const b = fresh();
    statuses(b, packet({ blind: no, copy: queued, t: yes }, undo));
    assert.equal(b.r2, "UUR");
  }
  for (const smtpReply of ["250ok", "250-", " 250", "250\t", "502", "452", "2.0.0", 250, null]) {
    const b = fresh();
    statuses(
      b,
      packet({
        t: { ...queued, smtpReply },
        copy: { delivered: "no" },
        blind: { delivered: "unknown", smtpReply: "250 ok" },
      }),
    );
    assert.equal(b.r2, "URU");
  }
  for (const malformed of [
    { T: yes, copy: no, blind: queued },
    "bad",
    [],
    { t: yes, blind: yes, copy: no, extra: yes },
  ]) {
    const b = fresh();
    statuses(b, packet(malformed));
    assert.equal(b.r2, "UUU");
  }
  assert.throws(() => parse('{"deliveryStatus":{"t":{},"\\u0074":{}}}'));
});
test("only missing evidence is filled, no cross-packet positive, explicit negative dominates contradiction", () => {
  const a = fresh();
  assert(statuses(a, packet({ t: yes, copy: null, blind: { delivered: "unknown" } })));
  assert.equal(a.r2, "A?U");
  statuses(a, packet({ t: no, copy: queued, blind: yes }));
  assert.equal(a.r2, "RAU");
  statuses(a, packet({ t: yes, copy: { delivered: "queued" }, blind: no }));
  assert.equal(a.r2, "RUR");
  const b = fresh();
  assert(statuses(b, packet({ t: yes, copy: no }, null)));
  assert(statuses(b, packet({ blind: yes })));
  assert.equal(b.r2, "?RA");
});
test("observe exact V2 transactions from real lookup templates; reject mutating, incomplete and excess traces", async () => {
  const owner = {
    space_key: p.space,
    caller_subject: p.caller_subject,
    sender_address: p.box.sender_address,
    account_id: p.box.accountId,
    identity_id: p.box.identityId,
    policy_id: "verified",
  };
  const row = fresh();
  const calls = [];
  const c = {
    on() {},
    off() {},
    release() {},
    async query(sql, ...args) {
      calls.push([sql, args]);
      return { command: sql, rows: [sql.includes("v2_bindings") ? owner : row] };
    },
  };
  const reader = { connect: async () => c };
  const get = (ref) =>
    lookup(reader, { ...p, rule: { policy_id: owner.policy_id }, box: { sender_address: p.box.sender_address } }, ref);
  await get({ effect_key: row.effect_key });
  await get({ action_id: row.action_id });
  assert.equal(calls.length, 8);
  const original = (sql) =>
    sql === "BEGIN READ ONLY"
      ? "readOnly"
      : sql.includes("from tl_ogw.outbound_actions")
        ? "readerSelect"
        : "otherReader";
  assert.equal(original(calls[1][0]), "otherReader");
  function run(changes = () => {}, user = "tl_ogw_reader", extra = []) {
    const events = [];
    const trace = readObserver([owner], (e) => events.push(e));
    const client = { user };
    const steps = structuredClone(calls);
    changes(steps);
    for (const [sql, args] of steps) trace(client, sql, args);
    verifyReads(events.concat(extra), "dual", 1, 1);
  }
  run();
  for (const alter of [
    (x) => x.splice(0, 1),
    (x) => x.splice(1, 1),
    (x) => x.splice(1, 0, ["select 1", []]),
    (x) => x.splice(2, 0, ["update tl_ogw.outbound_actions set state='claimed'", []]),
    (x) => x.splice(2, 0, x[1]),
    (x) => x.splice(2, 0, x[2]),
    (x) => x.splice(3, 0, ["select * from tl_ogw.audit_events", []]),
    (x) => x.push(...x.slice(0, 4)),
    (x) => (x[0][0] = "BEGIN READ WRITE"),
    (x) => (x[1][0] += "; select 1"),
    (x) => x[1][1][0].pop(),
    (x) => (x[2][0] = x[2][0].replace("identity_id=$4", "true")),
    (x) => (x[2][0] = x[2][0].replace("e.state_version=x.state_version", "true")),
    (x) => (x[2][0] = x[2][0].replace(owner.space_key, "c".repeat(64))),
    (x) => (x[2][1][0][4] = row.action_id),
    (x) => (x[3][0] = "ROLLBACK"),
    (x) => x[6][1][0].push("extra"),
    (x) => (x[6][0] = x[2][0]),
    (x) => (x[2][0] = { text: x[2][0] }),
    ...[0, 1, 2].map((i) => (x) => {
      x[1][1][0][i] = "wrong";
    }),
    ...[0, 1, 2, 3].map((i) => (x) => {
      x[2][1][0][i] = "wrong";
    }),
  ])
    assert.throws(() => run(alter), { code: "ERR_ASSERTION" });
  assert.throws(() => run(undefined, "tl_ogw_writer"), { code: "ERR_ASSERTION" });
  for (const name of ["jmap", "writerAction", "otherReader", "bindingRead", "readerSelect", "idRead", "readCommit"]) {
    assert.throws(() => run(undefined, undefined, [name]), { code: "ERR_ASSERTION" });
  }
});
test("six projections from the same version, corrupt/missing code fails closed, no envelope in DTO", () => {
  for (const [s, result] of Object.entries({
    AAA: "all_accepted",
    RRR: "all_failed",
    UUU: "all_unknown",
    ARA: "mixed",
    ARU: "failed_unknown",
    URU: "failed_unknown",
    UAA: "some_unknown",
  })) {
    const a = { ...fresh(), r2: "R2:" + s };
    const count = (c) => s.split(c).length - 1;
    const v = view(a, p);
    assert.deepEqual(v.recipient_summary, { accepted: count("A"), failed: count("R"), unknown: count("U"), result });
    assert.equal(Object.keys(v.action).length, 5);
    assert(!/blind|copy|R2:/.test(JSON.stringify(v)));
    assert.deepEqual(view(a, {}), { action: v.action });
    assert.equal(view({ ...a, state: "reconcile_pending" }, p).recipient_summary, null);
  }
  for (const r2 of [undefined, null, "", "R2:A", "R2:AAA ", "R2:AAAA", "R2:AA?", "R2:AAa", "AAR"]) {
    assert.deepEqual(view({ ...fresh(), r2 }, p).recipient_summary, {
      accepted: 0,
      failed: 0,
      unknown: 3,
      result: "all_unknown",
    });
  }
});
test("CAS writes one same-version audit, loser reads winner without event, MCP forced five-field READ ONLY", async () => {
  let changes = 0,
    reason,
    selected = 0;
  const old = { ...fresh(), state: "claimed", r2: "AR?" };
  const change = { state: "accepted", event: "accepted_direct", email: "e", submission: "s" };
  const calls = [];
  const c = {
    on() {},
    off() {},
    release() {},
    async query(sql, args) {
      calls.push(sql);
      if (sql.startsWith("update ")) {
        assert.deepEqual(args.slice(6), ["claimed", "2", "accepted", undefined, "e", "s"]);
        return { rows: changes++ === 0 ? [{ ...fresh(), state_version: "3" }] : [] };
      }
      if (sql.startsWith("insert ")) {
        assert.equal(reason, undefined);
        assert.deepEqual(args, ["subject", "accepted_direct", old.action_id, "3", "R2:ARU"]);
        reason = args[4];
        return {};
      }
      if (sql.startsWith("select ")) {
        assert.match(
          sql,
          /left join .*audit_events e\s+on e.action_id=x.action_id and e.state_version=x.state_version and e.event_type in/,
        );
        assert(sql.includes("space_key='" + p.space + "'"));
        assert.deepEqual(args, ["subject", "from", "acc", "me", old.effect_key]);
        selected++;
        return { rows: [{ ...fresh(), state_version: "3", r2: reason }] };
      }
      return { command: sql };
    },
  };
  const win = await cas(c, p, old, change),
    lost = await cas(c, p, { ...old, r2: "AAA" }, change);
  assert(win.won && win.action.direct && !lost.won && !lost.action.direct);
  assert.deepEqual(view(win.action, p), view(lost.action, p));
  assert.equal(lost.action.r2, "R2:ARU");
  calls.length = 0;
  const result = await lookupTool({ connect: async () => c }, () => p, { effect_key: old.effect_key });
  assert(!result.isError);
  assert.deepEqual(result.structuredContent, view(win.action, p).action);
  assert.equal(selected, 3);
  assert.equal(calls.length, 3);
  assert.equal(calls[0], "BEGIN READ ONLY");
  assert.equal(calls[2], "COMMIT");
});
test("ordered scans take two SID reads only and no cross-identity acceptance", async () => {
  for (const conflict of [false, true]) {
    const a = fresh(),
      scan = [];
    let count = 0;
    const addr = (email) => ({ email });
    const reply = await prove(p.box, a, 1, async (method, args) => {
      if (method === "Email/query") return { queryState: "ok", position: 0, total: 1, ids: ["e"] };
      if (method === "Email/get")
        return {
          list: [
            {
              id: "e",
              threadId: "thread",
              messageId: ["message"],
              from: [addr("from")],
              to: [addr("t")],
              cc: [addr("copy")],
              bcc: null,
            },
          ],
        };
      if (method === "EmailSubmission/query") {
        scan.push(args.filter.operator ?? "full");
        if (args.filter.operator)
          assert.deepEqual(args.filter.conditions, [{ threadIds: ["thread"] }, { identityIds: ["me"] }]);
        return { queryState: "ok", position: 0, total: 1, ids: ["s"] };
      }
      assert.equal(method, "EmailSubmission/get");
      assert.deepEqual(args, { ids: ["s"], properties: fields });
      count++;
      return {
        state: "consistent",
        list: [
          {
            id: "s",
            emailId: "e",
            threadId: "thread",
            identityId: conflict && count === 2 ? "other" : "me",
            envelope: { mailFrom: addr("from"), rcptTo: all.map(addr) },
            ...packet({ t: queued, copy: count === 1 ? yes : no, blind: count === 2 ? yes : null }),
          },
        ],
      };
    });
    assert.equal(count, 2);
    if (conflict) assert.equal(reply.reason, "CONFLICT");
    else {
      assert.deepEqual(scan, ["AND", "full", "AND", "full"]);
      assert.deepEqual(reply, { email: "e", submission: "s" });
      assert.equal(a.r2, "ARA");
    }
  }
});

test("unreadable slot enters unresolved CAS once, a CAS loser reads the winner without an event", async () => {
  const { reconcile } = await import("../dist/reconcile.js");
  for (const lose of [false, true]) {
    let loads = 0,
      updates = 0,
      reads = 0;
    const events = [];
    const old = { ...fresh(), state: "reconcile_pending" };
    const client = {
      on() {},
      off() {},
      release() {},
      async query(sql, args) {
        if (sql.startsWith("select ")) {
          reads++;
          return { rows: [reads === 1 ? old : { ...fresh(), state_version: "3" }] };
        }
        if (sql.startsWith("update ")) {
          updates++;
          assert.deepEqual(args.slice(4, 10), [
            old.effect_key,
            old.action_id,
            old.state,
            "2",
            old.state,
            "LOOKUP_FAILED",
          ]);
          return { rows: lose ? [] : [{ ...old, state_version: "3", error_code: "LOOKUP_FAILED" }] };
        }
        if (sql.startsWith("insert ")) events.push(args);
        return { command: sql };
      },
    };
    const user = {
      ...p,
      box: { ...p.box, auth: "" },
      slot() {
        loads++;
        throw Error("unreadable");
      },
    };
    const result = await reconcile({}, { connect: async () => client }, user, old.effect_key);
    assert.deepEqual([loads, updates, reads], [1, 1, lose ? 2 : 1]);
    assert.deepEqual(events, lose ? [] : [["subject", "unresolved", old.action_id, "3", "LOOKUP_FAILED"]]);
    assert.equal(result.status, lose ? 200 : 202);
    assert.equal(result.body.state_version, "3");
  }
});
