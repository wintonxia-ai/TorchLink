import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { Server } from "node:https";
import { createRequire } from "node:module";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readObserver } from "../../../packages/outbound-gateway/runtime/test/recipients.mjs";
import { recorder } from "./wave2-trace.mjs";
import { boundary, facts, totals, tracedFork, validate, verifyTotals } from "./wave2-windows.mjs";

const runtime = new URL("../../../packages/outbound-gateway/runtime/", import.meta.url);
const bot = {
  space_key: "a".repeat(64),
  caller_subject: "actor",
  sender_address: "mailbox",
  account_id: "account",
  identity_id: "identity",
};
const domain = "synthetic.invalid";
const source = readFileSync(new URL("dist/database.js", runtime), "utf8").replaceAll("\r\n", "\n");
const template = (name) =>
  source
    .split("const " + name + " = " + String.fromCharCode(96))[1]
    .split(String.fromCharCode(96))[0]
    .replaceAll("\\\\", "\\");
const reader = () => ({ user: "tl_ogw_reader" });
const writer = () => ({ user: "tl_ogw_writer" });
const key = (i) => i.toString(16).padStart(64, "0");
const action = (i) => ({ effect_key: key(i), action_id: "local-" + i, state_version: "3", state: "accepted" });
const response = (i) =>
  JSON.stringify({ action: action(i), first: true, recipient_summary: { accepted: 1, result: "all_accepted" } });

function healthSql(client) {
  return [
    ["show server_version_num"],
    ["show transaction_read_only"],
    ["BEGIN READ ONLY"],
    [template("shape")],
    ["select 1 from tl_ogw.outbound_actions where wire_domain<>$1 limit 1", [domain]],
    [template("permissions"), [client.user, client.user === writer().user, 4]],
    ["COMMIT"],
  ];
}
const lease = "select pg_try_advisory_lock(7710,2) as held";
const select = [
  "select x.*,e.reason as r2 from (select effect_key,action_id,state,state_version,error_code,intent_sha256,recipient,",
  "  to_list,cc_list,bcc_list,jmap_submission_id,coalesce(wire_id,rfc_message_id) as rfc_message_id,",
  "  state='claimed' and statement_timestamp() >= claimed_at + interval '30 seconds' as expired from tl_ogw.outbound_actions where caller_subject=$1 and sender_address=$2 and account_id=$3 and identity_id=$4 and space_key='" +
    bot.space_key +
    "' and effect_key=$5) x left join tl_ogw.audit_events e",
  "    on e.action_id=x.action_id and e.state_version=x.state_version and e.event_type in ('accepted_direct','accepted_lookup')",
].join("\n");
function readSql(i) {
  return [
    ["BEGIN READ ONLY"],
    [
      "select * from tl_ogw.v2_bindings where space_key=$1 and caller_subject=$2 and sender_address=$3",
      [bot.space_key, bot.caller_subject, bot.sender_address],
    ],
    [select, [bot.caller_subject, bot.sender_address, bot.account_id, bot.identity_id, key(i)]],
    ["COMMIT"],
  ];
}

function fixture() {
  const trace = recorder(bot, domain);
  const events = [];
  const groups = [];
  let mark = 0;
  const observe = readObserver([bot], (e) => events.push(e));
  function query(scope, client, [sql, ...args], result = {}) {
    observe(client, sql, args);
    trace.query(scope, client, sql, args)({ command: sql, ...result });
  }
  function cut() {
    const actual = facts(events.slice(mark), trace.cut());
    mark = events.length;
    return actual;
  }
  function check(kind, ordinal) {
    const actual = cut();
    validate(actual, kind, ordinal);
    groups.push({ kind, actual });
    return actual;
  }
  function health(boot, change = () => {}) {
    if (!boot) events.push("observedHttp");
    const scope = boot ? null : trace.request("GET", "/health/ready");
    for (const c of [writer(), reader()]) {
      const statements = healthSql(c);
      change(c, statements);
      for (const step of statements) query(scope, c, step);
    }
    events.push(...Array(6).fill("jmap"));
    if (boot) {
      query(scope, writer(), [lease]);
      trace.listen();
      events.push("listen");
    } else scope.end(200);
  }
  function post(kind, ordinal) {
    const bind = kind === "bind" || kind === "review";
    events.push("observedHttp");
    const scope = trace.request("POST", "/v2/outbound/" + (bind ? "bindings" : "send"));
    const c = writer();
    const transactions = bind ? (kind === "bind" ? [5, 6] : [5, 5]) : [7, 6, 5, 6];
    for (const size of transactions) {
      for (let j = 1; j < size; j++) query(scope, c, ["synthetic writer step"]);
      query(scope, c, ["COMMIT"]);
    }
    events.push(...Array(bind ? 2 : kind === "invite" ? 4 : 3).fill("jmap"));
    if (!bind) events.push("batch", "wireWrite");
    scope.end(kind === "bind" ? 201 : 200, bind ? "{}" : response(ordinal));
    check(kind);
  }
  function replay(i, change = () => {}) {
    events.push("observedHttp");
    const input = {
      binding: { ...bot },
      client: reader(),
      url: "/v1/outbound/actions/" + key(i),
      steps: readSql(i),
      row: { ...action(i), r2: "R2:A" },
      echo: response(i),
      ack: "COMMIT",
    };
    change(input);
    const scope = trace.request("GET", input.url);
    for (const step of input.steps) {
      const result =
        step[0] === "COMMIT"
          ? { command: input.ack }
          : { rowCount: 1, rows: [step[1]?.length === 3 ? input.binding : input.row] };
      query(scope, input.client, step, result);
    }
    scope.end(200, input.echo);
  }
  return { health, check, post, replay, events, cut, groups, trace };
}

function first() {
  const f = fixture();
  f.health(true);
  f.check("boot");
  f.post("send", 1);
  return f;
}

function cases() {
  test("full split retains 13 business reads, two distinct verifications and 11 single writes", () => {
    const f = fixture();
    f.health(true);
    f.check("boot");
    for (let i = 0; i < 3; i++) f.post("bind");
    f.health(false);
    f.check("ready");
    f.check("idle");
    f.post("send", 1);
    f.post("review");
    for (let i = 2; i <= 8; i++) {
      f.post("send", i);
      f.replay(i);
      f.check("draft", i);
    }
    for (let i = 9; i <= 11; i++) {
      f.check("idle");
      f.post("invite", i);
    }
    for (let i = 9; i <= 11; i++) {
      f.replay(i);
      f.replay(i);
      f.check("history", i);
    }
    const result = totals(f.events, f.groups);
    verifyTotals(result);
    assert.equal(f.events.filter((e) => e === "batch").length, 11);
    assert.notEqual(result.all.readOnly, 13);
    assert.equal(result.business, 13);
    assert.equal(result.all.writerAction, 322);
    assert.throws(() => verifyTotals(totals([...f.events, "readOnly"], f.groups)));
    assert.throws(() => verifyTotals(totals(f.events, f.groups.slice(1))));
    assert.throws(() => verifyTotals(totals([...f.events, "observedHttp"], f.groups)));
    assert.throws(() => verifyTotals(totals(f.events, f.groups.toReversed())));
    assert.throws(() => verifyTotals({ ...result, business: 12 }));
    const safe = JSON.stringify(f.groups);
    for (const field of [...Object.values(bot), domain, "local-1", key(1), "select "]) assert(!safe.includes(field));
  });
  for (const [label, change] of Object.entries({
    "missing statement": (a) => a.steps.splice(1, 1),
    duplicate: (a) => a.steps.push(["COMMIT"]),
    "wrong URL key": (a) => {
      a.url = "/v1/outbound/actions/" + key(2);
    },
    "wrong SQL key": (a) => {
      a.steps[2][1][4] = key(2);
    },
    "wrong route": (a) => {
      a.url = "/health/ready";
    },
    "binding result changed": (a) => {
      a.binding.account_id = "changed";
    },
    "wrong binding": (a) => {
      a.steps[1][1][2] = "different";
    },
    "missing dimension": (a) => a.steps[2][1].splice(3, 1),
    "wrong identity": (a) => {
      a.steps[2][1][3] = "other";
    },
    "same count SQL substitution": (a) => {
      a.steps[1][0] = "select 1";
    },
    "no same-version condition": (a) => {
      a.steps[2][0] = select.replace("e.state_version=x.state_version", "true");
    },
    "wrong result version": (a) => {
      a.row.state_version = "4";
    },
    "wrong receipt": (a) => {
      a.row.r2 = "R2:U";
    },
    "wrong response": (a) => {
      a.echo = response(2);
    },
    "wrong pool": (a) => {
      a.client = writer();
    },
    "extra read": (a) => a.steps.splice(2, 0, ["select 1"]),
    "unexpected write": (a) => a.steps.push(["UPDATE synthetic SET n=0"]),
    "missing commit": (a) => a.steps.pop(),
    rollback: (a) => {
      a.steps[3] = ["ROLLBACK"];
    },
    "commit did not complete": (a) => {
      a.ack = "ROLLBACK";
    },
  }))
    test("reject " + label, () => {
      const f = first();
      f.replay(1, change);
      assert.throws(() => f.check("draft", 1));
    });
  for (const [name, change] of Object.entries({
    "shape replacement": (list) => {
      list[3][0] += " ";
    },
    "role substitution": (list) => {
      list[5][1][0] = "other";
    },
    "wrong domain": (list) => {
      list[4][1][0] = "wrong";
    },
    "writer lease in place of query": (list) => {
      list[3] = [lease];
    },
    "template order": (list) => {
      [list[4], list[5]] = [list[5], list[4]];
    },
    "double begin": (list) => list.push(["BEGIN READ ONLY"]),
  }))
    test("reject health " + name, () => {
      for (const pool of ["tl_ogw_writer", "tl_ogw_reader"]) {
        const f = fixture();
        f.health(true, (c, list) => {
          if (c.user === pool) change(list);
        });
        assert.throws(() => f.check("boot"));
      }
    });
  test("reject missed or duplicated IPC, concurrent imbalance, JMAP, writer and cross-window events", () => {
    for (const event of [
      "observedHttp",
      "readOnly",
      "writerAction",
      "jmap",
      "extraRead",
      "wireWrite",
      "readRollback",
    ]) {
      const f = first();
      f.replay(1);
      f.events.push(event);
      assert.throws(() => f.check("draft", 1));
    }
    const f = first();
    f.replay(1);
    f.events.pop();
    assert.throws(() => f.check("draft", 1));
    f.replay(1);
    assert.throws(() => f.check("history", 1));
    f.replay(1);
    assert.throws(() => f.check("idle")); // preview
    f.post("send", 2);
    f.replay(1);
    f.replay(2);
    assert.throws(() => f.check("history", 1));
    f.trace.request("GET", "/health/ready");
    assert.throws(() => f.check("idle"));
    assert.throws(() => f.check("idle")); // still open across the cut
  });
  test("reject same total with events migrated between two valid windows", () => {
    const f = first();
    f.replay(1);
    const prior = f.cut();
    f.replay(1);
    const next = f.cut();
    prior.readOnly--;
    next.readOnly++;
    assert.equal(prior.readOnly + next.readOnly, 2);
    for (const actual of [prior, next]) assert.throws(() => validate(actual, "draft", 1));
  });
}

// Exercise the actual preload chain with in-memory responses. No ports, PG sessions or JMAP.
if (new URL(import.meta.url).search === "?fake") {
  const pg = createRequire(new URL("package.json", runtime))("pg");
  pg.Client.prototype.query = async (sql, values) => ({
    command: sql,
    rowCount: 1,
    rows: [values?.length === 3 ? bot : { ...action(1), r2: "R2:A" }],
  });
  const net = await import("node:net");
  net.Server.prototype.listen = () => {};
  process.syntheticTransport = true;
} else if (process.argv.includes("--in-memory")) {
  const pg = createRequire(new URL("package.json", runtime))("pg");
  const client = (c) => Object.assign(Object.create(pg.Client.prototype), c);
  assert.equal(process.syntheticTransport, true);
  const server = new Server();
  async function checks() {
    for (const c of [client(reader()), client(writer())]) for (const args of healthSql(c)) await c.query(...args);
    for (let i = 0; i < 6; i++) process.send({ event: "jmap" });
  }
  await checks();
  await client(writer()).query(lease);
  server.listen();
  server.on("request", async ({ method, url }, res) => {
    if (url === "/health/ready") await checks();
    else if (method === "POST") {
      const c = client(writer());
      for (const size of [7, 6, 5, 6]) {
        for (let j = 1; j < size; j++) await c.query("synthetic");
        await c.query("COMMIT");
      }
      for (const event of ["jmap", "jmap", "jmap", "wireWrite", "batch"]) process.send({ event });
    } else {
      const c = client(reader());
      for (const args of readSql(1)) await c.query(...args);
    }
    res.end(response(1));
  });
  const request = (method, url) =>
    new Promise((resolve) => {
      server.emit("request", { method, url }, { statusCode: 200, end: () => resolve() });
    });
  process.on("message", async ({ step }) => {
    if (step === "ready") await request("GET", "/health/ready");
    if (step === "send") await request("POST", "/v2/outbound/send");
    if (step === "history") await Promise.all([1, 2].map(() => request("GET", "/v1/outbound/actions/" + key(1))));
    process.send({ event: "complete" });
  });
  process.send({ event: "complete" });
} else {
  cases();
  test("original IPC and second preload agree through boot, ready, send, overlapping GETs and idle tail", async () => {
    const child = tracedFork(fork, fileURLToPath(import.meta.url), ["--in-memory"], {
      cwd: runtime,
      env: {
        SystemRoot: process.env.SystemRoot,
        OGW_PROFILE: "v2",
        TEST_OWNERS: JSON.stringify([bot]),
        OGW_MESSAGE_ID_DOMAIN: domain,
      },
      execArgv: ["--import", new URL("?fake", import.meta.url).href, "--import", "./test/observe.mjs"],
      stdio: ["ignore", "ignore", "inherit", "ipc"],
    });
    const events = [];
    child.on("message", (m) => events.push(m.event));
    const exit = once(child, "exit");
    try {
      let serial = 0;
      for (const kind of ["boot", "ready", "send", "history", "idle"]) {
        const done = new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(Error("no synthetic group")), 5000);
          function onEvent(m) {
            if (m.event !== "complete") return;
            clearTimeout(timer);
            child.off("message", onEvent);
            resolve();
          }
          child.on("message", onEvent);
        });
        if (serial) child.send({ step: kind });
        await done;
        const { marker, snapshot } = await boundary(child, ++serial);
        assert.equal(events.at(-1), marker);
        validate(facts(events.splice(0), snapshot), kind, 1);
      }
    } finally {
      child.kill();
      await exit;
    }
  });
}
