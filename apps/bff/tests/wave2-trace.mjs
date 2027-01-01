// Test-only preload. Share the original observer's PG client, never its connection or request data.
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { Server } from "node:https";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { readObserver } from "../../../packages/outbound-gateway/runtime/test/recipients.mjs";

// Exact UTF-8 templates in the frozen runtime. No whitespace folding or prefix matches.
const shape = "17c945f538027998de58a7778c246ea4902ad4ef2c5a76176b2ce36a97b38c61";
const permissions = "f87e55820a5d566d77f46bc594110f09016661851a0343427a5c4c117d23b705";
const domainSql = "select 1 from tl_ogw.outbound_actions where wire_domain<>$1 limit 1";
const plain = new Map([
  ["show server_version_num", "version"],
  ["show transaction_read_only", "mode"],
  ["BEGIN READ ONLY", "begin"],
  ["COMMIT", "commit"],
  ["select pg_try_advisory_lock(7710,2) as held", "lease"],
]);

function healthStep(role, sql, args, domain) {
  if (typeof sql !== "string") return "invalid";
  if (!args.length && plain.has(sql)) return plain.get(sql);
  const hash = createHash("sha256").update(sql).digest("hex");
  if (!args.length && hash === shape) return "shape";
  const values = args[0];
  if (args.length !== 1 || !Array.isArray(values)) return "invalid";
  if (sql === domainSql && domain && values.length === 1 && values[0] === domain) return "domain";
  if (
    hash === permissions &&
    values.length === 3 &&
    values[0] === role &&
    values[1] === (role === "tl_ogw_writer") &&
    values[2] === 4
  )
    return "permissions";
  return "invalid";
}

function route(method, url) {
  if (method === "POST" && url === "/v2/outbound/send") return "send";
  if (method === "POST" && url === "/v2/outbound/bindings") return "bind";
  if (method === "GET" && url === "/health/ready") return "ready";
  if (method === "GET" && /^\/v1\/outbound\/actions\/[0-9a-f]{64}$/.test(url)) return "key";
  return "invalid";
}

// A replay must match the original server receipt, not just a well-formed key.
// Only the ordinal of that first-send case and boolean comparisons leave this scope.
export function recorder(bot, domain) {
  const sent = [];
  let open = 0;
  let pending = 0;
  let faults = 0;
  let calls = [];
  function start(kind, url) {
    open++;
    const item = { kind, status: 0, reader: [], writer: [], readerCommit: 0, writerCommit: 0 };
    calls.push(item);
    const health = kind === "boot" || kind === "ready";
    const original = kind === "key" ? sent.findIndex((a) => url === "/v1/outbound/actions/" + a.effect_key) : -1;
    const first = sent[original];
    const same = (a) =>
      Boolean(
        first &&
          a?.effect_key === first.effect_key &&
          a.action_id === first.action_id &&
          a.state_version === first.state_version &&
          a.state === "accepted",
      );
    const clients = new Map();
    const read = readObserver([bot], (tag) => item.reader.push(tag));
    let closed = false;
    function query(client, sql, args) {
      if (closed) faults++;
      pending++;
      const writer = client.user === "tl_ogw_writer";
      const pool = writer ? "writer" : "reader";
      if (!writer && client.user !== "tl_ogw_reader") faults++;
      if (health || kind === "key") {
        const steps = item[pool];
        if (health) steps.push(healthStep(client.user, sql, args, domain));
        else if (writer) faults++;
        else read(client, sql, args);
        if (steps.at(-1) === "lease") {
          if (
            kind !== "boot" ||
            !writer ||
            clients.get(pool) === client ||
            item.readerCommit !== 1 ||
            item.writerCommit !== 1
          )
            faults++;
        } else {
          if (!clients.has(pool)) clients.set(pool, client);
          if (clients.get(pool) !== client) faults++;
        }
      } else if (writer) item.writes = (item.writes ?? 0) + 1;
      else faults++;
      return (result) => {
        pending--;
        if (!result || closed) faults++;
        if (sql === "COMMIT" && result?.command === "COMMIT") item[pool + "Commit"]++;
        if (kind === "key" && item.reader.at(-1) === "bindingRead") {
          const binding = result?.rows?.[0];
          item.bound =
            result?.rowCount === 1 &&
            ["space_key", "caller_subject", "sender_address", "account_id", "identity_id"].every(
              (field) => binding?.[field] === bot[field],
            );
        }
        if (kind === "key" && item.reader.at(-1) === "readerSelect" && sql !== "COMMIT") {
          const row = result?.rows?.[0];
          item.row =
            result?.rowCount === 1 && same(row) && args[0]?.[4] === first?.effect_key && row.r2 === first.reason;
        }
      };
    }
    function end(status, body) {
      open--;
      closed = true;
      item.status = status;
      if (kind !== "send" && kind !== "key") return;
      try {
        const { action, first: won, recipient_summary: summary } = JSON.parse(body);
        const all = summary?.result === "all_accepted" && [1, 2].includes(summary.accepted);
        if (kind === "send") {
          if (
            !won ||
            !all ||
            action?.state !== "accepted" ||
            !action.action_id ||
            !action.state_version ||
            !/^[0-9a-f]{64}$/.test(action.effect_key) ||
            sent.some((a) => a.effect_key === action.effect_key)
          )
            faults++;
          else
            sent.push({
              effect_key: action.effect_key,
              action_id: action.action_id,
              state_version: action.state_version,
              reason: "R2:" + "A".repeat(summary.accepted),
            });
        } else {
          item.original = original + 1;
          item.echo = all && same(action) && first.reason.length === summary.accepted + 3;
        }
      } catch {
        faults++;
      }
    }
    return { query, end };
  }
  const boot = start("boot");
  let listening = false;
  return {
    listen() {
      if (listening) faults++;
      listening = true;
      boot.end(0);
    },
    request(method, url) {
      if (!listening) faults++;
      return start(route(method, url), url);
    },
    query(scope, client, sql, args) {
      const context = scope ?? (listening ? undefined : boot);
      if (context) return context.query(client, sql, args);
      faults++;
      return () => {};
    },
    cut() {
      const snapshot = { calls, open, pending, faults };
      calls = [];
      return snapshot;
    },
  };
}

function install() {
  const owner = JSON.parse(process.env.TEST_OWNERS)[0];
  const trace = recorder(owner, process.env.OGW_MESSAGE_ID_DOMAIN);
  const context = new AsyncLocalStorage();
  const listen = Server.prototype.listen;
  Server.prototype.listen = function (...args) {
    trace.listen();
    return listen.apply(this, args);
  };
  const emit = Server.prototype.emit;
  Server.prototype.emit = function (name, ...args) {
    if (name !== "request") return emit.call(this, name, ...args);
    const [req, res] = args;
    process.send({ event: "observedHttp" });
    const call = trace.request(req.method, req.url);
    const end = res.end;
    res.end = function (body, ...rest) {
      call.end(this.statusCode, body);
      return end.call(this, body, ...rest);
    };
    return context.run(call, () => emit.call(this, name, ...args));
  };
  const { Client } = createRequire(resolve("package.json"))("pg");
  const query = Client.prototype.query;
  Client.prototype.query = function (sql, ...args) {
    const done = trace.query(context.getStore(), this, sql, args);
    const result = query.call(this, sql, ...args);
    // Observe completion without returning a different promise or delaying a query.
    result.then(done, () => done(null));
    return result;
  };
  let sequence = 0;
  process.stdin.on("data", (chunk) => {
    for (const byte of chunk) {
      if (byte !== 10) throw Error("invalid boundary");
      process.send({ event: "fence:" + ++sequence, snapshot: trace.cut() });
    }
  });
}

if (new URL(import.meta.url).search === "?observe") install();
