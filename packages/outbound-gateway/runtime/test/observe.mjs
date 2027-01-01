// Child-process instrumentation. No message text, SQL values, headers or DSNs leave this process.

import fs from "node:fs";
import { ServerResponse } from "node:http";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import { Server } from "node:net";
import { join } from "node:path";
import tls from "node:tls";
import pg from "pg";
import { intercept, mockEvidence } from "./injections.mjs";
import { capture, collected, readObserver } from "./recipients.mjs";
import { observer } from "./wire.mjs";

let sequence = 0;
const file = process.env.TEST_RECORD;
const save = (fields) => {
  if (file)
    fs.appendFileSync(file, JSON.stringify({ at: new Date().toISOString(), seq: sequence, ...fields }) + "\n", {
      flush: true,
    });
};
const event = (name) => {
  if (name === "batch") sequence++;
  if (/^(direct|extra|proof|rcpt)\|/.test(name) || ["receiptDropped", "unreadableReply"].includes(name))
    save({ evidence: name });
  process.send({ event: name });
};
// Capture only protocol enums and the validated scalar projection before the response leaves the gateway.
if (file) {
  const end = ServerResponse.prototype.end;
  const states = ["pending", "claimed", "accepted", "rejected", "reconcile_pending"];
  const outcomes = ["all_accepted", "all_failed", "all_unknown", "mixed", "failed_unknown", "some_unknown"];
  const count = (n) => (Number.isInteger(n) && n >= 0 && n <= 20 ? n : null);
  ServerResponse.prototype.end = function (body, ...rest) {
    const url = this.req?.url ?? "";
    if (
      typeof body === "string" &&
      sequence &&
      (url.endsWith("/send") || url.endsWith("/reconcile") || this.req?.method === "GET")
    ) {
      const response = JSON.parse(body);
      const state = response.action?.state ?? response.state;
      const v = response.recipient_summary;
      const route = url.endsWith("/send") ? "send" : url.endsWith("/reconcile") ? "reconcile" : "get";
      if (
        states.includes(state) &&
        (route === "reconcile" ||
          response.first === true ||
          (route === "get" && v) ||
          (route === "send" && !response.action))
      ) {
        const summary =
          v === null
            ? null
            : v === undefined
              ? "not_selected"
              : {
                  accepted: count(v.accepted),
                  failed: count(v.failed),
                  unknown: count(v.unknown),
                  result: outcomes.includes(v.result) ? v.result : "invalid",
                };
        save({ route, state, first: response.first === true, summary });
      }
    }
    return end.call(this, body, ...rest);
  };
}
const wire = observer(event);
const context = { typed: process.env.OGW_PROFILE === "v2" };
let mode = process.env.OGW_TEST_MODE;
let resume;
let wClient;
let leaseClient;
const watched = [];
process.on("message", (m) => {
  mode = m.mode;
  watched.length = 0;
  if (mode === "continue") resume?.();
  event("armed");
});

const listen = Server.prototype.listen;
Server.prototype.listen = function (...args) {
  event("listen");
  return listen.apply(this, args);
};

const connect = tls.connect;
tls.connect = (...args) => {
  const socket = connect(...args);
  if (+args[0].port === 58443) {
    socket.once("error", (e) => {
      if (/CERT|ISSUER|VERIFY/.test(e.code)) event("untrusted");
    });
    if (mode === "disconnect") socket.once("secureConnect", () => socket.destroy());
    if (mode === "blackhole") socket.pause();
    const originalWrite = socket.write;
    wire.attach(args[0], socket, (callback, frame, get) => monitor(socket, callback, frame, get));
    if ((mode === "lossW" || mode === "lossLeader") && socket.write !== originalWrite) watched.push(socket);
  }
  return socket;
};
const request = https.request;
https.request = (...args) => {
  event("jmap");
  if (mode === "proofIdentity" || mode === "proofEnvelope") return mockEvidence(mode, args[2], event);
  const req = wire.request(args[0], () => request(...args));
  if (context.typed && new URL(args[0]).pathname === "/jmap/") {
    const end = req.end;
    req.end = function (body, ...rest) {
      const [method, params] = JSON.parse(body).methodCalls[0];
      if (method === "EmailSubmission/query") {
        event(params.filter.operator === "AND" ? "scanA" : "scanB");
      }
      if (method === "EmailSubmission/get") {
        event("proofGet");
        this.once("response", (res) => {
          const chunks = [];
          res.on("data", (b) => chunks.push(b));
          res.on("end", () => {
            try {
              const rows = JSON.parse(Buffer.concat(chunks)).methodResponses[0][1].list;
              for (const row of rows) event(collected("proof", row, context.addresses));
            } catch {
              event("unreadableReply");
            }
          });
        });
      }
      return end.call(this, body, ...rest);
    };
  }
  return req;
};
// Simulate a read-only mount without persisting any credential. All other paths use real fs.
if (process.env.TEST_SLOTS) {
  const root = fs.realpathSync(process.env.OGW_V2_SLOTS);
  const slots = new Map(Object.entries(JSON.parse(process.env.TEST_SLOTS)).map(([k, v]) => [join(root, k), v]));
  for (const [op, value] of Object.entries({
    lstatSync: () => ({ isFile: () => true }),
    readFileSync: (p) => {
      if (mode === "slotAbsent") {
        event("slotUnavailable");
        throw Error("unavailable");
      }
      return slots.get(p);
    },
    realpathSync: (p) => p,
  })) {
    const original = fs[op];
    fs[op] = Object.assign((p, ...args) => (slots.has(p) ? value(p) : original(p, ...args)), original);
  }
}
syncBuiltinESMExports();

function monitor(socket, callback, frame, get) {
  if (mode === "lossW" || mode === "lossLeader") {
    // Hold before the operating system write. Require both real TLS channels on this generation.
    const client = mode === "lossW" ? wClient : leaseClient;
    if (!client || watched.length !== 2 || !watched.includes(socket) || watched.some((s) => s.destroyed))
      throw Error("mount");
    client.once("error", () => {
      const destroyed = watched.filter((s) => s.destroyed).length;
      save({ fault: mode, destroyed });
      event("destroyed:" + destroyed);
    });
    event("callbackPending");
    return true;
  }
  if (intercept(mode, socket, wClient, callback, event)) return true;
  if (process.env.TEST_TARGETS) capture(socket, frame, event, JSON.parse(process.env.TEST_TARGETS), context, get);
  if (mode === "dropReceipt") {
    const emit = socket.emit;
    socket.emit = function (name, ...args) {
      if (name !== "data") return emit.call(this, name, ...args);
      event("receiptDropped");
      this.destroy();
      return true;
    };
  }
  return false;
}

const trace = readObserver(JSON.parse(process.env.TEST_OWNERS ?? "[]"), event);
const claiming = new WeakSet();
const query = pg.Client.prototype.query;
pg.Client.prototype.query = function (sql, ...args) {
  if (context.typed) trace(this, sql, args);
  if (typeof sql !== "string") return query.call(this, sql, ...args);
  if (this.user === "tl_ogw_writer" && sql === "select pg_try_advisory_lock(7710,2) as held") leaseClient = this;
  if (
    (mode === "holdWrite" || mode === "lossW") &&
    this.user === "tl_ogw_writer" &&
    sql.includes("from tl_ogw.outbound_actions")
  )
    wClient = this;
  if (!context.typed && this.user === "tl_ogw_reader") {
    if (sql === "BEGIN READ ONLY") event("readOnly");
    else if (sql.includes("from tl_ogw.outbound_actions")) event("readerSelect");
    else if (sql !== "COMMIT" && sql !== "ROLLBACK") event("otherReader");
  } else if (!context.typed && sql.includes("tl_ogw.outbound_actions")) event("writerAction");
  if (sql.startsWith("update tl_ogw.outbound_actions") && args[0][8] === "claimed") claiming.add(this);
  const result = query.call(this, sql, ...args);
  if (mode === "wrongVersion" && sql === "show server_version_num") {
    return result.then((r) => {
      r.rows[0].server_version_num = "170000";
      event("versionInjected");
      return r;
    });
  }
  if (sql === "COMMIT" && claiming.delete(this)) {
    return result.then(async (r) => {
      event("claimed");
      if (mode === "lostCommit") throw Error("C acknowledgement lost");
      if (mode === "pauseClaim")
        await new Promise((resolve) => {
          resume = resolve;
        });
      return r;
    });
  }
  return result;
};
