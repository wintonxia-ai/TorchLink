// Child-process instrumentation. No message text, SQL values, headers or DSNs leave this process.
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import { Server } from "node:net";
import tls from "node:tls";
import pg from "pg";
import { intercept, mockEvidence } from "./injections.mjs";

const event = (name) => process.send({ event: name });
let mode = process.env.OGW_TEST_MODE;
let resume;
let wClient;
process.on("message", (m) => {
  mode = m.mode;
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
    monitor(socket);
  }
  return socket;
};
const request = https.request;
https.request = (...args) => {
  event("jmap");
  if (mode === "proofIdentity" || mode === "proofEnvelope") return mockEvidence(mode, args[2], event);
  return request(...args);
};
syncBuiltinESMExports();

function monitor(socket) {
  const write = socket.write;
  socket.write = function (chunk, ...args) {
    if (Buffer.isBuffer(chunk) && chunk.subarray(0, 5).toString() === "POST ") {
      event("jmap");
      event("batch");
      if (intercept(mode, socket, wClient, args[0], event)) return true;
      if (mode === "dropReceipt") {
        const emit = this.emit;
        this.emit = function (name, ...args) {
          if (name !== "data") return emit.call(this, name, ...args);
          event("receiptDropped");
          this.destroy();
          return true;
        };
      }
    }
    return write.call(this, chunk, ...args);
  };
}

const claiming = new WeakSet();
const query = pg.Client.prototype.query;
pg.Client.prototype.query = function (sql, ...args) {
  if (typeof sql !== "string") return query.call(this, sql, ...args);
  if (mode === "holdWrite" && this.user === "tl_ogw_writer" && sql.includes("from tl_ogw.outbound_actions"))
    wClient = this;
  if (this.user === "tl_ogw_reader") {
    if (sql === "BEGIN READ ONLY") event("readOnly");
    else if (sql.includes("from tl_ogw.outbound_actions")) event("readerSelect");
    else if (sql !== "COMMIT" && sql !== "ROLLBACK") event("otherReader");
  } else if (sql.includes("tl_ogw.outbound_actions")) event("writerAction");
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
