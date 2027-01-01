import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { PoolClient } from "pg";
import { authorize, configure } from "./config.js";
import { pool, probe } from "./database.js";
import { discover } from "./jmap.js";
import { revoke } from "./ledger.js";
import { lookup, lookupTool, tool } from "./lookup.js";
import { check, Fault, failure, intent, key, object, parse } from "./protocol.js";
import { reconcile } from "./reconcile.js";
import { send } from "./send.js";

async function json(req: IncomingMessage) {
  check(
    req.headersDistinct["content-type"]?.length === 1 &&
      /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers["content-type"] ?? ""),
    "UNSUPPORTED_MEDIA_TYPE",
  );
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk);
  return parse(Buffer.concat(chunks));
}

async function start() {
  const config = configure(process.env);
  const writer = pool(config.writer, "writer");
  const reader = pool(config.reader, "reader");
  let ready = false;
  let lease: PoolClient | undefined;
  let running: Promise<boolean> | undefined;

  async function verify() {
    try {
      const signal = AbortSignal.timeout(2400);
      const [w, r] = await Promise.all([
        probe(writer, true),
        probe(reader, false),
        ...config.boxes.map((box) => discover(config, box, signal)),
      ]);
      check(w === r);
      if (!lease) {
        const lock = await writer.connect();
        try {
          check((await lock.query("select pg_try_advisory_lock(7710,2) as held")).rows[0].held);
        } catch (e) {
          lock.release(true);
          throw e;
        }
        lease = lock;
        lock.once("error", () => {
          ready = false;
          lease = undefined;
          lock.release(true);
        });
      }
      ready = true;
    } catch {
      ready = false;
    }
    return ready;
  }

  function health() {
    running ??= verify().finally(() => {
      running = undefined;
    });
    return running;
  }

  async function route(req: IncomingMessage, res: ServerResponse) {
    const url = req.url ?? "";
    const get = req.method === "GET";
    const post = req.method === "POST";
    const auth = (...scopes: string[]) => {
      check(req.headersDistinct.authorization?.length === 1, "UNAUTHENTICATED");
      return authorize(config, req.headers.authorization, ...scopes);
    };
    check(!url.includes("?") && !url.includes("#"));
    if (get) {
      check(!req.headers["transfer-encoding"] && (req.headers["content-length"] ?? "0") === "0");
      if (url === "/health/live") return { status: 200, body: { live: true } };
      if (url === "/health/ready") {
        check(await health(), "UNAVAILABLE");
        return { status: 200, body: { ready: true } };
      }
      const action = /^\/v1\/outbound\/actions\/(by-id\/)?([^/]*)$/.exec(url);
      if (action) {
        const args = action[1] ? { action_id: action[2] } : { effect_key: action[2] };
        return { status: 200, body: await lookup(reader, auth("lookup"), args) };
      }
    }
    if (post && url === "/mcp") {
      const msg = await json(req);
      object(msg);
      const { id, method, params } = msg;
      check(msg.jsonrpc === "2.0" && (typeof id === "string" || typeof id === "number"));
      const rpc = (result: unknown) => ({ status: 200, body: { jsonrpc: "2.0", id, result } });
      if (method === "tools/call") {
        object(params, "name arguments");
        check(params.name === tool.name);
        return rpc(await lookupTool(reader, () => auth("lookup"), params.arguments));
      }
      auth("lookup");
      if (method === "tools/list") return rpc({ tools: [tool] });
      if (method === "initialize")
        return rpc({
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "outbound-gateway", version: "1.0.0" },
        });
    }
    if (post && url === "/v1/outbound/send") {
      const input = await json(req);
      const p = auth("send");
      check(ready, "UNAVAILABLE");
      const leader = lease;
      return send(config, writer, p, intent(input, p.box), () => res.destroyed || !ready || leader !== lease);
    }
    if (post && url === "/v1/outbound/revocations") {
      const input = await json(req);
      const p = auth("revoke:caller", "revoke:sender");
      const kind = p.scope === "revoke:caller" ? "caller_subject" : "sender_address";
      object(input, kind);
      const target = input[kind];
      check(typeof target === "string");
      check(target === (kind === "caller_subject" ? p.caller_subject : p.box.sender_address), "FORBIDDEN");
      return revoke(writer, p, kind, target);
    }
    const match = /^\/v1\/outbound\/actions\/([^/]*)\/reconcile$/.exec(url);
    if (post && match) {
      object(await json(req), "");
      const p = auth("reconcile");
      key(match[1]);
      return reconcile(config, writer, p, match[1]);
    }
    throw new Fault("NOT_FOUND");
  }

  const server = createServer({ cert: config.cert, key: config.key }, async (req, res) => {
    const result = await route(req, res).catch((e) => failure(e, req.method === "GET" && req.url?.startsWith("/v1/")));
    res.writeHead(result.status, { "cache-control": "no-store", "content-type": "application/json" });
    res.end(JSON.stringify(result.body));
  });
  check(await health());
  server.on("error", fatal);
  server.listen(config.port, config.host, () => {
    clearTimeout(deadline);
    console.log("READY");
  });
}

function fatal() {
  console.error("START_FAILED");
  process.exit(1);
}

const deadline = setTimeout(fatal, Math.max(1, 3450 - process.uptime() * 1000));
start().catch(fatal);
