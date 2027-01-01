import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { PoolClient } from "pg";
import { authorize, type Config, configure, mailbox, type Principal, secret } from "./config.js";
import { connected, pool, probe } from "./database.js";
import { discover } from "./jmap.js";
import { revoke, revoked, write } from "./ledger.js";
import { bindingRow, lookup, lookupTool, tool } from "./lookup.js";
import { check, Fault, failure, intent, key, nonempty, object, parse } from "./protocol.js";
import { reconcile } from "./reconcile.js";
import { hash, richIntent } from "./rich.js";
import { send } from "./send.js";

async function json(req: IncomingMessage) {
  check(
    req.headersDistinct["content-type"]?.length === 1 &&
      /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers["content-type"] ?? ""),
    "UNSUPPORTED_MEDIA_TYPE",
  );
  const chunks: Buffer[] = [];
  let remaining = req.url?.startsWith("/v2/") ? 16777216 : Infinity;
  for await (const chunk of req) {
    remaining -= chunk.length;
    check(remaining >= 0);
    chunks.push(chunk);
  }
  return parse(Buffer.concat(chunks));
}

function binding(config: Config, data: unknown, p?: Principal) {
  object(data, "space_key caller_subject sender_address account_id identity_id credential_ref policy_id");
  const { space_key: x, caller_subject: s, sender_address: f } = data;
  const { account_id: accountId, identity_id: identityId, credential_ref: ref } = data;
  key(x);
  check(nonempty(s) && mailbox(f) && nonempty(identityId) && nonempty(accountId) && nonempty(ref));
  check(ref === hash("TL-BOX/v2", [x, s, f]) && config.policies[ref]?.policy_id === data.policy_id, "FORBIDDEN");
  if (p) {
    check(x === p.space && s === p.caller_subject && f === p.box.sender_address, "FORBIDDEN");
    check(hash("TL-BIND/v2", data) === p.claims?.bind_sha256, "FORBIDDEN");
  }
  return { sender_address: f, accountId, identityId, recipient: "", auth: secret(config, ref) };
}

async function start() {
  const config = configure(process.env);
  const writer = pool(config.writer, "writer");
  const reader = pool(config.reader, "reader");
  let ready = false;
  let lease: { client: PoolClient; loss: AbortController } | undefined;
  let running: Promise<boolean> | undefined;

  async function verify() {
    try {
      const signal = AbortSignal.timeout(2400);
      const [w, r] = await Promise.all([
        probe(writer, true, config.domain),
        probe(reader, false, config.domain),
        config.domain && discover(config, binding(config, config.probe), signal),
        ...config.boxes.map((box) => discover(config, box, signal)),
      ]);
      check(w === r);
      config.upgraded = JSON.parse(w).v2;
      if (!lease) {
        const lock = await writer.connect();
        const loss = new AbortController();
        const lose = () => {
          if (loss.signal.aborted) return;
          if (lease?.client === lock) {
            ready = false;
            lease = undefined;
          }
          loss.abort();
          lock.release(true);
        };
        lock.once("error", lose);
        try {
          check((await lock.query("select pg_try_advisory_lock(7710,2) as held")).rows[0].held);
          check(connected(lock) && !loss.signal.aborted);
          lease = { client: lock, loss };
        } catch (e) {
          lose();
          throw e;
        }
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
        return { status: 200, body: { ready: true, domain: config.domain } };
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
    if (post && url === "/v2/outbound/bindings") {
      const data = await json(req);
      const p = auth("bind");
      check(ready && p.space, "UNAVAILABLE");
      object(data);
      const box = binding(config, data, p);
      const store = (save: boolean) =>
        write(writer, async (c) => {
          check(!(await revoked(c, p)), "REVOKED");
          const old = await bindingRow(c, p);
          if (old) {
            check(hash("TL-BIND/v2", old) === p.claims?.bind_sha256, "BINDING_CONFLICT");
            return 200;
          }
          if (!save) return;
          check(p.slot?.() === box.auth && p.exp > Date.now() / 1000, "UNAVAILABLE");
          const sql = "insert into tl_ogw.v2_bindings select * from json_populate_record(null::tl_ogw.v2_bindings,$1)";
          await c.query(sql, [data]);
          return 201;
        });
      await store(false);
      await discover(config, box, AbortSignal.timeout(2400)).catch(() => {
        throw new Fault("UNAVAILABLE");
      });
      return { status: (await store(true)) ?? 503, body: { bound: true } };
    }
    if (post && (url === "/v1/outbound/send" || url === "/v2/outbound/send")) {
      const input = await json(req);
      const p = auth("send");
      check(ready, "UNAVAILABLE");
      const leader = lease;
      check(!!p.space === url.startsWith("/v2/"), "FORBIDDEN");
      const i = p.space ? richIntent(input, p.box.sender_address) : intent(input, p.box);
      if (p.space)
        check(i.effect_key === p.claims?.effect_key && i.intent_sha256 === p.claims?.intent_sha256, "FORBIDDEN");
      check(leader, "UNAVAILABLE");
      const cancelled = () => res.destroyed || !ready || leader !== lease || !connected(leader.client);
      return send(config, writer, p, i, cancelled, leader.loss.signal);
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
