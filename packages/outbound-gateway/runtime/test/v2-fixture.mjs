import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { setTimeout as pause } from "node:timers/promises";
import { hash } from "../dist/rich.js";
import { database } from "./database.mjs";
import { fixture, launch, mail, receiver, sender, settings, upgradeSql } from "./fixtures.mjs";

export const scope = { tenantId: "tenant-dev", legalEntityId: "entity-dev", projectId: "project-dev" };
const space_key = hash("TL-SPACE/v2", Object.values(scope));
const using = ["core", "mail", "submission"].map((n) => "urn:ietf:params:jmap:" + n);
const api = "https://127.0.0.1:58443/jmap/";
export function bare(effect, domain) {
  return createHash("sha256").update("TL-RFC/v2\0").update(Buffer.from(effect, "hex")).digest("hex") + "@" + domain;
}
async function box(s, ac) {
  const authorization = "Basic " + Buffer.from(ac.email + ":" + ac.password).toString("base64");
  const get = async (url, body) => {
    assert(url.startsWith(api));
    const r = await fetch(url, {
      method: body ? "POST" : "GET",
      body,
      headers: { authorization, "content-type": "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(3000),
    });
    assert(r.ok);
    return r;
  };
  const session = await (await get(s.jmapSessionUrl)).json();
  assert(session.apiUrl === api);
  const accountId = session.primaryAccounts[using[1]];
  async function call(method, args) {
    const body = JSON.stringify({ using, methodCalls: [[method, { accountId, ...args }, "q"]] });
    const [name, reply] = (await (await get(api, body)).json()).methodResponses[0];
    assert(name === method && reply.accountId === accountId);
    return reply;
  }
  const matches = (await call("Identity/get", {})).list.filter((i) => i.email === ac.email);
  assert(matches.length === 1);
  async function download(id) {
    assert(session.downloadUrl === api + "download/{accountId}/{blobId}/{name}?accept={type}");
    const url =
      api +
      "download/" +
      encodeURIComponent(accountId) +
      "/" +
      encodeURIComponent(id) +
      "/sample?accept=application%2Foctet-stream";
    return Buffer.from(await (await get(url)).arrayBuffer());
  }
  async function inbox(id) {
    const filter = { header: ["Message-ID", id] };
    const folder = (await call("Mailbox/get", {})).list.find((f) => f.role === "inbox");
    for (let j = 0; j < 50; j++) {
      const { ids, total } = await call("Email/query", { filter, calculateTotal: true, limit: 2 });
      if (!ids.length) {
        await pause(j < 10 ? 200 : 1200);
        continue;
      }
      assert(ids.length === 1 && total === 1);
      const { list } = await call("Email/get", {
        ids,
        properties: [
          "messageId",
          "from",
          "to",
          "cc",
          "bcc",
          "mailboxIds",
          "inReplyTo",
          "references",
          "attachments",
          "bodyValues",
          "htmlBody",
          "blobId",
        ],
        fetchHTMLBodyValues: true,
      });
      const m = list[0];
      assert(m.mailboxIds[folder.id] && m.messageId.length === 1 && m.messageId[0] === id && !m.bcc?.length);
      const raw = (await download(m.blobId)).toString("utf8");
      assert(!/^bcc:/im.test(raw.split("\r\n\r\n")[0]));
      return { m, raw, download };
    }
    throw Object.assign(new Error("inbox timeout"), { code: "INBOX_TIMEOUT" });
  }
  return { authorization, inbox, account_id: accountId, identity_id: matches[0].id, sender_address: ac.email };
}
export async function exercise(run) {
  const { postgres, stalwart: s } = settings();
  assert(!process.env.NODE_TLS_REJECT_UNAUTHORIZED || process.env.NODE_TLS_REJECT_UNAUTHORIZED === "1");
  const domain = s.primaryJmapDomain;
  const names = ["jmapSender", "jmapReceiver", "jmapCc", "jmapBcc", "jmapBot2"];
  const expected = [sender, receiver, "cc@test.example.org", "bcc@test.example.org", "bot2@test.example.com"];
  assert(
    domain === sender.split("@")[1] &&
      names.every((k, i) => s.accounts[k].email === expected[i] && s.localDomains.includes(expected[i].split("@")[1])),
  );
  const boxes = await Promise.all(names.map((k) => box(s, s.accounts[k])));
  const { env: mailEnv } = await mail(s);
  await database(postgres, async (admin, writer, reader) => {
    await admin.query(upgradeSql());
    await fixture(writer, reader, mailEnv, async (env, request, port) => {
      const slots = {},
        policies = {},
        keys = {};
      function binding(caller_subject, index = 0) {
        const { account_id, identity_id, sender_address, authorization } = boxes[index];
        const credential_ref = hash("TL-BOX/v2", [space_key, caller_subject, sender_address]);
        slots[credential_ref] = authorization;
        const policy_id = "local";
        policies[credential_ref] = {
          policy_id,
          allow: expected,
          bcc: true,
          r2: true,
          external: true,
          control: "controller",
          caller_subject,
        };
        return { space_key, caller_subject, sender_address, credential_ref, policy_id, account_id, identity_id };
      }
      const bot = binding("bot:dev"),
        second = binding("bot:other", 4),
        human = binding("principal:human");
      const bindings = [bot, second, human];
      for (const purpose of ["send", "lookup", "bind", "reconcile", "revoke:caller"]) {
        const pair = generateKeyPairSync("ed25519");
        env["OGW_VERIFY_" + purpose.replace(":", "_").toUpperCase()] = pair.publicKey.export({
          type: "spki",
          format: "pem",
        });
        keys[purpose] = pair.privateKey;
      }
      Object.assign(env, {
        OGW_PROFILE: "v2",
        // Only this administrator-verified immediate sandbox profile can enable the two exceptions.
        OGW_VERIFIED_JMAP: "stalwart-ce/0.13.3:immediate",
        OGW_MESSAGE_ID_DOMAIN: domain,
        OGW_V2_PROBE: JSON.stringify(human),
        OGW_V2_SLOTS: process.env.OGW_TEMP,
        TEST_SLOTS: JSON.stringify(slots),
        TEST_TARGETS: JSON.stringify(expected.slice(1, 4)),
        TEST_OWNERS: JSON.stringify(bindings),
        OGW_V2_POLICIES: JSON.stringify(policies),
      });
      function call(p, scope, path, payload, status, view) {
        const nbf = Math.floor(Date.now() / 1000);
        const { caller_subject, sender_address } = p;
        const sub = ["lookup", "send"].includes(scope) ? caller_subject : "controller";
        const claims = {
          view,
          iss: env.OGW_ISSUER,
          aud: "tl-ogw-v2",
          sub,
          scope,
          space_key,
          caller_subject,
          sender_address,
          nbf,
          exp: nbf + 60,
        };
        if (scope === "send")
          Object.assign(claims, { effect_key: payload.effect_key, intent_sha256: payload.intent_sha256 });
        if (scope === "bind") claims.bind_sha256 = hash("TL-BIND/v2", payload);
        const msg = [{ alg: "EdDSA" }, claims]
          .map((o) => Buffer.from(JSON.stringify(o)).toString("base64url"))
          .join(".");
        return request(
          () => "Bearer " + msg + "." + sign(null, Buffer.from(msg), keys[scope]).toString("base64url"),
          path,
          payload,
          status,
        );
      }
      const bind = (p, status) => call(p, "bind", "/v2/outbound/bindings", p, status);
      if (process.argv.includes("--negative")) {
        await launch({ ...env, OGW_MESSAGE_ID_DOMAIN: "tl.invalid" }, port, "invalid_domain", "");
        await launch({ ...env, OGW_MESSAGE_ID_DOMAIN: "127.0.0.1" }, port, "numeric_domain", "");
      }
      await launch(env, port, "v2", "normal", (state) =>
        run({ admin, env, call, keys, bindings, bind, boxes, domain, state }),
      );
    });
  });
}
export function report(e) {
  console.error(
    "DEV_FAIL",
    e.code ?? "unknown",
    e.stack
      ?.split("\n")
      .filter((l) => l.includes("at ") && l.includes("/test/"))
      .map((l) => l.split("/test/").pop()),
  );
  if (typeof e.actual === "number" && typeof e.expected === "number") console.error(e.actual, e.expected);
  process.exitCode = 1;
}
