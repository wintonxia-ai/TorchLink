import assert from "node:assert/strict";
import { execFileSync, fork } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";

const host = "127.0.0.1";
export const sender = "sender@test.example.com";
export const receiver = "receiver@test.example.com";
const api = "https://127.0.0.1:58443/jmap/";
const hash = (data) => createHash("sha256").update(data).digest("hex");
export function upgradeSql() {
  const files = readdirSync("../migrations").filter((name) => /^002_.*\.sql$/.test(name));
  assert.equal(files.length, 1);
  const bytes = readFileSync(join("../migrations", files[0]));
  assert.equal(hash(bytes), "df76e90ab29c4132599697585bb75a1dfa5b5e7d56127841a4fd5e1d8933183b");
  return bytes.toString("utf8");
}
const keypair = generateKeyPairSync("ed25519");
const grants = ["send", "lookup", "reconcile", "revoke:caller", "revoke:sender"].map((scope) => ({
  sub: "sandbox/a",
  caller_subject: "sandbox/a",
  sender_address: sender,
  scope,
}));
grants.push({ ...grants[1], caller_subject: "sandbox/b" }, { ...grants[1], sender_address: receiver });
export const key = () => randomBytes(32).toString("hex");
export function message(effect_key = key(), subject = "gateway dev verification") {
  const fields = { attachments: [], body_text: "local\nverification", recipient: receiver, sender, subject };
  return { ...fields, effect_key, intent_sha256: hash(`TL-INTENT/v1\0${JSON.stringify(fields)}`) };
}

function token(scope) {
  const now = Math.floor(Date.now() / 1000);
  const encode = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const grant = typeof scope === "number" ? grants[scope] : grants.find((g) => g.scope === scope);
  const claims = { ...grant, nbf: now - 1, exp: now + 60, iss: "local-test", aud: "tl-ogw" };
  const text = `${encode({ alg: "EdDSA" })}.${encode(claims)}`;
  return `Bearer ${text}.${sign(null, Buffer.from(text), keypair.privateKey).toString("base64url")}`;
}

export function settings() {
  const config = JSON.parse(
    readFileSync(join(process.env.OGW_SANDBOX, "credentials.local.json"), "utf8").replace(/^\uFEFF/, ""),
  );
  const s = config.stalwart;
  if (
    s.jmapSessionUrl !== `${api}session` ||
    s.httpsPort !== 58443 ||
    s.host !== host ||
    s.smtpPort !== 52525 ||
    s.caCertPath !== process.env.NODE_EXTRA_CA_CERTS ||
    !hash(readFileSync(s.caCertPath)).startsWith("6e5dc18b") ||
    s.accounts.jmapSender.email !== sender ||
    s.accounts.jmapReceiver.email !== receiver ||
    config.postgres.host !== host ||
    config.postgres.port !== 55432
  )
    process.exit(99);
  return config;
}

export async function mail(s) {
  const env = { OGW_JMAP_SESSION_URL: s.jmapSessionUrl, OGW_JMAP_API_URL: api };
  const boxes = [];
  const using = ["core", "mail", "submission"].map((x) => `urn:ietf:params:jmap:${x}`);
  async function call(index, method, args) {
    const { accountId, credential_ref } = boxes[index];
    const r = await fetch(api, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(3000),
      headers: { authorization: env[credential_ref], "content-type": "application/json" },
      body: JSON.stringify({ using, methodCalls: [[method, { accountId, ...args }, "q"]] }),
    });
    const [name, result] = (await r.json()).methodResponses[0];
    assert(name === method && result.accountId === accountId);
    return result;
  }
  for (const ac of [s.accounts.jmapSender, s.accounts.jmapReceiver]) {
    const credential_ref = `BOX_${boxes.length}`;
    const authorization = `Basic ${Buffer.from(`${ac.email}:${ac.password}`).toString("base64")}`;
    const session = await fetch(s.jmapSessionUrl, { headers: { authorization }, redirect: "error" });
    const data = await session.json();
    assert(session.status === 200 && data.apiUrl === api);
    const accountId = data.primaryAccounts[using[1]];
    env[credential_ref] = authorization;
    const box = {
      sender_address: ac.email,
      recipient: ac.email === sender ? receiver : sender,
      accountId,
      credential_ref,
    };
    boxes.push(box);
    const identities = (await call(boxes.length - 1, "Identity/get", {})).list;
    const ids = identities.filter((i) => i.email === ac.email);
    if (ac.email === sender) console.log("sender_identity_count=%d", identities.length);
    assert.equal(ids.length, 1);
    box.identityId = ids[0].id;
  }
  console.log("native_https session=[200,200] exact_api=true identity=[1,1]");
  env.OGW_BOXES = JSON.stringify(boxes);
  const inbox = (await call(1, "Mailbox/get", {})).list.find((item) => item.role === "inbox");
  assert(inbox?.id);
  async function count(bare, expected) {
    for (let i = 0; i < 50; i++) {
      const found = await call(1, "Email/query", { filter: { header: ["Message-ID", bare] }, limit: 2 });
      if (found.ids.length || !expected) {
        assert.equal(found.ids.length, expected);
        if (expected) {
          const [email] = (
            await call(1, "Email/get", { ids: found.ids, properties: ["messageId", "from", "to", "mailboxIds"] })
          ).list;
          assert(email.mailboxIds[inbox.id]);
          assert(email.messageId.length === 1 && email.messageId[0] === bare);
          assert(email.from[0].email === sender && email.to.length === 1 && email.to[0].email === receiver);
        }
        return expected;
      }
      await pause(200);
    }
    throw Error("receipt timeout");
  }
  return { env, count };
}

export async function fixture(writer, reader, mailEnv, run) {
  const pem = execFileSync(
    process.env.OGW_OPENSSL,
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-keyout",
      "-",
      "-out",
      "-",
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  const cert = pem.slice(pem.indexOf("-----BEGIN CERTIFICATE-----"));
  const privateKey = pem.slice(0, pem.indexOf("-----BEGIN CERTIFICATE-----"));
  assert(cert.startsWith("-----BEGIN CERTIFICATE-----") && !cert.includes("PRIVATE") && privateKey.includes("PRIVATE"));
  const path = join(process.env.OGW_TEMP, `ingress-${key().slice(0, 12)}.crt`);
  writeFileSync(path, cert, { flag: "wx" });
  const server = createServer();
  await new Promise((resolve) => server.listen(0, host, resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  const id = process.env.OGW_CASE;
  const record = id && join(process.env.OGW_TEMP, id + ".jsonl");
  if (record) {
    assert(/^(?:[WS][1-4]|W3R)$/.test(id));
    writeFileSync(record, "", { flag: "wx" });
  }
  const env = {
    ...mailEnv,
    ...(record ? { TEST_RECORD: record } : {}),
    TEST_TARGETS: JSON.stringify([receiver]),
    OGW_WRITER_DSN: writer,
    OGW_READER_DSN: reader,
    OGW_GRANTS: JSON.stringify(grants),
    OGW_LISTEN: `${host}:${port}`,
    OGW_ISSUER: "local-test",
    OGW_TLS_CERT: cert,
    OGW_TLS_KEY: privateKey,
    OGW_VERIFY_KEY: keypair.publicKey.export({ type: "spki", format: "pem" }),
    NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS,
    SystemRoot: process.env.SystemRoot,
  };
  const caller = fork("test/caller.mjs", [], {
    execArgv: [],
    env: { SystemRoot: env.SystemRoot, NODE_EXTRA_CA_CERTS: path },
  });
  const waiting = new Map();
  caller.on("message", (m) => waiting.get(m.id)?.(m));
  async function request(scope, endpoint, payload, expect) {
    const id = key();
    const result = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(Error("request timeout")), 10000);
      waiting.set(id, (response) => {
        clearTimeout(timeout);
        waiting.delete(id);
        resolve(response);
      });
      caller.send(
        {
          id,
          port,
          path: endpoint,
          header: typeof scope === "function" ? scope() : scope ? token(scope) : undefined,
          body: payload === undefined ? undefined : JSON.stringify(payload),
        },
        (err) => {
          if (err) reject(err);
        },
      );
    });
    assert(!result.error, result.error);
    assert.equal(result.cache, "no-store");
    if (expect) assert.equal(result.status, expect, `${endpoint.split("/")[3]} ${result.status} ${result.body.code}`);
    return result;
  }
  try {
    await run(env, request, port);
  } finally {
    caller.kill();
  }
}

export async function launch(env, port, name, mode, run) {
  const start = performance.now();
  const events = [];
  const child = fork("dist/server.js", [], {
    execArgv: ["--import", "./test/observe.mjs"],
    env: { ...env, OGW_TEST_MODE: mode },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  const exit = new Promise((resolve) => child.on("exit", resolve));
  child.on("message", (m) => events.push(m.event));
  child.stdout.on("data", (b) => {
    if (b.toString().includes("READY")) events.push("ready");
  });
  createInterface({ input: child.stderr }).on("line", (line) => {
    if (line.includes("START_FAILED")) events.push("failed");
    if (["PROOF_CONFLICT", "RECEIPT_UNCONFIRMED", "REVOCATION_UNRESOLVED"].includes(line)) events.push(line);
  });
  let accepted = false;
  const polling = setInterval(() => {
    const s = connect(port, host, () => {
      accepted = true;
      s.destroy();
    });
    s.on("error", () => {});
  }, 8);
  const n = (tag) => events.filter((x) => x === tag).length;
  async function wait(tag, previous = 0) {
    const limit = performance.now() + 4500;
    while (n(tag) <= previous && performance.now() < limit && child.exitCode === null) await pause(5);
    assert(n(tag) > previous, `${name} ${tag} missing`);
  }
  async function arm(mode) {
    const index = n("armed");
    child.send({ mode });
    await wait("armed", index);
  }
  try {
    if (run) {
      await wait("ready");
      clearInterval(polling);
      assert(n("listen") === 1 && performance.now() - start <= 4000);
      console.log("boot %s ready_ms=%d listener=%d", name, Math.ceil(performance.now() - start), n("listen"));
      await run({ events, n, wait, arm });
    } else {
      const timer = setTimeout(() => child.kill(), 4300);
      const code = await exit;
      clearTimeout(timer);
      const ms = Math.ceil(performance.now() - start);
      console.log(
        "boot %s exit=%s ms=%d listen=%d tcp=%s tls_reject=%d",
        name,
        code,
        ms,
        n("listen"),
        accepted,
        n("untrusted"),
      );
      assert(code > 0 && ms <= 4000 && !n("listen") && !accepted && n("failed"));
      if (name === "no_CA") assert(n("untrusted") > 0);
      if (mode === "wrongVersion") assert(n("versionInjected") > 0);
    }
  } finally {
    clearInterval(polling);
    if (child.exitCode === null) child.kill();
    await exit;
  }
}
