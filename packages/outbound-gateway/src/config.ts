import { createPublicKey, verify } from "node:crypto";
import { check, Fault, nonempty, object, parse } from "./protocol.js";

type Box = { sender_address: string; recipient: string; accountId: string; identityId: string; auth: string };
export type Principal = { sub: string; caller_subject: string; scope: string; exp: number; nbf: number; box: Box };
export type Config = ReturnType<typeof configure>;
const scopes = ["lookup", "send", "reconcile", "revoke:sender", "revoke:caller"];

function address(s: unknown): s is string {
  if (!nonempty(s) || s.length > 254) return false;
  const [local, domain, ...extra] = s.split("@");
  return (
    !extra.length &&
    local.length <= 64 &&
    /^[\w!#$%&'*+/=?^_`{|}~-]+(?:\.[\w!#$%&'*+/=?^_`{|}~-]+)*$/.test(local) &&
    !!domain &&
    domain.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  );
}

export function configure(env: NodeJS.ProcessEnv) {
  function required(name: string) {
    const value = env[name];
    check(nonempty(value));
    return value;
  }
  const listen = /^([^:\s]+):([1-9]\d{0,4})$/.exec(required("OGW_LISTEN"));
  check(listen && +listen[2] <= 65535);
  const key = required("OGW_VERIFY_KEY");
  check(key.startsWith("-----BEGIN PUBLIC KEY-----"));
  const publicKey = createPublicKey(key);
  check(publicKey.asymmetricKeyType === "ed25519");
  const issuer = required("OGW_ISSUER");
  const session = required("OGW_JMAP_SESSION_URL");
  const api = required("OGW_JMAP_API_URL");
  for (const value of [api, session]) {
    const url = new URL(value);
    check(url.protocol === "https:" && !url.username && !url.password && !url.hash && url.href === value);
  }
  const items = parse(required("OGW_BOXES"));
  check(Array.isArray(items) && items.length === 2);
  const boxes = items.map((item: unknown): Box => {
    object(item, "sender_address accountId identityId credential_ref recipient");
    const { sender_address, accountId, identityId, credential_ref, recipient } = item;
    check(address(sender_address) && address(recipient) && sender_address !== recipient);
    check(nonempty(accountId) && nonempty(identityId) && nonempty(credential_ref));
    check(/^[A-Z_][A-Z_0-9]*$/.test(credential_ref));
    const auth = required(credential_ref);
    check(/^(Basic|Bearer) [A-Za-z0-9._~+/-]+=*$/.test(auth));
    return Object.freeze({ sender_address, accountId, identityId, recipient, auth });
  });
  check(boxes[0].accountId !== boxes[1].accountId && boxes[0].auth !== boxes[1].auth);
  check(boxes[0].recipient === boxes[1].sender_address && boxes[1].recipient === boxes[0].sender_address);
  const grants = parse(required("OGW_GRANTS"));
  check(Array.isArray(grants) && grants.length);
  for (const grant of grants) {
    object(grant, "sub caller_subject sender_address scope");
    check(
      nonempty(grant.sub) && nonempty(grant.caller_subject) && nonempty(grant.scope) && scopes.includes(grant.scope),
    );
    check(boxes.some((b) => b.sender_address === grant.sender_address));
    check(grant.scope !== "send" || grant.sub === grant.caller_subject);
  }
  return {
    host: listen[1],
    port: +listen[2],
    cert: required("OGW_TLS_CERT"),
    key: required("OGW_TLS_KEY"),
    writer: required("OGW_WRITER_DSN"),
    reader: required("OGW_READER_DSN"),
    issuer,
    publicKey,
    boxes,
    grants,
    api,
    session,
  };
}

export function current(p: Pick<Principal, "nbf" | "exp">) {
  const now = Date.now() / 1000;
  return p.nbf <= now && now < p.exp;
}

export function authorize(config: Config, header: string | undefined, ...allowed: string[]): Principal {
  try {
    const m = /^Bearer ([\w-]+)\.([\w-]+)\.([\w-]+)$/.exec(header ?? "");
    check(m);
    const [h, b, sig] = m.slice(1).map((s) => {
      const bytes = Buffer.from(s, "base64url");
      check(bytes.toString("base64url") === s);
      return bytes;
    });
    const head = parse(h);
    object(head);
    check(head.alg === "EdDSA" && !Object.hasOwn(head, "crit") && !Object.hasOwn(head, "b64"));
    check(verify(null, Buffer.from(`${m[1]}.${m[2]}`), config.publicKey, sig));
    const claims = parse(b);
    object(claims);
    const { iss, aud, sub, caller_subject, sender_address, scope, exp, nbf } = claims;
    check(iss === config.issuer && aud === "tl-ogw" && nonempty(sub) && nonempty(caller_subject));
    check(nonempty(scope) && nonempty(sender_address) && typeof exp === "number" && typeof nbf === "number");
    check(Number.isSafeInteger(nbf) && Number.isSafeInteger(exp) && current({ nbf, exp }));
    const box = config.boxes.find((b) => b.sender_address === sender_address);
    check(
      box &&
        allowed.includes(scope) &&
        config.grants.some(
          (g) =>
            g.sub === sub &&
            g.scope === scope &&
            g.caller_subject === caller_subject &&
            g.sender_address === sender_address,
        ),
      "FORBIDDEN",
    );
    if (scope === "revoke:caller" || scope === "revoke:sender") {
      const field = scope === "revoke:caller" ? "caller_subject" : "sender_address";
      const covered = config.grants.filter((g) => g.scope === "send" && g[field] === claims[field]);
      check(
        covered.every((target) =>
          config.grants.some(
            (g) =>
              g.sub === sub &&
              g.scope === scope &&
              g.caller_subject === target.caller_subject &&
              g.sender_address === target.sender_address,
          ),
        ),
        "FORBIDDEN",
      );
    }
    return { sub, caller_subject, scope, exp, nbf, box };
  } catch (e) {
    if (e instanceof Fault && e.code === "FORBIDDEN") throw e;
    throw new Fault("UNAUTHENTICATED");
  }
}
