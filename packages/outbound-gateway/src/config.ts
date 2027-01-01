import { createPublicKey, verify } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";

import { isIP } from "node:net";
import { join } from "node:path";
import { check, type Dict, Fault, key as hex, nonempty, object, parse } from "./protocol.js";
import { hash } from "./rich.js";

type Permissions = Partial<Record<"bcc" | "external" | "r2", boolean>>;
type Rule = Permissions & { caller_subject: string; allow: string[]; policy_id: string; control: string };
type V2 = { space?: string; rule?: Rule; claims?: Dict; upgraded?: boolean; domain?: string; slot?: () => string };
type Box = { sender_address: string; recipient: string; accountId: string; identityId: string; auth: string };
export type Principal = V2 & { sub: string; caller_subject: string; scope: string; exp: number; nbf: number; box: Box };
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

export const mailbox = (s: unknown): s is string =>
  address(s) && s === s.toLowerCase() && s.split("@")[1].includes(".");
export function configure(env: NodeJS.ProcessEnv) {
  function required(name: string) {
    const value = env[name];
    check(nonempty(value));
    return value;
  }
  const listen = /^([^:\s]+):([1-9]\d{0,4})$/.exec(required("OGW_LISTEN"));
  check(listen && +listen[2] <= 65535);
  const v2 = env.OGW_PROFILE === "v2";
  check(v2 || (env.OGW_PROFILE ?? "v1") === "v1");
  check(v2 || env.NODE_ENV !== "production");
  const domain = v2 ? required("OGW_MESSAGE_ID_DOMAIN") : undefined;
  if (domain) check(domain.length <= 191 && mailbox(`a@${domain}`) && !isIP(domain) && !domain.endsWith(".invalid"));
  const policies = (v2 ? parse(required("OGW_V2_POLICIES")) : {}) as Record<string, Rule>;
  object(policies);
  for (const [ref, r] of Object.entries(policies)) {
    hex(ref);
    check(nonempty(r.control) && nonempty(r.policy_id) && Array.isArray(r.allow) && r.allow.every(nonempty));
  }
  const slots = v2 ? required("OGW_V2_SLOTS") : "";
  if (slots) check(realpathSync(slots) === slots && !lstatSync(slots).isSymbolicLink());
  const keys = new Map<string, ReturnType<typeof createPublicKey>>();
  for (const scope of v2 ? ["send", "lookup", "bind", "reconcile", "revoke:caller"] : []) {
    const k = createPublicKey(required("OGW_VERIFY_" + scope.replace(":", "_").toUpperCase()));
    check(k.asymmetricKeyType === "ed25519" && !Array.from(keys.values()).some((other) => other.equals(k)));
    keys.set(scope, k);
  }
  const legacy = !v2 || !!(env.OGW_BOXES || env.OGW_GRANTS || env.OGW_VERIFY_KEY);
  const key = legacy ? required("OGW_VERIFY_KEY") : required("OGW_VERIFY_LOOKUP");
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
  if (v2) check(session === api + "session" && api.endsWith("/") && new URL(api).search === "");
  const items = legacy ? parse(required("OGW_BOXES")) : [];
  check(Array.isArray(items) && items.length === (legacy ? 2 : 0));
  if (v2 && legacy) check(!Array.from(keys.values()).some((k) => k.equals(publicKey)));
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
  if (legacy) {
    check(boxes[0].accountId !== boxes[1].accountId && boxes[0].auth !== boxes[1].auth);
    check(boxes[0].recipient === boxes[1].sender_address && boxes[1].recipient === boxes[0].sender_address);
  }
  const grants = legacy ? parse(required("OGW_GRANTS")) : [];
  check(Array.isArray(grants) && (!legacy || grants.length));
  for (const grant of grants) {
    if (v2) check(!/^(bot|principal):/.test(grant.caller_subject));
    object(grant, "sub caller_subject sender_address scope");
    check(
      nonempty(grant.sub) && nonempty(grant.caller_subject) && nonempty(grant.scope) && scopes.includes(grant.scope),
    );
    check(boxes.some((b) => b.sender_address === grant.sender_address));
    check(grant.scope !== "send" || grant.sub === grant.caller_subject);
  }
  return {
    domain,
    policies,
    keys,
    slots,
    upgraded: false,
    probe: v2 ? parse(required("OGW_V2_PROBE")) : undefined,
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

export function secret(config: Config, ref: string) {
  hex(ref);
  const file = join(config.slots, ref);
  check(lstatSync(file).isFile() && realpathSync(file) === file);
  const value = readFileSync(file, "utf8");
  check(/^(Basic|Bearer) [A-Za-z0-9._~+/-]+=*$/.test(value));
  return value;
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
    const claims = parse(b);
    object(claims);
    const { iss, aud, sub, caller_subject, sender_address, scope, exp, nbf } = claims;
    check(iss === config.issuer && nonempty(sub) && nonempty(caller_subject));
    check(nonempty(scope) && nonempty(sender_address) && typeof exp === "number" && typeof nbf === "number");
    check(Number.isSafeInteger(nbf) && Number.isSafeInteger(exp) && current({ nbf, exp }));
    const v2 = aud === "tl-ogw-v2";
    const verifier = v2 ? config.keys.get(scope) : config.publicKey;
    check(verifier && verify(null, Buffer.from(`${m[1]}.${m[2]}`), verifier, sig));
    const { domain, upgraded } = config;
    const principal = { sub, caller_subject, scope, exp, nbf, domain, upgraded };
    if (v2) {
      const space = claims.space_key;
      hex(space);
      check(exp <= nbf + 60 && /^(bot|principal):\S+$/.test(caller_subject) && mailbox(sender_address));
      const ref = hash("TL-BOX/v2", [space, caller_subject, sender_address]);
      const rule = config.policies[ref];
      const self = scope === "lookup" || scope === "send";
      check(allowed.includes(scope) && rule?.caller_subject === caller_subject, "FORBIDDEN");
      check(sub === (self ? caller_subject : rule.control), "FORBIDDEN");
      if ("view" in claims) check(self && rule.r2 === true && claims.view === "r2", "FORBIDDEN");
      if (scope === "revoke:caller")
        for (const r of Object.values(config.policies))
          check(r.caller_subject !== caller_subject || r.control === sub, "FORBIDDEN");
      const box = { sender_address, accountId: "", identityId: "", recipient: "", auth: "" };
      return { ...principal, box, space, rule, claims, slot: () => secret(config, ref) };
    }
    check(aud === "tl-ogw" && !("view" in claims));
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
    return { ...principal, box };
  } catch (e) {
    if (e instanceof Fault && e.code === "FORBIDDEN") throw e;
    throw new Fault("UNAUTHENTICATED");
  }
}
