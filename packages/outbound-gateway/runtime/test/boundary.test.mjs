import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const root = new URL("../../../../", import.meta.url);
const bff = "apps/bff/src/",
  mcp = "packages/mcp-server/src/",
  ogw = "packages/outbound-gateway/src/";
const direct = bff + "kernel/stalwart-kernel-adapter.ts";
const transport = ogw + "jmap.ts";
const submit = new Set(["submitEmail", "submitCalendarInvitationEmail"]);
const read = (name) => readFileSync(new URL(name, root), "utf8");

test("submission and JMAP boundaries stay local to their authorized adapters", () => {
  const calls = [],
    batches = [],
    writes = [],
    guards = [];
  for (const base of [bff, mcp, ogw]) {
    const files = readdirSync(new URL(base, root), { recursive: true }).filter((f) => f.endsWith(".ts"));
    assert(files.length > 0);
    for (const file of files) {
      const name = base + file.replaceAll("\\", "/");
      const tree = ts.createSourceFile(name, read(name), ts.ScriptTarget.Latest);
      function visit(node) {
        if (ts.isStringLiteralLike(node) && ["EmailSubmission/set", "Email/import"].includes(node.text))
          batches.push(name);
        if (ts.isMethodDeclaration(node) && name === direct && submit.has(node.name.getText(tree))) {
          const first = node.body.statements[0];
          assert(ts.isIfStatement(first) && ts.isThrowStatement(first.thenStatement));
          assert.equal(first.expression.getText(tree), "process.env.TORCHLINK_OGW_MODE === 'enforce'");
          guards.push(node.name.getText(tree));
        }
        if (ts.isCallExpression(node)) {
          const expr = node.expression.getText(tree);
          if (submit.has(expr.split(".").at(-1)) || expr === "deliverCalendarInvitationBatch")
            calls.push(name + " " + expr);
          if (expr === "socket.write") writes.push(name);
        }
        ts.forEachChild(node, visit);
      }
      visit(tree);
    }
  }
  assert.deepEqual(guards.sort(), [...submit].sort());
  assert.deepEqual(batches.sort(), [direct, direct, direct, transport, transport, transport, transport].sort());
  assert.deepEqual(writes, [transport]);
  assert.deepEqual(
    calls.sort(),
    [
      bff + "routes/mail.ts kernel.submitEmail",
      bff + "routes/bot-gateway.ts kernel.submitEmail",
      bff + "routes/bot-gateway.ts deliverCalendarInvitationBatch",
      bff + "routes/calendar.ts deliverCalendarInvitationBatch",
      bff + "calendar/invitation-service.ts kernel.submitCalendarInvitationEmail",
      direct + " this.submitCalendarInvitationEmail",
      bff + "kernel/in-memory-stalwart-adapter.ts this.submitEmail",
    ].sort(),
  );
  assert.match(read(bff + "server.ts"), /const kernel = await GatewayBackedKernelAdapter\(/);
  assert.deepEqual(JSON.parse(read("packages/mcp-server/package.json")).dependencies, {});
});

test("runtime imports in the gateway have no cycle, including config and rich", () => {
  const graph = new Map();
  for (const file of readdirSync(new URL(ogw, root)).filter((f) => f.endsWith(".ts"))) {
    const tree = ts.createSourceFile(file, read(ogw + file), ts.ScriptTarget.Latest);
    const deps = [];
    for (const stmt of tree.statements) {
      if (!ts.isImportDeclaration(stmt) && !ts.isExportDeclaration(stmt)) continue;
      const spec = stmt.moduleSpecifier?.text;
      if (!spec?.startsWith("./") || stmt.isTypeOnly || stmt.importClause?.isTypeOnly) continue;
      deps.push(spec.slice(2).replace(/\.js$/, ".ts"));
    }
    graph.set(file, deps);
  }
  const seen = new Set();
  function visit(file, path = []) {
    assert(!path.includes(file), "runtime cycle " + [...path, file].join(" -> "));
    if (seen.has(file)) return;
    for (const dep of graph.get(file)) visit(dep, [...path, file]);
    seen.add(file);
  }
  for (const file of graph.keys()) visit(file);
  assert(seen.has("config.ts") && seen.has("rich.ts") && seen.has("protocol.ts"));
});
