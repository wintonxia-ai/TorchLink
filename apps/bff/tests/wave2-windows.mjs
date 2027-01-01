// Partition the existing fixture's IPC stream at completed operations, never within a concurrent group.
import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { readCounts, verifyReads } from "../../../packages/outbound-gateway/runtime/test/recipients.mjs";

export function tracedFork(fork, path, args, options) {
  const preload = new URL("../tests/wave2-trace.mjs?observe", import.meta.url).href;
  return fork(path, args, {
    ...options,
    execArgv: [...options.execArgv, "--import", preload],
    stdio: ["pipe", ...options.stdio.slice(1)],
  });
}

// No commands on the OGW mode channel. One byte down unused stdin asks the child
// to seal observations up to that point on the same ordered IPC stream as its events.
export function boundary(child, index) {
  return new Promise((resolve, reject) => {
    const marker = "fence:" + index;
    const timer = setTimeout(fail, 3000);
    function clear() {
      clearTimeout(timer);
      child.off("message", receive);
      child.off("exit", fail);
    }
    function fail() {
      clear();
      reject(Error("missing observation boundary"));
    }
    function receive({ event, snapshot }) {
      if (event !== marker) return;
      clear();
      resolve({ marker, snapshot });
    }
    child.on("message", receive);
    child.once("exit", fail);
    child.stdin.write("\n");
  });
}

const health = ["version", "mode", "begin", "shape", "domain", "permissions", "commit"];
const lookup = ["readOnly", "bindingRead", "keyRead", "readerSelect", "readCommit"];
const blank = { reader: [], writer: [], readerCommit: 0, writerCommit: 0 };
const count = (events, name) => events.filter((e) => e === name).length;

export function facts(events, snapshot) {
  return {
    ...snapshot,
    ...readCounts(events),
    batch: count(events, "batch"),
    listen: count(events, "listen"),
    http: count(events, "observedHttp"),
    wire: count(events, "wireWrite"),
    need: count(events, "needRead"),
    extra: count(events, "extraRead"),
  };
}

export function validate(actual, kind, original) {
  const boot = kind === "boot",
    probe = boot || kind === "ready";
  const send = kind === "send" || kind === "invite";
  const bind = kind === "bind" || kind === "review";
  const reads = kind === "draft" ? 1 : kind === "history" ? 2 : 0;
  const writer = boot ? 8 : probe ? 7 : kind === "bind" ? 11 : bind ? 10 : send ? 24 : 0;
  const jmap = probe ? 6 : bind ? 2 : kind === "invite" ? 4 : send ? 3 : 0;
  const calls = [];
  if (probe) {
    calls.push({
      kind,
      status: boot ? 0 : 200,
      reader: health,
      writer: boot ? [...health, "lease"] : health,
      readerCommit: 1,
      writerCommit: 1,
    });
  } else if (bind || send) {
    calls.push({
      ...blank,
      kind: bind ? "bind" : "send",
      status: kind === "bind" ? 201 : 200,
      writes: writer,
      writerCommit: bind ? 2 : 4,
    });
  } else if (reads) {
    for (let i = 0; i < reads; i++)
      calls.push({
        ...blank,
        kind: "key",
        status: 200,
        reader: lookup,
        readerCommit: 1,
        bound: true,
        row: true,
        echo: true,
        original,
      });
  } else assert.equal(kind, "idle");
  assert.deepEqual(actual, {
    calls,
    open: 0,
    pending: 0,
    faults: 0,
    readOnly: probe ? 1 : reads,
    bindingRead: reads,
    readerSelect: reads,
    keyRead: reads,
    idRead: 0,
    readCommit: reads,
    readRollback: 0,
    otherReader: probe ? 6 : 0,
    writerAction: writer,
    jmap,
    listen: Number(boot),
    http: boot ? 0 : calls.length,
    batch: Number(send),
    wire: Number(send),
    need: send ? actual.need : 0,
    extra: send ? actual.need : 0,
  });
  // The original assertWire independently matches the optional read to needRead.
  assert(actual.extra <= 1);
}

export function totals(events, groups) {
  const verified = (kind) => groups.filter((g) => g.kind === kind);
  const starts = verified("boot");
  const ready = verified("ready");
  const drafts = verified("draft");
  const calendar = verified("history");
  const business = [...drafts, ...calendar].reduce((n, g) => n + g.actual.readOnly, 0);
  const actual = readCounts(events);
  return {
    starts: starts.length,
    ready: ready.length,
    drafts: drafts.length,
    calendar: calendar.length,
    business,
    all: actual,
    http: count(events, "observedHttp"),
    order: groups.map((g) => g.kind).filter((kind) => kind !== "idle"),
    healthBegins: [...starts, ...ready].reduce((n, g) => n + g.actual.readOnly, 0),
  };
}

export function verifyTotals({ starts, ready, drafts, calendar, business, all, http, healthBegins, order }) {
  assert.deepEqual(order, [
    "boot",
    "bind",
    "bind",
    "bind",
    "ready",
    "send",
    "review",
    ...Array(7).fill(["send", "draft"]).flat(),
    "invite",
    "invite",
    "invite",
    "history",
    "history",
    "history",
  ]);
  assert.deepEqual([starts, ready, drafts, calendar, business, http], [1, 1, 7, 3, 13, 29]);
  assert.equal(healthBegins, 2);
  assert.equal(all.readOnly, healthBegins + business);
  assert.deepEqual([all.bindingRead, all.keyRead, all.readerSelect, all.readCommit], [13, 13, 13, 13]);
  assert.deepEqual([all.idRead, all.readRollback, all.otherReader], [0, 0, 12]);
}

export function watchRepair() {
  const fork = childProcess.fork;
  let child;
  childProcess.fork = (path, args, options) => {
    if (path !== "dist/server.js" || options.env.OGW_PROFILE !== "v2") return fork(path, args, options);
    childProcess.fork = fork;
    syncBuiltinESMExports();
    child = tracedFork(fork, path, args, options);
    return child;
  };
  syncBuiltinESMExports();

  const file = join(process.env.OGW_TEMP, "windows.jsonl");
  const save = (value) => appendFileSync(file, JSON.stringify(value) + "\n", { flush: true });
  const groups = [];
  let cursor = 0;
  let events;
  async function cut(label, kind = "idle", original) {
    const index = groups.length + 1;
    const { marker, snapshot } = await boundary(child, index);
    const end = events.indexOf(marker, cursor);
    const part = events.slice(cursor, end);
    const actual = facts(part, snapshot);
    save({ index, label, kind, actual });
    assert(end >= cursor && !part.some((e) => e.startsWith("fence:")));
    validate(actual, kind, original);
    // Calendar retains its original verifyReads on the complete concurrent pair.
    if (kind === "draft") verifyReads(part, "tool", 1, 0);
    cursor = end + 1;
    groups.push({ kind, actual });
  }
  return {
    start(stream) {
      events = stream;
      return cut("pre-listen", "boot");
    },
    cut,
    checkTail() {
      save({ afterExit: events.length - cursor });
      assert.equal(cursor, events.length);
    },
    finish() {
      const result = totals(events, groups);
      save({ result, tail: events.length - cursor });
      assert.equal(cursor, events.length);
      verifyTotals(result);
      return result.business;
    },
  };
}
