import * as fs from "node:fs"
import { isAbsolute, join, parse, relative, resolve, sep } from "node:path"
import {
  check, missing, none, zero, type Batch, type Book, type Fact,
  type Observations, type Options, type Policy, type Proofs, type Segment
} from "./types.mjs"
import { matches, readJson } from "./parse.mjs"
import { digest } from "./validate.mjs"
import { policy } from "./identity.mjs"
import { H, J, proofs } from "./proof.mjs"

function segment(value: string) {
  check(value && !/[\\/:*?"<>|%\p{Cc}]/u.test(value) && !/[. ]$/.test(value))
  check(!/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(value))
  return value
}
function identity(stat: fs.BigIntStats) {
  return [stat.dev, stat.ino, stat.nlink, stat.size, stat.mtimeNs, stat.ctimeNs].join("-")
}
function inspect(path: string, directory: boolean) {
  const stat = fs.lstatSync(path, { bigint: true })
  check(stat.dev === fs.lstatSync(parse(path).root, { bigint: true }).dev)
  check(!stat.isSymbolicLink() && stat.ino && fs.realpathSync.native(path) === path)
  check(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n)
  return identity(stat)
}
function directory(path: string, create = false) {
  if (create && !fs.lstatSync(path, { throwIfNoEntry: false })) fs.mkdirSync(path)
  inspect(path, true)
  return path
}
type Archive = ReadonlyMap<string, readonly string[]>
function openRoot(options: Options, archive?: Archive) {
  const { root, mode, project, verify } = options
  check(isAbsolute(root) && resolve(root) === root && !root.startsWith(sep + sep))
  if (process.platform === "win32") check(/^[A-Za-z]:\\/.test(root))
  let path = directory(parse(root).root)
  for (const part of root.slice(path.length).split(sep)) path = directory(join(path, segment(part)))
  const zone = directory(join(path, mode))
  const code = "p-" + project
  const matching = fs.readdirSync(zone).filter(s => s.toLowerCase() === code.toLowerCase())
  check(matching.length === 1 && matching[0] === code)
  const base = directory(join(zone, segment(code)))
  const input = directory(join(base, "in"))
  const originals = directory(join(base, "originals"))
  const fresh = !archive && options.head === zero
  const area = verify ? base : directory(join(base, "preview"), fresh)
  const audit = directory(join(area, "audit"), fresh && !verify)
  const out = directory(join(area, "out"), fresh && !verify)
  const raw = directory(join(audit, "raw"), fresh && !fs.readdirSync(audit).length)
  function locate(dir: string, name: string) {
    const path = join(dir, segment(name))
    const rel = relative(base, path)
    check(rel && !isAbsolute(rel) && !rel.split(sep).includes(".."))
    let parent = directory(base)
    for (const part of rel.split(sep).slice(0, -1)) parent = directory(join(parent, part))
    return path
  }
  function read(dir: string, name: string) {
    const bytes = readStable(dir, name)
    check(bytes)
    return bytes
  }
  function readStable(dir: string, name: string) {
    const path = locate(dir, name)
    const prior = inspect(path, false)
    const fd = fs.openSync(path, "r")
    try {
      const start = fs.fstatSync(fd, { bigint: true })
      check(identity(start) === prior && start.nlink === 1n)
      let bytes: Buffer | undefined
      try {
        bytes = fs.readFileSync(fd)
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code
        if (dir !== originals || !code || !["EACCES", "EPERM", "EIO", "EBUSY"].includes(code)) throw err
      }
      check(identity(fs.fstatSync(fd, { bigint: true })) === prior)
      check(bytes === undefined || start.size === BigInt(bytes.length))
      check(inspect(locate(dir, name), false) === prior)
      return bytes
    } finally {
      fs.closeSync(fd)
    }
  }
  function publish(dir: string, name: string, bytes: Buffer, existing: boolean) {
    const path = locate(dir, name)
    if (!existing) fs.writeFileSync(path, bytes, { flag: "wx", flush: true })
    check(read(dir, name).equals(bytes))
  }
  function stored(hash: string) {
    check(matches(hash, digest))
    const data = read(raw, hash + ".bin")
    check(H(data) === hash)
    return data
  }
  function source(previous?: Batch, meta?: Segment) {
    const files = ["policy.json", "rows.jsonl", "proofs.json"]
    const bytes = files.map((name, i) => meta ? stored(meta[2][i]) : read(input, name))
    const hashes = bytes.map(H)
    const pin = H(J(hashes))
    check(pin === (meta ? meta[1] : options.pin))
    const p = readJson<Policy>(bytes[0])
    const proof = readJson<Proofs>(bytes[2])
    policy(p)
    proofs(proof)
    check(p.is_drill === (mode === "drill") && p.project === project)
    const rows: Buffer[] = []
    for (let start = 0; start < bytes[1].length;) {
      const lf = bytes[1].indexOf(10, start)
      check(lf >= start)
      const row = bytes[1].subarray(start, lf)
      check(readJson<{ seq: number }>(row).seq === rows.length + 1)
      rows.push(row)
      start = lf + 1
    }
    if (previous) {
      check(previous.hashes[0] === hashes[0] && previous.rows.every((r, i) => rows[i]?.equals(r)))
      const before = previous.proofs
      check(J(before.documents) === J(proof.documents.slice(0, before.documents.length)))
      check(J(before.origin) === J(proof.origin.slice(0, before.origin.length)))
    }
    const copies = new Map<string, Buffer>()
    function preserve(data: Buffer) {
      const hash = H(data)
      if (meta) check(stored(hash).equals(data))
      else copies.set(hash, data)
      return hash
    }
    bytes.forEach(preserve)
    rows.forEach(preserve)
    const observed = new Map<string, string>()
    function measure(anchor: string) {
      if (observed.has(anchor)) return
      const file = H(J([project, p.is_drill, anchor])) + ".bin"
      let hash = missing
      if (meta) {
        const pair = meta[5].find(([key]) => key === anchor)
        check(pair)
        if (pair[1] !== missing) hash = preserve(stored(pair[1]))
      } else {
        const path = locate(originals, file)
        if (fs.lstatSync(path, { throwIfNoEntry: false })) {
          const bytes = readStable(originals, file)
          if (bytes !== undefined) hash = preserve(bytes)
        }
      }
      observed.set(anchor, hash)
    }
    function collect(facts: Iterable<Fact>): Observations {
      for (const { event } of facts) {
        measure(event.anchorCommitOrMsgId)
        if (event.payload.vote) measure(event.payload.vote.anchorCommitOrMsgId)
      }
      return new Map(observed)
    }
    const batch: Batch = { policy: p, proofs: proof, rows, pin, hashes }
    return { batch, copies, collect, observed }
  }
  function history() {
    const chain = new Map<string, { run: string, meta: Segment }>()
    const names = fs.readdirSync(audit).filter(n => n !== "raw")
    for (const name of names.filter(n => n.endsWith(".json"))) {
      const run = name.slice(0, -5)
      check(matches(run, digest))
      const meta = readJson<Segment>(read(audit, name))
      check(Array.isArray(meta) && meta.length === 6 && meta[3] === mode && meta[4] === verify)
      check(matches(meta[0], digest) && !chain.has(meta[0]) && Array.isArray(meta[5]))
      check(meta[5].every(pair => Array.isArray(pair) && pair.length === 2))
      chain.set(meta[0], { run, meta })
    }
    check(names.length === chain.size * 2 && fs.readdirSync(out).length === chain.size)
    check(chain.has(zero) || !chain.size)
    return chain
  }
  function finish(run: string, head: string, meta: Segment, journal: string,
    files: Record<string, string>, copies: Map<string, Buffer>, replay: boolean) {
    check(!archive || replay)
    for (const [hash, bytes] of copies) {
      const name = hash + ".bin"
      publish(raw, name, bytes, !!fs.lstatSync(locate(raw, name), { throwIfNoEntry: false }))
    }
    publish(audit, run + ".json", Buffer.from(J(meta) + "\n"), replay)
    publish(audit, run + ".jsonl", Buffer.from(journal), replay)
    const dir = locate(out, run)
    if (!replay) fs.mkdirSync(dir)
    directory(dir)
    const names = ["ledger-state.json", "BOARD.md", "BOARD.html"]
    const marker = locate(dir, "COMPLETE")
    if (archive) {
      // Independently pinned 03 triples only. Never select legacy by marker type.
      const pairs = names.map(name => [name, H(read(dir, name))])
      check(fs.readdirSync(dir).length === 4 && J(pairs.map(pair => pair[1])) === J(archive.get(run)))
      return publish(dir, "COMPLETE", Buffer.from(H(J(pairs)) + "\n"), true)
    }
    const hashes = names.map(name => {
      const bytes = Buffer.from(files[name])
      publish(dir, name, bytes, replay)
      return H(bytes)
    })
    const seal = H(J(["TL-COL-PUBLISH/v1", project, mode === "drill", verify, meta[1], run, head, ...hashes]))
    publish(dir, "SEAL", Buffer.from(seal + "\n"), replay)
    check(fs.readdirSync(dir).length === (replay ? 5 : 4))
    if (replay) return check(fs.readdirSync(directory(marker)).length === 0)
    check(!fs.lstatSync(marker, { throwIfNoEntry: false }))
    fs.mkdirSync(locate(dir, "COMPLETE"))
  }
  return { source, history, finish }
}
type Collect = (facts: Iterable<Fact>) => Observations
type Fold = (batch: Batch, collect: Collect) => Book
type Output<T> = (run: string, head: string) => { view: T, files: Record<string, string> }
export function replay<T,>(options: Options, fold: Fold, output: Output<T>, archive?: Archive) {
  const io = openRoot(options, archive)
  const chain = io.history()
  const { mode, verify } = options
  let prev = zero
  let previous: Batch | undefined
  let last: T | undefined
  let lastObs = ""
  for (;;) {
    const old = chain.get(prev)
    if (old) chain.delete(prev)
    else check(!chain.size && prev === options.head)
    const { batch, copies, collect, observed } = io.source(previous, old?.meta)
    const { pin, hashes } = batch
    const state = fold(batch, collect)
    const pairs = [...observed].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    const obs = H(J([pin, mode, verify, pairs]))
    if (last && obs === lastObs) {
      check(!old)
      return last
    }
    const run = H(J([prev, obs]))
    check(!old || old.run === run)
    const meta: Segment = [prev, pin, hashes, mode, verify, pairs]
    const header = { seq: 0, rowHash: obs, keyHash: none, subject: none, result: "BATCH", code: none, refs: [] }
    const lines = [header, ...state.journal].map(line => {
      const record = { run, ...line, prev }
      prev = H(J(record))
      return J({ ...record, head: prev }) + "\n"
    })
    const { view, files } = output(run, prev)
    io.finish(run, prev, meta, lines.join(""), files, copies, !!old)
    if (!old) return view
    previous = batch
    lastObs = obs
    last = view
  }
}
