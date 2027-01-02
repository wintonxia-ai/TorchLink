import { check, type Book, type Options } from "./types.mjs"
import { digest, project as validProject } from "./validate.mjs"
import { J, evidence } from "./proof.mjs"
import { empty, prepare, reduce, recheck } from "./reduce.mjs"
import { replay } from "./io.mjs"
import { project } from "./project.mjs"
import { render } from "./render.mjs"

function parseArgs(args: string[]): Options {
  const verify = args.includes("--verify")
  const tokens = args.filter(t => t !== "--verify")
  check(tokens.length === 10 && args.length === 10 + Number(verify))
  function value(name: string) {
    const i = tokens.indexOf("--" + name)
    check(i >= 0 && i % 2 === 0 && tokens[i + 1] && !tokens[i + 1].startsWith("--"))
    return tokens[i + 1]
  }
  const [project, mode, pin, head, root] = ["project", "mode", "pin", "head", "root"].map(value)
  check(validProject(project) && ["live", "drill"].includes(mode))
  check(digest.test(pin) && digest.test(head) && !root.includes("@"))
  return { mode, project, pin, head, root, verify }
}
let receipt = ""
try {
  const options = parseArgs(process.argv.slice(2))
  let state: Book
  replay(options, (batch, collect) => {
    state ??= empty(batch.policy)
    if (options.verify) state = recheck(state, batch, collect(state.keys.values()))
    const { rows, proofs } = batch
    for (let seq = state.journal.length + 1; seq <= rows.length; seq++) {
      const plan = prepare(state, batch, seq)
      const issue = options.verify && plan.claim && !plan.old
        ? evidence(plan.claim, proofs, collect([plan.claim]))
        : undefined
      state = reduce(state, plan, issue, options.verify)
    }
    return state
  }, (run, head) => {
    const view = project(state, run, head, options.verify)
    const { auditHead, stats, verification } = view
    receipt = J({ run, auditHead, stats })
    process.exitCode = stats.alerts ? 2 : stats.rejected || verification === "UNVERIFIED" ? 1 : 0
    return { view, files: { "ledger-state.json": J(view) + "\n", ...render(view) } }
  })
} catch {
  console.error("BATCH_INVALID 0")
  process.exit(3)
}
try {
  process.stdout.on("error", () => undefined)
  console.log(receipt)
} catch {
  // Loss of the receipt cannot undo publication.
}
