import assert from "node:assert/strict";
import test from "node:test";
import { prove } from "../dist/proof.js";

const box = { sender_address: "a@example.test", recipient: "b@example.test", identityId: "I" };
const action = { recipient: box.recipient, rfc_message_id: "bare@tl.invalid" };
const addr = (email) => ({ email });
function submission(id, emailId = "E", identityId = "I") {
  return {
    id,
    emailId,
    identityId,
    threadId: "T",
    envelope: {
      mailFrom: addr(box.sender_address),
      rcptTo: [addr(box.recipient)],
    },
  };
}
const first = submission("s");
const sibling = submission("other", "EE", "II");

async function fixture({ full = [first], primary, mutate, cap = 32, empty = false } = {}) {
  const calls = [];
  const read = async (method, args) => {
    const call = { method, args };
    calls.push(call);
    let result;
    if (method === "Email/query") {
      result = { position: 0, total: empty ? 0 : 1, ids: empty ? [] : ["E"], queryState: "mail" };
    } else if (method === "Email/get") {
      result = {
        list: [
          {
            id: "E",
            threadId: "T",
            messageId: [action.rfc_message_id],
            from: [addr(box.sender_address)],
            to: [addr(box.recipient)],
          },
        ],
      };
    } else if (method === "EmailSubmission/query") {
      const rows = args.filter.operator ? (primary ?? full.filter((row) => row.identityId === "I")) : full;
      result = {
        position: args.position,
        total: rows.length,
        queryState: "query",
        ids: rows.slice(args.position, args.position + cap).map((row) => row.id),
      };
    } else if (method === "EmailSubmission/get") {
      const list = args.ids.map((id) => full.find((row) => row.id === id) ?? primary?.find((row) => row.id === id));
      result = { state: "get", list, notFound: [] };
    } else throw Error("unexpected method");
    const output = structuredClone(result);
    mutate?.(output, method, args, calls.filter((c) => c.method === method).length);
    return output;
  };
  const result = await prove(box, action, 7, read);
  for (const { method, args } of calls) {
    assert(["Email/query", "Email/get", "EmailSubmission/query", "EmailSubmission/get"].includes(method));
    if (method.endsWith("/get")) assert(args.ids.length > 0 && args.ids.length <= 7);
    if (method === "Email/query") {
      assert.deepEqual(args, {
        filter: { header: ["Message-ID", action.rfc_message_id] },
        limit: 2,
        position: 0,
        calculateTotal: true,
      });
    }
    if (method === "EmailSubmission/query") {
      assert.equal(args.limit, 32);
      assert.equal(args.calculateTotal, true);
      assert.deepEqual(args.sort, [{ property: "sentAt", isAscending: true }]);
      assert.deepEqual(
        args.filter,
        args.filter.operator
          ? { operator: "AND", conditions: [{ threadIds: ["T"] }, { identityIds: ["I"] }] }
          : { threadIds: ["T"] },
      );
    }
  }
  return { result, calls };
}

test("both pages and both identities, unrelated emails excluded by full ID", async () => {
  const full = Array.from({ length: 35 }, (_, i) => submission(`s${i}`, `x${i}`));
  const { result, calls } = await fixture({ full: [...full, sibling, first] });
  assert.deepEqual(result, { email: "E", submission: "s" });
  const positions = calls.filter((c) => c.method === "EmailSubmission/query").map((c) => c.args.position);
  assert.deepEqual(positions, [0, 32, 0, 32, 0, 0]);
});

test("empty intersection still reads B and rechecks both first pages", async () => {
  const { result, calls } = await fixture({ full: [sibling] });
  assert.equal(result.reason, "NO_PROOF");
  assert.deepEqual(
    calls.filter((c) => c.method === "EmailSubmission/query").map((c) => !!c.args.filter.operator),
    [true, false, true, false],
  );
});

const many = (n) => Array.from({ length: n }, (_, i) => submission(`id${i}`, `mail${i}`));
const edit = (method, occurrence, update) => (result, name, _args, index) => {
  if (method === name && occurrence === index) update(result);
};
const sq = "EmailSubmission/query";
const sg = "EmailSubmission/get";
function lateFailure(row, primary) {
  return {
    full: [row, sibling],
    primary,
    cap: 1,
    mutate: (_r, method, args) => {
      if (method === sq && args.position > 0) throw Error("later page unavailable");
    },
  };
}
const cases = [
  ["P1-03 identity before later page error", "CONFLICT", lateFailure(submission("x", "E", "II"), [])],
  [
    "P1-03 envelope before later page error",
    "CONFLICT",
    lateFailure({ ...first, envelope: { ...first.envelope, rcptTo: [addr(box.sender_address)] } }, []),
  ],
  [
    "P1-03 A envelope conflict before truncation",
    "CONFLICT",
    lateFailure({ ...first, envelope: { ...first.envelope, mailFrom: addr(box.recipient) } }, [
      { ...first, envelope: { ...first.envelope, mailFrom: addr(box.recipient) } },
      submission("oth", "more"),
    ]),
  ],
  ["P1-03 valid first hit alone never proves success", "LOOKUP_FAILED", lateFailure(first, [first])],
  ["A unique but duplicate across identities in B", "CONFLICT", { full: [first, submission("x", "E", "II")] }],
  ["A empty, other identity submitted E", "CONFLICT", { full: [submission("x", "E", "II")] }],
  ["two matching submissions", "CONFLICT", { full: [first, submission("x")] }],
  ["other thread is not discarded", "CONFLICT", { full: [{ ...first, threadId: "wrong" }] }],
  ["A fails to include an I item", "CONFLICT", { primary: [] }],
  ["A contains extra ID", "CONFLICT", { full: [], primary: [first] }],
  ["wrong envelope", "CONFLICT", { full: [{ ...first, envelope: { ...first.envelope, rcptTo: [] } }] }],
  ["empty email search", "NO_PROOF", { empty: true }],
  ["orphan draft", "NO_PROOF", { full: [] }],
  ["same thread other email only", "NO_PROOF", { full: [submission("z", "other")] }],
  ["page cap despite early hit", "LOOKUP_FAILED", { full: [first, ...many(8)], cap: 1 }],
  ["256 ID cap", "LOOKUP_FAILED", { full: many(257) }],
  [
    "duplicate page",
    "LOOKUP_FAILED",
    {
      full: many(2),
      cap: 1,
      mutate: edit(sq, 2, (r) => {
        r.ids = ["id0"];
      }),
    },
  ],
  [
    "state drift",
    "LOOKUP_FAILED",
    {
      mutate: edit(sg, 2, (r) => {
        r.state = "drift";
      }),
    },
  ],
  [
    "B first page drift",
    "LOOKUP_FAILED",
    {
      mutate: edit(sq, 4, (r) => {
        r.queryState = "drift";
      }),
    },
  ],
  [
    "A ID drift",
    "LOOKUP_FAILED",
    {
      mutate: edit(sq, 3, (r) => {
        r.ids = ["other"];
      }),
    },
  ],
  [
    "missing get object",
    "LOOKUP_FAILED",
    {
      mutate: edit(sg, 1, (r) => {
        r.list = [];
      }),
    },
  ],
  [
    "nonempty notFound",
    "LOOKUP_FAILED",
    {
      mutate: edit(sg, 2, (r) => {
        r.notFound = ["x"];
      }),
    },
  ],
  [
    "truncated query",
    "LOOKUP_FAILED",
    {
      mutate: edit(sq, 1, (r) => {
        r.ids = [];
      }),
    },
  ],
  [
    "position drift",
    "LOOKUP_FAILED",
    {
      mutate: edit(sq, 2, (r) => {
        r.position = 1;
      }),
    },
  ],
  [
    "binding disagreement",
    "CONFLICT",
    {
      mutate: edit(sg, 2, (r) => {
        r.list[0].emailId = "other";
      }),
    },
  ],
  [
    "two emails",
    "CONFLICT",
    {
      mutate: edit("Email/query", 1, (r) => {
        r.total = 2;
      }),
    },
  ],
  [
    "mail query drift",
    "LOOKUP_FAILED",
    {
      mutate: edit("Email/query", 2, (r) => {
        r.queryState = "next";
      }),
    },
  ],
  [
    "network error",
    "LOOKUP_FAILED",
    {
      mutate: () => {
        throw Error("disconnect");
      },
    },
  ],
];
for (const [name, reason, options] of cases) {
  test(name, async () => assert.deepEqual((await fixture(options)).result, { reason }));
}
