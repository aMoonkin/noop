// Regression tests for stale wait_kind / parked-wait metadata surviving wake-up or delegation and deadlocking wakeParents().
import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, unlinkSync } from "node:fs";
import { checkWaits, wakeParents } from "../src/cli";
import { P, readDoc, writeDoc } from "../src/core";
import { addFollowUp, reopenTask } from "../src/brain";
import { closeDecision, ignoreDecision, withdrawDecision } from "../src/decisions";
import { taskView } from "../src/server";
import { CLEAR_PARKED_WAIT } from "../src/waits";
import { tickCases } from "./tick-cases";

const TEST_TASKS = ["T-9950", "T-9951", "T-9952", "T-9953", "T-9954", "T-9955", "T-9960", "T-9961", "T-9962", "T-9963", "T-9964"];
const TEST_DECISIONS = ["D-9962", "D-9963", "D-9964"];

afterEach(() => {
  for (const id of TEST_TASKS) {
    for (const dir of ["inbox", "active", "waiting", "blocked", "done", "failed", "rejected"]) {
      rmSync(P("tasks", dir, `${id}.md`), { force: true });
    }
  }
  for (const did of TEST_DECISIONS) {
    for (const dir of ["open", "closed"]) rmSync(P("decisions", dir, `${did}.md`), { force: true });
  }
});

tickCases({
  "a human-waiting task woken by owner follow-up and then delegated strips stale wait metadata and consolidates once its child finishes": `
    const { addFollowUp } = await import("./src/brain");
    const { wakeParents } = await import("./src/cli");
    put("T-9950", {}, "Train model after owner finishes labeling.");
    await run({ status: "waiting", summary: "waiting for labels", wait_kind: "human", wait_reason: "person", waiting_on: "owner labeling", wait_check: "false" });
    assert.equal(readDoc(file("waiting", "T-9950")).meta.wait_kind, "human");

    addFollowUp(file("waiting", "T-9950"), "Labels are ready, proceed.", true);
    const woken = readDoc(file("inbox", "T-9950")).meta;
    assert.equal(woken.wait_kind, undefined);
    assert.equal(woken.wake_at, undefined);
    assert.equal(woken.wait_ready, undefined);

    await run({ status: "delegated", summary: "dispatched stage 2", followups: [{ title: "Stage 2 impl", body: "Run training", agent: "lead" }] });
    const parked = readDoc(file("waiting", "T-9950")).meta;
    assert.equal(parked.status, "delegated");
    assert.equal(parked.wait_reason, "task");
    assert.ok(parked.children, "missing delegated child id");
    for (const k of ["wake_at", "wait_kind", "wait_ready", "wait_check", "wait_check_base", "waiting_on", "waiting_since", "parked_at", "wait_note", "wakes"]) {
      assert.equal(parked[k], undefined, "stale field kept on delegated parent: " + k);
    }

    const childId = parked.children;
    const child = readDoc(file("inbox", childId));
    writeDoc(file("inbox", childId), { ...child.meta, planned: "yes", cli: "bun" }, child.body);
    await run({ status: "done", summary: "training finished" });
    assert.ok(existsSync(file("done", childId)));

    wakeParents("primary");
    assert.ok(!existsSync(file("waiting", "T-9950")), "parent still stuck in waiting");
    const consolidated = readDoc(file("inbox", "T-9950"));
    assert.equal(consolidated.meta.consolidating, "yes");
    assert.equal(consolidated.meta.children, undefined);
    assert.equal(consolidated.meta.wait_kind, undefined);
    assert.equal(consolidated.meta.wait_reason, undefined);
    assert.match(consolidated.body, /## Results from delegated subtasks/);
    assert.match(consolidated.body, /training finished/);`,

  "delegating clears stale parked-wait fields even when already present in inbox metadata": `
    put("T-9951", {
      wait_kind: "human",
      wake_at: "2027-01-01T00:00:00Z",
      wait_ready: "yes",
      wait_check: "false",
      wait_check_base: "1 false",
      waiting_on: "old wait",
      waiting_since: "2026-12-31T00:00:00Z",
      parked_at: "2026-12-31T00:00:00Z",
      wait_note: "old note",
      wakes: "3",
    }, "Delegate work.");
    await run({ status: "delegated", summary: "split", followups: [{ title: "Child task", body: "Do part", agent: "lead" }] });
    const parked = readDoc(file("waiting", "T-9951")).meta;
    assert.equal(parked.status, "delegated");
    assert.equal(parked.wait_reason, "task");
    assert.ok(parked.children);
    for (const k of ["wake_at", "wait_kind", "wait_ready", "wait_check", "wait_check_base", "waiting_on", "waiting_since", "parked_at", "wait_note", "wakes"]) {
      assert.equal(parked[k], undefined, "stale field kept: " + k);
    }`,

  "re-parking as waiting clears stale wait_ready so the new wait is not woken immediately": `
    const { checkWaits, wakeParents } = await import("./src/cli");
    put("T-9952", { wait_ready: "yes" }, "Wait for owner.");
    await run({ status: "waiting", summary: "awaiting owner", wait_kind: "human", wait_reason: "person", waiting_on: "owner confirmation" });
    const parked = readDoc(file("waiting", "T-9952")).meta;
    assert.equal(parked.wait_kind, "human");
    assert.equal(parked.wait_ready, undefined);
    const ready = await checkWaits(Date.now(), 0, "primary", true);
    assert.equal(ready.has("T-9952"), false);
    wakeParents("primary", ready);
    assert.ok(existsSync(file("waiting", "T-9952")), "fresh human wait was woken spuriously");`,
});

test("wakeParents and checkWaits recover a legacy delegated parent carrying stale wait_kind: human", async () => {
  mkdirSync(P("journal"), { recursive: true });
  const parentWaiting = P("tasks", "waiting", "T-9950.md");
  const parentInbox = P("tasks", "inbox", "T-9950.md");
  const childActive = P("tasks", "active", "T-9951.md");
  const childDone = P("tasks", "done", "T-9951.md");

  writeDoc(childActive, { id: "T-9951", title: "child", agent: "coder", status: "active" }, "running");
  writeDoc(parentWaiting, {
    id: "T-9950",
    title: "legacy delegated parent",
    agent: "lead",
    status: "delegated",
    children: "T-9951",
    wait_reason: "task",
    wait_kind: "human",
    wait_ready: "yes",
    wait_check: "true",
    wait_check_base: "1 true",
    waiting_on: "stale human wait",
  }, "parent body");

  // While child is still active: checkWaits ignores stale wait_check, wakeParents keeps it waiting, UI shows waiting (not parked)
  const ready = await checkWaits(Date.now(), 0, "primary", true);
  expect(ready.has("T-9950")).toBe(false);
  wakeParents("primary", ready);
  expect(existsSync(parentWaiting)).toBe(true);
  expect(existsSync(parentInbox)).toBe(false);
  const view = taskView(parentWaiting, "waiting", []);
  expect(view.state).toBe("waiting");
  expect(view.waiting_on).toBeUndefined();
  expect(view.wake_at).toBeUndefined();

  // Once child finishes: wakeParents bypasses stale wait_kind: human and consolidates with clean metadata
  unlinkSync(childActive);
  writeDoc(childDone, { id: "T-9951", title: "child", agent: "coder", status: "done" }, "## Run 2027-01-01T00:00:00Z · h · claude\n**done** — child result\n");
  wakeParents("primary");
  expect(existsSync(parentWaiting)).toBe(false);
  expect(existsSync(parentInbox)).toBe(true);
  const consolidated = readDoc(parentInbox);
  expect(consolidated.meta.consolidating).toBe("yes");
  expect(consolidated.meta.children).toBeUndefined();
  for (const k of Object.keys(CLEAR_PARKED_WAIT)) {
    expect(consolidated.meta[k]).toBeUndefined();
  }
  expect(consolidated.body).toContain("## Results from delegated subtasks");
  expect(consolidated.body).toContain("child result");
});

test("wakeParents does not prematurely timer-wake a legacy delegated parent with stale ci wake_at", () => {
  mkdirSync(P("journal"), { recursive: true });
  const parentWaiting = P("tasks", "waiting", "T-9952.md");
  const parentInbox = P("tasks", "inbox", "T-9952.md");
  writeDoc(P("tasks", "active", "T-9953.md"), { id: "T-9953", title: "child", agent: "coder" }, "still running");
  writeDoc(parentWaiting, {
    id: "T-9952",
    title: "delegated with stale timer",
    agent: "lead",
    status: "delegated",
    children: "T-9953",
    wait_kind: "ci",
    wake_at: new Date(Date.now() - 60_000).toISOString(),
    waiting_on: "stale CI wait",
  }, "parent body");

  wakeParents("primary");
  expect(existsSync(parentWaiting)).toBe(true);
  expect(existsSync(parentInbox)).toBe(false);
});

test("a task that explicitly parked as status: waiting while still listing children keeps its normal wait wake-up", () => {
  mkdirSync(P("journal"), { recursive: true });
  const waiting = P("tasks", "waiting", "T-9954.md");
  const inbox = P("tasks", "inbox", "T-9954.md");
  writeDoc(P("tasks", "active", "T-9955.md"), { id: "T-9955", title: "child", agent: "coder" }, "still running");
  writeDoc(waiting, {
    id: "T-9954",
    title: "explicit wait with open child",
    agent: "lead",
    status: "waiting",
    children: "T-9955",
    wait_kind: "event",
    wake_at: new Date(Date.now() - 60_000).toISOString(),
    waiting_on: "check child progress",
  }, "body");

  wakeParents("primary");
  expect(existsSync(waiting)).toBe(false);
  expect(existsSync(inbox)).toBe(true);
  const resumed = readDoc(inbox);
  expect(resumed.meta.resumed).toBe("yes");
  expect(resumed.meta.wait_kind).toBeUndefined();
  expect(resumed.meta.children).toBe("T-9955");
});

test("reopenTask, addFollowUp, and decision resume helpers clear stale wait_kind and wait_ready", () => {
  const stale = { wait_kind: "human", wake_at: "2027-01-01T00:00:00Z", wait_ready: "yes" };
  const expectCleared = (id: string) => {
    const meta = readDoc(P("tasks", "inbox", `${id}.md`)).meta;
    expect(meta.wait_kind).toBeUndefined();
    expect(meta.wake_at).toBeUndefined();
    expect(meta.wait_ready).toBeUndefined();
  };

  writeDoc(P("tasks", "done", "T-9960.md"), { id: "T-9960", title: "reopen", ...stale }, "done");
  reopenTask(P("tasks", "done", "T-9960.md"), "try again");
  expectCleared("T-9960");

  writeDoc(P("tasks", "waiting", "T-9961.md"), { id: "T-9961", title: "followup", ...stale }, "waiting");
  addFollowUp(P("tasks", "waiting", "T-9961.md"), "go ahead", true);
  expectCleared("T-9961");

  for (const [id, did, fn] of [
    ["T-9962", "D-9962", () => closeDecision("D-9962", "A", "owner(chat)")],
    ["T-9963", "D-9963", () => ignoreDecision("D-9963", "owner(chat)")],
    ["T-9964", "D-9964", () => withdrawDecision("D-9964", "no longer needed", "lead")],
  ] as const) {
    writeDoc(P("decisions", "open", `${did}.md`), { id: did, task: id, question: "q?", options: "A: yes" }, "card");
    writeDoc(P("tasks", "blocked", `${id}.md`), { id, title: "blocked", decision: did, ...stale }, "blocked");
    fn();
    expectCleared(id);
  }
});
