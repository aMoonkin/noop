import { expect, test } from "bun:test";
import { AGY_DENY_ALL_TOOLS, agyInitModel, agyInputMessage, agyMessages, agyResult, agyStepUpdate } from "../src/agy-output";

const ndjson = (events: unknown[]) => events.map((e) => JSON.stringify(e)).join("\n");

test("agyInputMessage is one NDJSON user message for agy stream-json stdin", () => {
  const raw = agyInputMessage("line one\nline \"two\"");
  expect(raw.endsWith("\n")).toBe(true);
  expect(raw.split("\n").filter(Boolean)).toHaveLength(1);
  expect(JSON.parse(raw)).toEqual({ event: "user", message: { content: "line one\nline \"two\"" } });
  expect(raw.match(/\n/g)).toHaveLength(1);
});

test("agyInitModel reads the model from init only", () => {
  expect(agyInitModel({ event: "init", init: { model: "gemini-helium-low", cwd: "/x" } })).toBe("gemini-helium-low");
  expect(agyInitModel({ event: "step_update", init: { model: "x" } })).toBeUndefined();
  expect(agyInitModel({ event: "init", init: {} })).toBeUndefined();
  expect(agyInitModel(null)).toBeUndefined();
});

test("agyStepUpdate exposes the step payload and ignores other events", () => {
  const update = { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } };
  expect(agyStepUpdate({ event: "step_update", step_update: update })).toEqual(update);
  expect(agyStepUpdate({ event: "result", result: { status: "SUCCESS", response: "x" } })).toBeUndefined();
  expect(agyStepUpdate({ event: "step_update" })).toBeUndefined();
  expect(agyStepUpdate(null)).toBeUndefined();
});

test("agyResult accepts only SUCCESS, and turns any other status into an error", () => {
  expect(agyResult({ event: "result", result: { status: "SUCCESS", response: "ok\n" } })).toEqual({ ok: true, response: "ok\n" });
  expect(agyResult({ event: "result", result: { status: "ERROR", response: "", error: "quota exceeded" } })).toMatchObject({ ok: false, response: "", error: "quota exceeded" });
  for (const status of ["CANCELED", "INTERRUPTED", "INVALID", "WAITING", "RUNNING", "ERROR"]) {
    const r = agyResult({ event: "result", result: { status, response: "", error: "boom" } });
    expect(r).toEqual({ ok: false, response: "", error: "boom" });
  }
  expect(agyResult({ event: "result", result: { status: "ERROR", response: "provider said no" } })).toEqual({ ok: false, response: "provider said no", error: "provider said no" });
  expect(agyResult({ event: "step_update", step_update: {} })).toBeUndefined();
  expect(agyResult({ event: "result" })).toBeUndefined();
});

test("agyMessages returns the final success response, not tool output or intermediate deltas", () => {
  const raw = ndjson([
    { event: "init", init: { model: "gemini-helium-low" } },
    { event: "step_update", step_update: { step_index: 0, state: "DONE", step_type: "user_input" } },
    { event: "step_update", step_update: { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { parameters: { CommandLine: "echo hi" } } } },
    { event: "step_update", step_update: { step_index: 2, state: "DONE", step_type: "tool", tool_name: "run_command", tool_info: { output: "```json\n{\"status\":\"failed\"}\n```" } } },
    { event: "step_update", step_update: { step_index: 3, state: "ACTIVE", step_type: "agent_response", text_delta: "partial " } },
    { event: "step_update", step_update: { step_index: 3, state: "DONE", step_type: "agent_response", text_delta: "draft\n" } },
    { event: "result", result: { status: "SUCCESS", response: '```json\n{"status":"done","summary":"final"}\n```\n' } },
  ]);
  expect(agyMessages(raw)).toBe('```json\n{"status":"done","summary":"final"}\n```\n');
});

test("agyMessages falls back to agent_response deltas when no result event arrived", () => {
  const raw = ndjson([
    { event: "init", init: { model: "gemini-helium-low" } },
    { event: "step_update", step_update: { step_index: 3, state: "ACTIVE", step_type: "agent_response", text_delta: "partial " } },
    { event: "step_update", step_update: { step_index: 3, state: "DONE", step_type: "agent_response", text_delta: "text" } },
  ]);
  expect(agyMessages(raw)).toBe("partial text");
  // non-JSON stdout lines are ignored
  expect(agyMessages("not json\n" + raw + "\nmore noise")).toBe("partial text");
});

test("agyMessages surfaces failed result errors once, for classify()", () => {
  const message = "RESOURCE_EXHAUSTED: quota exceeded";
  const raw = ndjson([
    { event: "init", init: { model: "gemini-helium-low" } },
    { event: "result", result: { status: "ERROR", response: "", error: message } },
    { event: "result", result: { status: "ERROR", response: "", error: message } },
  ]);
  expect(agyMessages(raw)).toBe(`ERROR: ${message}`);
  expect(agyMessages("")).toBe("");
});

test("AGY_DENY_ALL_TOOLS denies shell, files, network and MCP tools", () => {
  expect(AGY_DENY_ALL_TOOLS).toEqual(["command(*)", "write_file(*)", "read_file(*)", "read_url(*)", "execute_url(*)", "mcp(*)"]);
});
