// Parsing and input helpers for Google Antigravity CLI (`agy`) stream-json mode.
// `agy` speaks NDJSON with a top-level `event` field (`init`, `step_update`, `result`), unlike Claude's `type`.

/** One NDJSON user message for `agy --input-format stream-json` on stdin. */
export function agyInputMessage(content: string): string {
  return JSON.stringify({ event: "user", message: { content } }) + "\n";
}

/** The model `agy` reports in its `init` event, if any. */
export function agyInitModel(event: any): string | undefined {
  if (event?.event !== "init") return undefined;
  const model = event.init?.model ?? event.model;
  return typeof model === "string" && model ? model : undefined;
}

export type AgyStepUpdate = {
  conversation_id?: string;
  step_index?: number;
  state?: string;
  step_type?: string;
  tool_name?: string;
  tool_info?: Record<string, any>;
  text_delta?: string;
  duration_seconds?: number;
  usage?: Record<string, any>;
  subagent_info?: Record<string, any>;
  [k: string]: any;
};

/** The `step_update` payload of an `agy` event, when this event is one. */
export function agyStepUpdate(event: any): AgyStepUpdate | undefined {
  if (event?.event !== "step_update") return undefined;
  const update = event.step_update;
  return update && typeof update === "object" ? (update as AgyStepUpdate) : undefined;
}

export type AgyResult = { ok: boolean; response: string; error?: string };

/** The terminal `result` of one `agy` turn. Only `status === "SUCCESS"` is a completed turn. */
export function agyResult(event: any): AgyResult | undefined {
  if (event?.event !== "result") return undefined;
  const result = event.result;
  if (!result || typeof result !== "object") return undefined;
  const ok = result.status === "SUCCESS";
  const response = typeof result.response === "string" ? result.response : "";
  if (ok) return { ok: true, response };
  const rawError = typeof result.error === "string" && result.error.trim() ? result.error.trim()
    : typeof result.response === "string" && result.response.trim() ? result.response.trim()
    : `status ${String(result.status ?? "unknown")}`;
  return { ok: false, response, error: rawError };
}

/** Extract the visible reply and turn errors from an `agy` stream-json log. When no `result` event arrived
 *  (killed process, truncated stream), fall back to the concatenated `agent_response` text deltas. */
export function agyMessages(raw: string): string {
  let deltas = "";
  let resultText: string | undefined;
  let sawResult = false;
  let seenError = "";
  const errors: string[] = [];
  for (const line of raw.split("\n")) {
    let event: any;
    try { event = JSON.parse(line); } catch { continue; }
    const step = agyStepUpdate(event);
    if (step) {
      if (step.step_type === "agent_response" && typeof step.text_delta === "string") deltas += step.text_delta;
      continue;
    }
    const result = agyResult(event);
    if (!result) continue;
    sawResult = true;
    if (result.ok) {
      if (result.response) resultText = resultText === undefined ? result.response : `${resultText}\n\n${result.response}`;
    } else if (result.error && result.error !== seenError) {
      seenError = result.error;
      errors.push(`ERROR: ${result.error}`);
    }
  }
  const text = resultText ?? (sawResult ? "" : deltas);
  return [text, ...errors].filter((s) => s !== "").join("\n\n");
}

/** Tool names that may run quietly for a long time (subagents), so the stall watchdog must not stop them. */
export const AGY_SLOW_TOOL = /^(Task|Agent|invoke_subagent|run_workflow|browser_subagent)$/;

/** Deny every tool: for one-shot calls that must only answer with text (router, judge, chat brain). */
export const AGY_DENY_ALL_TOOLS = ["command(*)", "write_file(*)", "read_file(*)", "read_url(*)", "execute_url(*)", "mcp(*)"];
