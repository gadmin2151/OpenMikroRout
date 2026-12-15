import test from "node:test";
import assert from "node:assert/strict";
import { requestSignal } from "../../app/static/request-signal.js";

test("regular API requests respect both the view cancellation and a deadline", (t) => {
  const view = new globalThis.AbortController();
  const deadline = new globalThis.AbortController();
  const timeout = t.mock.method(
    globalThis.AbortSignal,
    "timeout",
    () => deadline.signal,
  );
  const slow = requestSignal("applications/catalog", "json", view.signal);
  const cancelled = requestSignal("state", "json", view.signal);
  const independent = requestSignal("apply", "json");
  requestSignal("updates/check", "json");
  assert.deepEqual(
    timeout.mock.calls.map((call) => call.arguments[0]),
    [20000, 20000, 45000, 45000],
  );
  view.abort();
  assert.equal(cancelled.aborted, true);
  assert.equal(independent.aborted, false);
  const other = requestSignal(
    "status",
    "json",
    new globalThis.AbortController().signal,
  );
  deadline.abort();
  assert.ok(slow.aborted && other.aborted && independent.aborted);
});

test("operator-controlled diagnostics keep streaming until cancelled", () => {
  const view = new globalThis.AbortController();
  assert.equal(requestSignal("tools", "stream", view.signal), view.signal);
});
