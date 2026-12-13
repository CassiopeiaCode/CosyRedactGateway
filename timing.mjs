import { randomUUID } from "node:crypto";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";

const enabled = process.env.REDACT_TIMING_LOG === "1";
const noop = () => {};
let active = 0;
if (enabled) {
  const loop = monitorEventLoopDelay({ resolution: 20 });
  loop.enable();
  setInterval(() => {
    const maxMs = Math.round(loop.max / 1e6);
    loop.reset();
    if (maxMs >= 100) console.log(JSON.stringify({ event: "event_loop_delay", maxMs, active }));
  }, 5000).unref();
}

export function traceRequest(res, controller) {
  res.once("close", () => {
    if (!res.writableFinished) controller.abort();
  });
  if (!enabled) return noop;
  const id = randomUUID();
  const start = performance.now();
  const phases = {};
  const elapsed = () => Math.round(performance.now() - start);
  function mark(name, value) {
    phases[name] ??= elapsed();
    if (name === "readMs") phases.bytes = value;
    if (name === "headersMs") phases.upstreamStatus = value;
  }
  function report(event) {
    console.log(JSON.stringify({ event, id, active, elapsedMs: elapsed(), ...phases }));
  }
  active++;
  const pending = setInterval(() => report("pending"), 30000).unref();
  res.once("close", () => {
    clearInterval(pending);
    active--;
    if (res.headersSent) phases.status = res.statusCode;
    report(res.writableFinished ? "finished" : "cancelled");
  });
  return mark;
}
