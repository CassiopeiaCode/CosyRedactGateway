import { randomUUID } from "node:crypto";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";

const loop = monitorEventLoopDelay({ resolution: 20 });
loop.enable();
let active = 0;
setInterval(() => {
  const maxMs = Math.round(loop.max / 1e6);
  loop.reset();
  if (maxMs >= 100) console.log(JSON.stringify({ event: "event_loop_delay", maxMs, active }));
}, 5000).unref();

export function traceRequest(res, controller) {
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
    if (!res.writableFinished) controller.abort();
    if (res.headersSent) phases.status = res.statusCode;
    report(res.writableFinished ? "finished" : "cancelled");
  });
  return mark;
}
