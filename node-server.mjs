import { traceRequest } from "./timing.mjs";
import http from "node:http";
import { Readable } from "node:stream";
import { handleRequest } from "./worker.js";

const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "127.0.0.1";

const server = http.createServer(async (req, res) => {
  const controller = new AbortController();
  const mark = traceRequest(res, controller);
  try {
    const origin = `http://${req.headers.host || `${host}:${port}`}`;
    const body = req.method === "GET" || req.method === "HEAD" ? undefined : Readable.toWeb(req);
    const request = new Request(new URL(req.url, origin), { method:req.method, headers:req.headers, body, signal:controller.signal, duplex:body ? "half" : undefined });
    const response = await handleRequest(request, process.env, { mark });
    if (res.destroyed) return;
    res.writeHead(response.status, Object.fromEntries(response.headers));
    if (!response.body) return res.end();
    for await (const chunk of Readable.fromWeb(response.body)) {
      res.write(chunk);
      mark("firstWriteMs");
    }
    res.end();
  } catch (e) {
    if (res.destroyed) return;
    mark("errorMs");
    res.statusCode = 500; res.end(String(e?.stack || e));
  }
});
server.listen(port, host, () => console.log(`cosy-redact-gateway listening on http://${host}:${port}`));
