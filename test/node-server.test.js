import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";

async function listen(server,port=0){server.listen(port,"127.0.0.1");await once(server,"listening");return server.address().port;}
async function close(server){await new Promise(r=>server.close(r));}
async function freePort(){const s=http.createServer();const p=await listen(s);await close(s);return p;}
async function waitFor(url){for(let i=0;i<80;i++){try{const r=await fetch(url);if(r.ok)return;}catch{}await new Promise(r=>setTimeout(r,25));}throw new Error("server did not start");}

test("node-server adapter proxies through a real HTTP socket", async (t)=>{
  let upstreamBody;
  const upstream=http.createServer((req,res)=>{
    let data=""; req.setEncoding("utf8"); req.on("data",c=>data+=c); req.on("end",()=>{
      upstreamBody=JSON.parse(data);
      const token=upstreamBody.input.match(/\{\{Redact:[a-f0-9]{64}\}\}/)[0];
      res.setHeader("content-type","application/json");
      res.end(JSON.stringify({output_text:`echo:${token}`}));
    });
  });
  const upstreamPort=await listen(upstream);
  const proxyPort=await freePort();
  const child=spawn(process.execPath,["node-server.mjs"],{
    cwd:new URL("..",import.meta.url),
    env:{...process.env,HOST:"127.0.0.1",PORT:String(proxyPort),REDACT_BLOCK_PRIVATE_UPSTREAMS:"false"},
    stdio:["ignore","pipe","pipe"]
  });
  t.after(async()=>{child.kill("SIGTERM"); await close(upstream);});
  await waitFor(`http://127.0.0.1:${proxyPort}/healthz`);
  const r=await fetch(`http://127.0.0.1:${proxyPort}/E$http://127.0.0.1:${upstreamPort}/v1/responses`,{
    method:"POST",headers:{"content-type":"application/json","authorization":"Bearer local"},
    body:JSON.stringify({model:"g",input:"mail a@example.com"})
  });
  assert.equal(r.status,200);
  assert(!upstreamBody.input.includes("a@example.com"));
  assert.match(upstreamBody.input,/^Sensitive values are redacted before forwarding/);
  assert.equal((await r.json()).output_text,"echo:a@example.com");
});

for (const logging of [false, true]) for (const streaming of [false, true]) {
  test((logging ? "timing enabled: " : "default: ") + "disconnect cancels upstream " + (streaming ? "during SSE" : "before headers"), {timeout: 8000}, async t => {
    const upstream = http.createServer();
    const port = await listen(upstream);
    const proxy = await freePort();
    const env = {...process.env};
    delete env.REDACT_TIMING_LOG;
    if (logging) env.REDACT_TIMING_LOG = "1";
    const child = spawn(process.execPath, ["node-server.mjs"], {
      cwd: new URL("..", import.meta.url),
      env: {...env, HOST:"127.0.0.1", PORT:String(proxy), REDACT_BLOCK_PRIVATE_UPSTREAMS:"false"}
    });
    let logs = "";
    child.stdout.on("data", chunk => { logs += chunk; });
    const client = new AbortController();
    t.after(() => {
      client.abort();
      child.kill("SIGTERM");
      upstream.close();
      upstream.closeAllConnections();
    });
    const base = "http://127.0.0.1:" + proxy;
    await waitFor(base + "/healthz");
    const incoming = once(upstream, "request");
    const pending = fetch(base + "/E$http://127.0.0.1:" + port + "/v1/responses", {
      method:"POST", headers:{"content-type":"application/json","authorization":"Bearer local"},
      body:JSON.stringify({model:"g", input:"hello", stream:true}), signal:client.signal
    });
    const [req, res] = await incoming;
    req.resume();
    const closed = once(res, "close");
    if (streaming) {
      res.setHeader("content-type", "text/event-stream");
      res.write('data: {"type":"response.created"}\n\n');
      assert.equal((await (await pending).body.getReader().read()).done, false);
    }
    assert.equal(res.destroyed, false);
    client.abort();
    if (!streaming) await assert.rejects(pending, {name:"AbortError"});
    await closed;
    assert.equal(res.writableFinished, false);
    assert.equal(child.exitCode, null);
    if (!logging) {
      await waitFor(base + "/healthz");
      assert.doesNotMatch(logs, /"event"/);
      return;
    }
    for (let i = 0; i < 100 && !logs.includes('"cancelled"'); i++)
      await new Promise(resolve => setTimeout(resolve, 10));
    const row = logs.split("\n").find(line => line.includes('"cancelled"'));
    assert.ok(row);
    const trace = JSON.parse(row);
    assert.ok(trace.bytes > 0 && trace.fetchMs >= trace.redactedMs);
    assert.equal(trace.upstreamStatus, streaming ? 200 : undefined);
    assert.equal(trace.firstRawMs !== undefined, streaming);
    assert.equal(trace.firstWriteMs !== undefined, streaming);
    assert.doesNotMatch(row, /hello|Bearer|127\.0\.0\.1/);
  });
}
