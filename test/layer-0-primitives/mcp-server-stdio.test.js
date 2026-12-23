// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.mcp.server serveStdio — newline-delimited JSON over injected streams:
 * framing, split characters, oversized lines, duplicate ids, cancellation,
 * subscriptions, a reader that stops or disconnects, end of input, and a
 * child process whose stdout must hold nothing but protocol messages.
 */

var childProcess = require("node:child_process");
var path         = require("node:path");
var stream       = require("node:stream");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
var CAPS_KEY    = "io.modelcontextprotocol/clientCapabilities";
var SUB_KEY     = "io.modelcontextprotocol/subscriptionId";

function codeOf(fn) {
  try { fn(); return null; }
  catch (e) { return (e && e.code) || String(e); }
}

function text(value) { return { content: [{ type: "text", text: value }] }; }

function line(id, method, params) {
  var m = {};
  m[VERSION_KEY] = "2026-07-28";
  m[CAPS_KEY] = {};
  return JSON.stringify({ jsonrpc: "2.0", id: id, method: method, params: Object.assign({ _meta: m }, params || {}) }) + "\n";
}

function start(extra, stdio) {
  var state = { aborted: 0, started: 0, release: null };
  function tool(name, handler) {
    return { name: name, description: "Test.", inputSchema: { type: "object" }, handler: handler };
  }
  var server = b.mcp.server.create(Object.assign({ name: "s", version: "1", audit: false,
    tools: [
      tool("echo", function (args) { return text(String(args.s)); }),
      tool("claims", function (args, ctx) { return text(JSON.stringify(ctx.claims)); }),
      tool("wait", function (args, ctx) {
        state.started += 1;
        ctx.signal.addEventListener("abort", function () { state.aborted += 1; });
        return new Promise(function (resolve) { state.release = resolve; });
      }),
    ],
    resources: [{ uri: "docs://a", name: "a", read: function () { return "a"; } }],
  }, extra || {}));
  var stdin = new stream.PassThrough();
  var stdout = new stream.PassThrough();
  var raw = "";
  if (!stdio || !stdio.stalled) stdout.on("data", function (d) { raw += d.toString("utf8"); });
  var session = server.serveStdio(Object.assign({ stdin: stdin, stdout: stdout }, (stdio && stdio.opts) || {}));
  return {
    server: server, stdin: stdin, stdout: stdout, session: session, state: state,
    messages: function () { return raw.split("\n").filter(Boolean).map(function (l) { return JSON.parse(l); }); },
    count: function (n, label) {
      var self = this;
      return helpers.waitUntil(function () { return self.messages().length >= n; }, { timeoutMs: 5000, label: "mcp stdio: " + label });
    },
  };
}

async function testFraming() {
  var t = start({ limits: { requestBytes: 1024 } }, { opts: { claims: { sub: "local" } } });
  var bytes = Buffer.from(line("a", "tools/call", { name: "echo", arguments: { s: "caf\u00e9 \ud83d\ude00" } }), "utf8");
  for (var i = 0; i < bytes.length; i += 1) t.stdin.write(bytes.subarray(i, i + 1));
  await t.count(1, "byte-at-a-time message");
  check("stdio: a character split across reads is decoded whole", t.messages()[0].result.content[0].text === "caf\u00e9 \ud83d\ude00");
  t.stdin.write(line(1, "server/discover").replace("\n", "\r\n") + "\n  \n" + line(2, "tools/call", { name: "claims" }));
  await t.count(3, "two messages in one read");
  check("stdio: CRLF and blank lines are accepted", t.messages()[1].id === 1 && t.messages()[2].id === 2);
  check("stdio: claims reach the handler", t.messages()[2].result.content[0].text === "{\"sub\":\"local\"}");
  t.stdin.write("x".repeat(3000));
  t.stdin.write("x".repeat(3000) + "\n" + line(3, "server/discover"));
  await t.count(5, "message after an oversized line");
  check("stdio: an oversized line is -32600 once and the next line is served",
    t.messages()[3].error.code === -32600 && t.messages()[3].error.data.limit === 1024 && t.messages()[4].id === 3);
  t.stdin.write(Buffer.from([0x22, 0xff, 0x22, 0x0a]));
  t.stdin.write("{nope\n[]\n");
  t.stdin.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/other\"}\n" + line(4, "nope"));
  await t.count(9, "malformed lines");
  check("stdio: malformed lines answer their codes; responses and notifications answer nothing",
    t.messages().slice(5).map(function (m) { return m.error.code; }).join() === "-32700,-32700,-32600,-32601");
  t.stdin.end();
  check("stdio: end of input closes with eof", (await t.session.closed).reason === "eof");
}

// A data listener does not restart a stream that was paused by hand.
async function testPausedInput() {
  var input = new stream.PassThrough();
  input.pause();
  input.write(line(1, "server/discover"));
  var t = start({}, { opts: { stdin: input } });
  await t.count(1, "a request that waited in a paused stream");
  check("stdio: a paused input stream is read", t.messages()[0].id === 1);
  input.end();
  check("stdio: the end of a paused input stream is seen", (await t.session.closed).reason === "eof");
}

async function testIdsAndCancel() {
  var t = start({ limits: { handlerTimeoutMs: 5000 } });
  t.stdin.write(line(1, "tools/call", { name: "wait" }));
  await helpers.waitUntil(function () { return t.state.started === 1; }, { timeoutMs: 5000, label: "mcp stdio: wait started" });
  t.stdin.write(line(1, "server/discover") + line("1", "server/discover"));
  await t.count(2, "duplicate and distinct ids");
  check("stdio: a duplicate in-flight id is -32600 without that id",
    t.messages()[0].error.code === -32600 && !("id" in t.messages()[0]) && t.messages()[0].error.data.requestId === 1);
  check("stdio: the string \"1\" is a different id from the integer 1", t.messages()[1].id === "1" && !!t.messages()[1].result);
  t.stdin.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\"}\n" +
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":99}}\n" +
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n");
  await helpers.waitUntil(function () { return t.state.aborted === 1; }, { timeoutMs: 5000, label: "mcp stdio: cancel" });
  t.stdin.write(line(1, "server/discover"));
  await t.count(3, "id reused after cancel");
  check("stdio: a canceled request is not answered and its id is free again", t.messages().length === 3 && !!t.messages()[2].result);
  t.stdin.write(line(5, "tools/call", { name: "wait" }));
  await helpers.waitUntil(function () { return t.state.started === 2; }, { timeoutMs: 5000, label: "mcp stdio: second wait" });
  t.stdin.end();
  await helpers.passiveObserve(50, "mcp stdio: end of input waits for a running call");
  t.state.release(text("late"));
  check("stdio: end of input lets a running call finish", (await t.session.closed).reason === "eof" && t.messages()[3].result.content[0].text === "late");
}

async function testLegacyAndSubscriptions() {
  var t = start();
  t.stdin.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n");
  await t.count(1, "legacy request before initialize");
  check("stdio: a legacy request before initialize is -32602", t.messages()[0].error.code === -32602);
  t.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "c", version: "1" } } }) + "\n" +
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n");
  await t.count(3, "legacy session");
  check("stdio: after initialize requests need no _meta",
    t.messages()[1].result.capabilities.tools.listChanged === true && t.messages()[2].result.tools.length === 3);
  t.stdin.write(line(4, "subscriptions/listen", { notifications: { resourceSubscriptions: ["docs://a"] } }));
  await t.count(4, "acknowledged");
  t.server.notifyResourceUpdated("docs://a");
  t.server.notifyToolsChanged();
  await t.count(6, "notifications");
  check("stdio: subscription and legacy notifications arrive",
    t.messages()[4].params.uri === "docs://a" && t.messages()[4].params._meta[SUB_KEY] === 4 &&
    t.messages()[5].method === "notifications/tools/list_changed");
  await t.server.close();
  var tail = t.messages().slice(6);
  check("stdio: close sends the subscription result and then its cancellation",
    tail.length === 2 && tail[0].id === 4 && !!tail[0].result && tail[1].method === "notifications/cancelled" && tail[1].params.requestId === 4);
  check("stdio: close reports closed", (await t.session.closed).reason === "closed");
  check("stdio: a closed server cannot serve again",
    codeOf(function () { t.server.serveStdio({ stdin: new stream.PassThrough(), stdout: new stream.PassThrough() }); }) === "mcp/bad-opts");

  var open = start();
  open.stdin.write(line(1, "subscriptions/listen", { notifications: { toolsListChanged: true } }));
  await open.count(1, "acknowledged before end of input");
  open.stdin.end();
  check("stdio: an open subscription does not hold the process after end of input", (await open.session.closed).reason === "eof");
}

async function testBadPeers() {
  var gone = start();
  gone.stdout.destroy(new Error("EPIPE"));
  check("stdio: a reader that disconnects ends the session", (await gone.session.closed).reason === "output-error");

  // The write that carries the reply is still pending when the input ends, and
  // then fails: the client never received it.
  var failWrite = null;
  var failing = new stream.Writable({ write: function (chunk, encoding, done) { failWrite = done; } });
  var input = new stream.PassThrough();
  var session = b.mcp.server.create({ name: "s", version: "1", audit: false }).serveStdio({ stdin: input, stdout: failing });
  input.end(line(1, "server/discover"));
  await helpers.waitUntil(function () { return failWrite !== null && input.readableEnded; },
    { timeoutMs: 5000, label: "mcp stdio: reply pending at end of input" });
  await helpers.passiveObserve(20, "mcp stdio: the final flush is queued");
  failWrite(new Error("EPIPE"));
  check("stdio: a reply that fails to be written after the input ended is an output error",
    (await session.closed).reason === "output-error");

  var broken = start();
  broken.stdin.destroy(new Error("EIO"));
  check("stdio: an input error ends the session", (await broken.session.closed).reason === "input-error");

  var stalled = start({ limits: { stallTimeoutMs: 100 } }, { stalled: true });
  stalled.stdin.write(line(1, "tools/call", { name: "wait" }));
  await helpers.waitUntil(function () { return stalled.state.started === 1; }, { timeoutMs: 5000, label: "mcp stdio: stalled wait started" });
  var big = "y".repeat(50000);
  stalled.stdin.write(line(2, "tools/call", { name: "echo", arguments: { s: big } }));
  for (var i = 3; i < 200; i += 1) stalled.stdin.write(line(i, "tools/call", { name: "echo", arguments: { s: big } }));
  check("stdio: a reader that stops reading ends the session", (await stalled.session.closed).reason === "output-stalled");
  check("stdio: input stops while the output is blocked", stalled.stdout.writableLength + stalled.stdout.readableLength < 20 * big.length);
  check("stdio: ending the session aborts running calls", stalled.state.aborted === 1);

  var slow = start({ limits: { stallTimeoutMs: 5000 } }, { stalled: true });
  slow.stdin.write(line(1, "tools/call", { name: "echo", arguments: { s: big } }) + line(2, "tools/call", { name: "echo", arguments: { s: big } }));
  slow.stdin.end();
  await helpers.passiveObserve(50, "mcp stdio: output blocked");
  var got = "";
  slow.stdout.on("data", function (d) { got += d; });
  check("stdio: a slow reader receives everything", (await slow.session.closed).reason === "eof" && got.split("\n").filter(Boolean).length === 2);

  // The stall timer and each write's completion are driven by hand.
  var STALL_MS = 54321;
  var realSetTimeout = global.setTimeout;
  var refreshed = 0;
  var expire = null;
  var writes = [];
  global.setTimeout = function (fn, ms) {
    if (ms !== STALL_MS) return realSetTimeout.apply(global, arguments);
    expire = fn;
    return { refresh: function () { refreshed += 1; }, unref: function () {} };
  };
  try {
    var held = new stream.Writable({ highWaterMark: 1, write: function (_c, _e, done) { writes.push(done); } });
    var steady = b.mcp.server.create({ name: "s", version: "1", audit: false, limits: { stallTimeoutMs: STALL_MS } });
    var steadyIn = new stream.PassThrough();
    var steadySession = steady.serveStdio({ stdin: steadyIn, stdout: held });
    steadyIn.write(line(1, "server/discover") + line(2, "server/discover"));
    await helpers.waitUntil(function () { return writes.length === 1 && held.writableLength > 0 && expire !== null; },
      { timeoutMs: 5000, label: "mcp stdio: output blocked by a held write" });
    check("stdio: the time limit is not extended while no write completes", refreshed === 0, refreshed);
    held.write("other output");
    writes[0]();
    await helpers.waitUntil(function () { return writes.length === 2; }, { timeoutMs: 5000, label: "mcp stdio: next write started" });
    check("stdio: a completed write restarts the time limit", refreshed === 1 && held.writableNeedDrain === true, refreshed);
    expire();
    check("stdio: the session ends when no further write completes", (await steadySession.closed).reason === "output-stalled");
  } finally { global.setTimeout = realSetTimeout; }

  var ended = new stream.PassThrough();
  ended.end();
  ended.resume();
  await helpers.waitUntil(function () { return ended.readableEnded; }, { timeoutMs: 5000, label: "mcp stdio: input already ended" });
  var s = b.mcp.server.create({ name: "s", version: "1", audit: false });
  var out = new stream.PassThrough();
  out.resume();
  check("stdio: an input that already ended closes at once", (await s.serveStdio({ stdin: ended, stdout: out }).closed).reason === "eof");
  check("stdio: an unknown option is refused", codeOf(function () { s.serveStdio({ input: ended }); }) === "mcp/bad-opts");
  check("stdio: a stdin that is not a stream is refused", codeOf(function () { s.serveStdio({ stdin: {} }); }) === "mcp/bad-opts");
}

async function testChildProcess() {
  var root = path.resolve(__dirname, "..", "..");
  var script =
    "var mcp = require(process.argv[1]);" +
    "mcp.server.create({ name: 'child', version: '1', tools: [{ name: 'boom', description: 'Throws.'," +
    " inputSchema: { type: 'object' }, handler: function () { throw new Error('x'); } }] }).serveStdio();";
  var child = childProcess.spawn(process.execPath, ["-e", script, path.join(root, "lib", "mcp.js")],
    { cwd: root, stdio: ["pipe", "pipe", "pipe"] });
  var out = "";
  var exit = null;
  child.stdout.on("data", function (d) { out += d; });
  child.stderr.resume();
  child.on("close", function (code) { exit = code; });
  child.stdin.end(line(1, "server/discover") + line(2, "tools/call", { name: "boom" }));
  await helpers.waitUntil(function () { return exit !== null; }, { timeoutMs: 60000, label: "mcp stdio: child exits at end of input" });
  var parsed = out.split("\n").filter(Boolean).map(function (l) {
    try { return JSON.parse(l); } catch (_e) { return { stray: l }; }
  });
  check("stdio: with audit on, a child writes only protocol messages and exits 0",
    exit === 0 && parsed.length === 2 && parsed.every(function (m) { return m.jsonrpc === "2.0"; }), out.slice(0, 200));
}

async function testScopes() {
  var ran = 0;
  function scoped() {
    return {
      tools: [{ name: "t", description: "Test.", scopes: ["d:read"], inputSchema: { type: "object" },
        handler: function () { ran += 1; return text("ran"); } }],
      resources: [{ uri: "docs://s", name: "s", scopes: ["d:read"], read: function () { ran += 1; return "s"; } }],
      prompts: [{ name: "p", scopes: ["d:read"], get: function () {
        ran += 1;
        return { messages: [{ role: "user", content: { type: "text", text: "p" } }] };
      } }],
    };
  }
  var calls = line(1, "tools/call", { name: "t" }) + line(2, "resources/read", { uri: "docs://s" }) + line(3, "prompts/get", { name: "p" });
  for (var claims of [undefined, { sub: "u" }, { scope: "d:readx" }]) {
    var denied = start(scoped(), { opts: { claims: claims } });
    denied.stdin.write(calls);
    await denied.count(3, "scope refusals");
    check("stdio: claims " + JSON.stringify(claims) + " do not grant the scope", ran === 0 && denied.messages().every(function (m) {
      return m.error && m.error.data.requiredScopes.join() === "d:read";
    }), JSON.stringify(denied.messages()));
    denied.stdin.end();
    await denied.session.closed;
  }
  var granted = start(scoped(), { opts: { claims: { scope: "x d:read" } } });
  granted.stdin.write(calls);
  await granted.count(3, "scoped calls");
  check("stdio: claims with the scope are served", ran === 3 && granted.messages().every(function (m) { return !!m.result; }));
  granted.stdin.end();
  await granted.session.closed;
}

async function testCancelStopsOutput() {
  var held = {};
  var t = start({ tools: [{ name: "steps", description: "Test.", inputSchema: { type: "object" }, handler: function (args, ctx) {
    held.report = ctx.reportProgress;
    held.reason = null;
    ctx.signal.addEventListener("abort", function () { held.reason = "aborted"; });
    return new Promise(function (resolve, reject) { held.reject = reject; });
  } }] });
  var message = JSON.parse(line(1, "tools/call", { name: "steps" }));
  message.params._meta.progressToken = "p";
  t.stdin.write(JSON.stringify(message) + "\n");
  await helpers.waitUntil(function () { return !!held.report; }, { timeoutMs: 5000, label: "mcp stdio: steps started" });
  check("stdio: progress is sent while the call runs", held.report(1) === true);
  t.stdin.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"1\"}}\n");
  t.stdin.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n");
  await helpers.waitUntil(function () { return held.reason === "aborted"; }, { timeoutMs: 5000, label: "mcp stdio: steps canceled" });
  check("stdio: progress is not sent after the cancellation", held.report(2) === false);
  held.reject(undefined);
  t.stdin.write(line(2, "server/discover"));
  await t.count(2, "request after a cancellation");
  check("stdio: a call that fails after its cancellation is not answered",
    t.messages().length === 2 && t.messages()[0].method === "notifications/progress" && t.messages()[1].id === 2, JSON.stringify(t.messages()));
  t.stdin.end();
  check("stdio: a canceled call does not hold the session open", (await t.session.closed).reason === "eof");
}

async function testBackpressure() {
  var sent = { accepted: 0, refused: 0 };
  var filler = "z".repeat(1000);
  var t = start({ limits: { stallTimeoutMs: 5000 }, tools: [{ name: "flood", description: "Test.", inputSchema: { type: "object" },
    handler: function (args, ctx) {
      for (var i = 1; i <= 2000; i += 1) sent[ctx.reportProgress(i, 2000, filler) ? "accepted" : "refused"] += 1;
      return text("done");
    } }] }, { stalled: true });
  var message = JSON.parse(line(1, "tools/call", { name: "flood" }));
  message.params._meta.progressToken = 1;
  t.stdin.write(JSON.stringify(message) + "\n" + line(2, "server/discover"));
  await helpers.waitUntil(function () { return sent.accepted + sent.refused === 2000; }, { timeoutMs: 5000, label: "mcp stdio: flood ran" });
  check("stdio: progress is dropped while the output is blocked", sent.accepted > 0 && sent.accepted * 1000 < 4 * t.stdout.writableHighWaterMark, JSON.stringify(sent));
  var got = "";
  t.stdout.on("data", function (d) { got += d; });
  function lines() { return got.split("\n").filter(Boolean).map(function (l) { return JSON.parse(l); }); }
  await helpers.waitUntil(function () { return lines().length === sent.accepted + 2; }, { timeoutMs: 5000, label: "mcp stdio: output drained" });
  var ids = lines().slice(sent.accepted).map(function (m) { return m.id; }).sort().join();
  check("stdio: results are kept and reading resumes after the output drains", ids === "1,2", ids);
  t.stdin.end();
  check("stdio: a session that was blocked ends normally", (await t.session.closed).reason === "eof");
}

// Sessions that reuse a pair of streams leave no listener behind per session,
// and an error on a stream after its session ended is not an uncaught one.
async function testReusedStreams() {
  var server = b.mcp.server.create({ name: "s", version: "1", audit: false,
    resources: [{ uri: "docs://a", name: "a", read: function () { return "a"; } }] });
  var stdin = new stream.PassThrough();
  var stdout = new stream.PassThrough();
  stdout.resume();
  function counts() {
    return [stdin, stdout].map(function (s) {
      return s.eventNames().map(function (n) { return String(n) + s.listenerCount(n); }).sort().join();
    }).join(" | ");
  }
  await server.serveStdio({ stdin: stdin, stdout: stdout }).close();
  var first = counts();
  for (var i = 0; i < 12; i += 1) await server.serveStdio({ stdin: stdin, stdout: stdout }).close();
  check("stdio: reused streams do not gather listeners", counts() === first, first + " -> " + counts());
  stdin.emit("error", new Error("late"));
  stdout.emit("error", new Error("late"));
  check("stdio: a stream error after the session ended is absorbed", true);
}

// Closing a session finishes the calls it accepted and reads nothing more.
async function testNoNewRequestsWhileClosing() {
  var closers = {
    "session.close()": function (t) { return t.session.close(); },
    "server.close()":  function (t) { t.server.close(); return t.session.closed; },
  };
  for (var name of Object.keys(closers)) {
    var t = start();
    t.stdin.write(line(1, "tools/call", { name: "wait" }));
    await helpers.waitUntil(function () { return t.state.started === 1; }, { timeoutMs: 5000, label: "mcp stdio: call started" });
    var closed = closers[name](t);
    t.stdin.write(line(2, "tools/list"));
    t.stdin.write(line(3, "tools/call", { name: "echo", arguments: { s: "late" } }));
    await helpers.passiveObserve(50, "mcp stdio: a late request gets no reply");
    t.state.release(text("finished"));
    var outcome = await closed;
    var ids = t.messages().map(function (m) { return m.id; });
    check("stdio: " + name + " answers no request that arrives later", ids.join() === "1", ids.join());
    check("stdio: " + name + " ends the session normally",
      outcome.reason === "eof" || outcome.reason === "closed", outcome.reason);
    if (name === "session.close()") {
      check("stdio: an accepted call finishes while the session closes",
        t.messages()[0].result.content[0].text === "finished");
    }
  }
}

async function run() {
  await testNoNewRequestsWhileClosing();
  await testReusedStreams();
  await testScopes();
  await testCancelStopsOutput();
  await testBackpressure();
  await testFraming();
  await testPausedInput();
  await testIdsAndCancel();
  await testLegacyAndSubscriptions();
  await testBadPeers();
  await testChildProcess();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () {
    console.log("OK — mcp-server-stdio " + helpers.getChecks() + " checks passed");
  }).catch(function (e) {
    console.error(helpers.formatErr(e));
    process.exit(1);
  });
}
