// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * A wait with a time limit measures elapsed time, so a step of the system
 * clock (an NTP correction, a resumed virtual machine) does not end it early.
 *
 * Run standalone: `node test/layer-0-primitives/wait-budget-clock-step.test.js`
 */

var fs      = require("node:fs");
var http    = require("node:http");
var net     = require("node:net");
var os      = require("node:os");
var path    = require("node:path");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;
var C       = b.constants;

var STEP_MS = C.TIME.minutes(2);

// Start `begin`, then move the clock forward until the promise it returned
// settles. `during` runs while the clock is ahead.
async function _acrossAClockStep(begin, during) {
  var real = Date.now;
  var settled = begin();
  Date.now = function () { return real() + STEP_MS; };
  try {
    await during();
    return await settled;
  } finally { Date.now = real; }
}

function _tmpDir() { return fs.mkdtempSync(path.join(os.tmpdir(), "bjs-clock-step-")); }

async function testFileLock() {
  var dir = _tmpDir();
  try {
    var file = path.join(dir, "shared");
    var release;
    var held = b.atomicFile.lock(file, function () { return new Promise(function (r) { release = r; }); });
    await helpers.waitUntil(function () { return typeof release === "function"; }, { label: "clock step: lock held" });
    var got = await _acrossAClockStep(function () {
      return b.atomicFile.lock(file, async function () { return "acquired"; }, { lockTimeoutMs: 20000, lockPollMs: 5 })
        .catch(function (e) { return e.code; });
    }, async function () {
      await helpers.passiveObserve(100, "clock step: a waiter on a held lock");
      release();
      await held;
    });
    check("atomicFile.lock: a clock step does not time the wait out", got === "acquired", got);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

async function testDaemonStop() {
  var dir = _tmpDir();
  var pidFile = path.join(dir, "daemon.pid");
  var ready = path.join(dir, "ready");
  var leave = path.join(dir, "leave");
  try {
    b.daemon.start({
      pidFile: pidFile, command: process.execPath,
      args: ["-e", "var fs = require('node:fs'); process.on('SIGTERM', function () {});" +
        "setInterval(function () { if (fs.existsSync(" + JSON.stringify(leave) + ")) process.exit(0); }, 10);" +
        "fs.writeFileSync(" + JSON.stringify(ready) + ", '');"],
    });
    await helpers.waitUntil(function () { return fs.existsSync(ready); }, { timeoutMs: 20000, label: "clock step: daemon ready" });
    var stopped = await _acrossAClockStep(function () {
      return b.daemon.stop({ pidFile: pidFile, timeoutMs: 20000, pollMs: 10 });
    }, async function () {
      await helpers.passiveObserve(100, "clock step: a daemon finishing its work");
      fs.writeFileSync(leave, "");
    });
    check("daemon.stop: a clock step does not kill a daemon that is still finishing",
      stopped.stopped === true && stopped.escalated !== true, JSON.stringify(stopped));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

async function testMailServerClose() {
  for (var name of ["mx", "submission"]) {
    var options = { tlsContext: require("node:tls").createSecureContext({}), profile: "permissive" };
    if (name === "mx") options.localDomains = [];
    else options.auth = { mechanisms: ["PLAIN"], verify: async function () { return { ok: false }; } };
    var srv = b.mail.server[name].create(options);
    var info = await srv.listen({ port: 0, address: "127.0.0.1" });
    var client = net.connect({ port: info.port, host: "127.0.0.1", allowHalfOpen: true });
    client.on("error", function () {});
    client.resume();
    var open = srv;
    await helpers.waitUntil(function () { return open.connectionCount() === 1; }, { label: "clock step: " + name + " connected" });
    var closed = false;
    var stillOpen = null;
    await _acrossAClockStep(function () {
      return open.close({ timeoutMs: 20000 }).then(function () { closed = true; });
    }, async function () {
      await helpers.passiveObserve(400, "clock step: " + name + " draining");
      stillOpen = !closed;
      client.destroy();
    });
    check("mail.server." + name + ".close: a clock step does not cut the drain short", stillOpen === true);
  }
}

async function testOrchestratorDrain() {
  var polls = 0;
  var orch = b.agent.orchestrator.create({
    sagaInFlightCount: async function () { polls += 1; return polls < 4 ? 1 : 0; },
  });
  var drained = await _acrossAClockStep(function () { return orch.drain({ timeoutMs: 20000 }); },
    // drain() polls on a timer that does not keep the process running, so this wait does.
    async function () { await helpers.waitUntil(function () { return polls >= 4; }, { label: "clock step: orchestrator drained" }); });
  check("agent.orchestrator.drain: a clock step does not end the wait for work in flight",
    drained.inFlightQuiescent === true && drained.elapsedMs < 20000, JSON.stringify(drained));
}

async function testWebSocketHeartbeat() {
  var heartbeats = { server: 0, client: 0 };
  var closed = [];
  var server = http.createServer();
  server.on("upgrade", function (req, socket, head) {
    var conn = b.websocket.handleUpgrade(req, socket, head,
      { origins: "*", pingIntervalMs: 50, pongTimeoutMs: 20000 });
    var ping = conn.ping;
    conn.ping = function () { heartbeats.server += 1; return ping.apply(conn, arguments); };
    conn.on("error", function () {});
    conn.on("close", function () { closed.push("server"); });
  });
  var port = await b.testing.listenOnRandomPort(server);
  var client = b.wsClient.connect("ws://127.0.0.1:" + port + "/", {
    pingMs: 50, pongMs: 20000, reconnect: false, audit: false, allowInternal: true,
  });
  client.on("error", function (e) { closed.push("client " + e.code); });
  client.on("close", function () { closed.push("client"); });
  try {
    await helpers.waitUntil(function () { return heartbeats.server >= 1; }, { label: "clock step: websocket open" });
    var before = heartbeats.server;
    await _acrossAClockStep(function () { return Promise.resolve(); }, async function () {
      await helpers.waitUntil(function () { return heartbeats.server >= before + 4 || closed.length > 0; },
        { label: "clock step: websocket heartbeats" });
    });
    check("websocket and wsClient: a clock step does not close a live connection", closed.length === 0, closed.join());
  } finally {
    try { client.close(); } catch (_e) { /* already closed */ }
    server.closeAllConnections();
    server.close();
  }
}

async function testBootGates() {
  var release;
  var result = await _acrossAClockStep(function () {
    return b.bootGates.run([{ name: "slow", fn: function () { return new Promise(function (r) { release = r; }); } }],
      { overallTimeoutMs: 20000, exit: function () {} });
  }, async function () {
    await helpers.waitUntil(function () { return typeof release === "function"; }, { label: "clock step: gate running" });
    release();
  });
  check("bootGates.run: a clock step does not exceed the overall limit",
    result.passed.length === 1 && result.totalMs < 20000, JSON.stringify(result));
}

async function testSchedulerWatchdog() {
  var runs = 0;
  var release;
  var sched = b.scheduler.create({ maxJobMs: C.TIME.minutes(1), audit: false });
  try {
    sched.schedule({ name: "clock-step", every: 1000,
      run: function () { runs += 1; return new Promise(function (r) { release = r; }); } });
    sched.start();
    await helpers.waitUntil(function () { return runs === 1; }, { label: "clock step: scheduled job running" });
    await _acrossAClockStep(function () { return Promise.resolve(); },
      async function () { await helpers.passiveObserve(2500, "clock step: a job in flight is not started again"); });
    check("scheduler: a clock step does not start a second run of a job in flight", runs === 1, runs);
    release();
  } finally { await sched.stop(); }
}

async function run() {
  await testWebSocketHeartbeat();
  await testBootGates();
  await testSchedulerWatchdog();
  await testFileLock();
  await testDaemonStop();
  await testMailServerClose();
  await testOrchestratorDrain();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[wait-budget-clock-step] OK — " + helpers.getChecks() + " checks passed"); process.exit(0); },
    function (e) { console.error(e && e.stack || e); process.exit(1); });
}
