// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * app-shutdown — graceful-shutdown orchestrator.
 *
 * Run standalone: `node test/layer-0-primitives/app-shutdown.test.js`
 * Or via smoke:   `node test/smoke.js`
 */

var helpers = require("../helpers");
var b         = helpers.b;
var check     = helpers.check;
var _bodyRes  = helpers._bodyRes;
var _mockReq  = helpers._mockReq;

function testAppShutdownSurface() {
  check("b.appShutdown namespace present",     typeof b.appShutdown === "object");
  check("b.appShutdown.create is a function",  typeof b.appShutdown.create === "function");
  check("b.appShutdown.standardPhases is fn",  typeof b.appShutdown.standardPhases === "function");
  check("AppShutdownError is a class",         typeof b.appShutdown.AppShutdownError === "function");
  check("DEFAULT_GRACE_MS exposed",            typeof b.appShutdown.DEFAULT_GRACE_MS === "number");
}

async function testAppShutdownEmpty() {
  var o = b.appShutdown.create({ phases: [] });
  var r = await o.shutdown();
  check("empty: ok=true",                       r.ok === true);
  check("empty: no phases",                     r.phases.length === 0);
  check("empty: draining=true after",           r.draining === true);
  check("empty: idempotent — same Promise",     (await o.shutdown()).totalMs >= 0);
  o._resetForTest();
}

async function testAppShutdownPhasesRunInOrder() {
  var order = [];
  var o = b.appShutdown.create({
    phases: [
      { name: "first",  run: function () { order.push("first"); } },
      { name: "second", run: async function () { await Promise.resolve(); order.push("second"); } },
      { name: "third",  run: function () { order.push("third"); } },
    ],
  });
  var r = await o.shutdown();
  check("phases: ran in array order",           order.join(",") === "first,second,third");
  check("phases: 3 results",                    r.phases.length === 3);
  check("phases: all ok",                       r.phases.every(function (p) { return p.ok; }));
  check("phases: each has ms",                  r.phases.every(function (p) { return typeof p.ms === "number"; }));
  o._resetForTest();
}

async function testAppShutdownPhaseFailureContinues() {
  var ran = [];
  var o = b.appShutdown.create({
    phases: [
      { name: "first",  run: function () { ran.push("first"); throw new Error("boom"); } },
      { name: "second", run: function () { ran.push("second"); } },
      { name: "third",  run: function () { ran.push("third"); } },
    ],
  });
  var r = await o.shutdown();
  check("phase failure: subsequent phases still ran",  ran.length === 3);
  check("phase failure: first marked ok=false",        r.phases[0].ok === false);
  check("phase failure: error message captured",       r.phases[0].error.indexOf("boom") !== -1);
  check("phase failure: aggregate ok=false",           r.ok === false);
  check("phase failure: later phases ok=true",         r.phases[1].ok && r.phases[2].ok);
  o._resetForTest();
}

async function testAppShutdownPhaseTimeout() {
  var o = b.appShutdown.create({
    graceMs: 200,
    phases: [
      { name: "fast",  run: function () { return Promise.resolve(); } },
      { name: "slow",  run: function () { return new Promise(function () {}); }, timeoutMs: 50 },
    ],
  });
  var t0 = Date.now();
  var r = await o.shutdown();
  var elapsed = Date.now() - t0;
  check("timeout: completed under graceMs",     elapsed < 500);
  check("timeout: slow phase marked ok=false",  r.phases[1].ok === false);
  check("timeout: error mentions timeout",      /time(d out|out)/i.test(r.phases[1].error));
  check("timeout: fast phase still ok",         r.phases[0].ok === true);
  o._resetForTest();
}

async function testAppShutdownIdempotent() {
  var calls = 0;
  var o = b.appShutdown.create({
    phases: [{ name: "single", run: function () { calls++; } }],
  });
  var p1 = o.shutdown();
  var p2 = o.shutdown();
  check("idempotent: same Promise returned",   p1 === p2);
  await p1;
  await o.shutdown();   // third call after resolution
  check("idempotent: phase only ran once",     calls === 1);
  o._resetForTest();
}

async function testAppShutdownDrainingFlag() {
  var o = b.appShutdown.create({
    phases: [{ name: "x", run: function () {
      return helpers.passiveObserve(30, "shutdown: phase x slow-work simulator");
    } }],
  });
  check("draining: false before shutdown",      o.draining() === false);
  var p = o.shutdown();
  check("draining: true immediately after shutdown() called", o.draining() === true);
  await p;
  check("draining: stays true after complete",  o.draining() === true);
  o._resetForTest();
}

async function testAppShutdownMiddleware503DuringDrain() {
  var o = b.appShutdown.create({
    phases: [{ name: "x", run: function () {
      return helpers.passiveObserve(100, "shutdown: phase x slow-work for 503 window");
    } }],
  });
  var mw = o.middleware();
  var req1 = _mockReq();
  var res1 = _bodyRes();
  var passed = false;
  // res1.end emits "finish" synchronously inside next(); register a
  // listener BEFORE invoking the middleware so the wait below resolves.
  var firstFinishP = new Promise(function (r) { res1.on("finish", r); });
  mw(req1, res1, function () { passed = true; res1.writeHead(200); res1.end(); });
  await firstFinishP;
  check("middleware: pre-drain pass-through",   passed === true);

  var sp = o.shutdown();
  var req2 = _mockReq();
  var res2 = _bodyRes();
  var nextCalled = false;
  mw(req2, res2, function () { nextCalled = true; });
  check("middleware: draining → 503",           res2._endedStatus === 503);
  check("middleware: draining → next() not called", nextCalled === false);
  await sp;
  o._resetForTest();
}

async function testAppShutdownInFlightTracking() {
  var o = b.appShutdown.create({ phases: [] });
  var mw = o.middleware();
  var resolveReq;
  var req = _mockReq();
  var res = _bodyRes();
  mw(req, res, function () {
    check("inFlight: counted while in flight", o.inFlight() === 1);
    resolveReq = function () { res.end(); };
  });
  var req2 = _mockReq();
  var res2 = _bodyRes();
  mw(req2, res2, function () {});
  check("inFlight: counted across multiple requests", o.inFlight() === 2);
  resolveReq();
  res2.end();
  await new Promise(function (r) { setImmediate(r); });
  check("inFlight: decremented after res.end",  o.inFlight() === 0);
  var open = _bodyRes();
  mw(_mockReq(), open, function () {});
  res2.end();
  check("inFlight: a second end() on one response does not release another request", o.inFlight() === 1, o.inFlight());
  open.end();
  check("inFlight: zero once every response has ended", o.inFlight() === 0, o.inFlight());
  o._resetForTest();
}

async function testAppShutdownDrainPhaseWaitsForInFlight() {
  var o = b.appShutdown.create({
    graceMs: 1000,
    phases: [],
  });
  o.addPhase({
    name: "drain-in-flight",
    run:  o.waitInFlight,
    timeoutMs: 500,
  });
  var mw = o.middleware();
  var req = _mockReq();
  var res = _bodyRes();
  mw(req, res, function () {});
  setTimeout(function () { res.end(); }, 80);
  var t0 = Date.now();
  var result = await o.shutdown();
  var elapsed = Date.now() - t0;
  check("drain-in-flight: waited for in-flight to finish", elapsed >= 70 && elapsed < 500);
  check("drain-in-flight: phase ok",                       result.phases[0].ok === true);
  o._resetForTest();
}

async function testAppShutdownDrainTimeoutWhenInFlightStuck() {
  var o = b.appShutdown.create({
    graceMs: 200,
    phases: [],
  });
  o.addPhase({
    name: "drain-in-flight",
    run:  o.waitInFlight,
    timeoutMs: 80,
  });
  var mw = o.middleware();
  var req = _mockReq();
  var res = _bodyRes();
  mw(req, res, function () {});
  var result = await o.shutdown();
  check("drain timeout: phase ok=false on stuck in-flight",   result.phases[0].ok === false);
  check("drain timeout: error mentions timeout",              /time(d out|out)/i.test(result.phases[0].error));
  o._resetForTest();
}

async function testAppShutdownAddPhaseRejectsAfterStart() {
  var o = b.appShutdown.create({ phases: [{ name: "x", run: function () {} }] });
  o.shutdown();
  var threw = null;
  try { o.addPhase({ name: "late", run: function () {} }); } catch (e) { threw = e; }
  check("addPhase: rejected after shutdown started",
        threw && threw.code === "app-shutdown/already-started");
  o._resetForTest();
}

async function testAppShutdownStandardPhasesBuilder() {
  var stops = [];
  var components = {
    health:     { markShuttingDown: function () { stops.push("health"); } },
    scheduler:  { stop: function () { stops.push("scheduler"); } },
    jobs:       { shutdown: function () { stops.push("jobs"); return Promise.resolve(); } },
    router:     { closeWebSockets: function () { stops.push("websockets"); return Promise.resolve(); } },
    server:     { close: function (cb) { stops.push("server"); cb(); } },
    cluster:    { shutdown: function () { stops.push("cluster"); return Promise.resolve(); } },
    db:         { close: function () { stops.push("db"); } },
    externalDb: { shutdown: function () { stops.push("externalDb"); return Promise.resolve(); } },
  };
  var phases = b.appShutdown.standardPhases(components);
  var names = phases.map(function (p) { return p.name; });
  check("standardPhases: mark-draining first",   names[0] === "mark-draining");
  check("standardPhases: scheduler before jobs", names.indexOf("scheduler") < names.indexOf("jobs"));
  check("standardPhases: jobs before websockets", names.indexOf("jobs") < names.indexOf("websockets"));
  check("standardPhases: websockets before http-server",
        names.indexOf("websockets") < names.indexOf("http-server"));
  check("standardPhases: cluster after http-server",
        names.indexOf("cluster") > names.indexOf("http-server"));
  check("standardPhases: db before external-db",
        names.indexOf("db") < names.indexOf("external-db"));

  var o = b.appShutdown.create({ phases: phases });
  await o.shutdown();
  check("standardPhases: execution mirrors declaration order",
        stops.join(",") === "health,scheduler,jobs,websockets,server,cluster,db,externalDb");
  o._resetForTest();

  // server.close() stops accepting and then waits for the connections that are
  // already open, so an idle keep-alive peer held the phase to its timeout and
  // was left to reset rather than being closed.
  var idleClosed = 0;
  var closeCb = null;
  var keepAliveServer = {
    close:                 function (cb) { closeCb = cb; },
    closeIdleConnections:  function () { idleClosed += 1; if (closeCb) closeCb(); },
  };
  var kaPhases = b.appShutdown.standardPhases({ server: keepAliveServer });
  var kaO = b.appShutdown.create({ phases: kaPhases });
  await kaO.shutdown();
  check("standardPhases: the http-server phase closes idle connections",
        idleClosed === 1, "calls=" + idleClosed);
  kaO._resetForTest();

  // A server predating closeIdleConnections still shuts down through close().
  var oldClosed = 0;
  var oldPhases = b.appShutdown.standardPhases({
    server: { close: function (cb) { oldClosed += 1; cb(); } },
  });
  var oldO = b.appShutdown.create({ phases: oldPhases });
  await oldO.shutdown();
  check("standardPhases: a server without closeIdleConnections still closes",
        oldClosed === 1, "calls=" + oldClosed);
  oldO._resetForTest();
}

async function testAppShutdownStandardPhasesOmitsAbsentComponents() {
  var phases = b.appShutdown.standardPhases({
    db:      { close: function () {} },
    cluster: { shutdown: function () { return Promise.resolve(); } },
  });
  var names = phases.map(function (p) { return p.name; });
  check("standardPhases: only present components included",
        names.length === 2 && names.indexOf("cluster") !== -1 && names.indexOf("db") !== -1);
}

async function testAppShutdownSignalHandlersInstall() {
  var o = b.appShutdown.create({
    phases: [{ name: "x", run: function () {} }],
    installSignalHandlers: true,
  });
  var sigtermListeners = process.listeners("SIGTERM");
  var sigintListeners = process.listeners("SIGINT");
  check("signals: SIGTERM handler installed", sigtermListeners.length > 0);
  check("signals: SIGINT handler installed",  sigintListeners.length > 0);
  o.uninstallSignals();
  check("signals: SIGTERM handler removed",   process.listeners("SIGTERM").length < sigtermListeners.length);
  o._resetForTest();
}

// onUncaught is where an operator wires crash reporting, and a rejection can
// carry any value. The handler asked `reason instanceof Error`, false for an
// error built in another realm, so the hook received `new Error(String(reason))`
// instead: the same message, but a stack pointing at app-shutdown rather than at
// the throw site. Run in a child process because the handler shuts the process
// down and sets process.exitCode, which would take the runner with it.
async function testUncaughtHookGetsTheOriginalError() {
  var cp = require("node:child_process");
  var nodePath = require("node:path");
  var repoRoot = nodePath.resolve(__dirname, "..", "..");
  var script =
    "var vm = require('node:vm');" +
    "var appShutdown = require(" +
      JSON.stringify(nodePath.join(repoRoot, "lib", "app-shutdown.js")) + ");" +
    "var far = vm.runInContext(\"new Error('from another realm')\", vm.createContext({}));" +
    "var got = [];" +
    "appShutdown.create({ phases: [], installSignalHandlers: true," +
    "  onUncaught: function (err) { got.push(err); } });" +
    "process.emit('unhandledRejection', far);" +
    "process.emit('unhandledRejection', 'just a string');" +
    "process.emit('unhandledRejection', Object.create(Error.prototype));" +
    "var start = Date.now();" +
    "(function wait() {" +
    "  if (got.length >= 3 || Date.now() - start > 4000) {" +
    "    process.stdout.write(" +
    "      (got[0] === far ? 'SAME' : 'COPY') + '|' +" +
    "      (got[0] && got[0].stack === far.stack ? 'STACK-KEPT' : 'STACK-LOST') + '|' +" +
    "      (got[1] instanceof Error && /just a string/.test(got[1].message) ? 'WRAPPED' : 'RAW') + '|' +" +
    "      (got[2] && typeof got[2].stack === 'string' && got[2].stack.length > 0" +
    "        ? 'FORGED-WRAPPED' : 'FORGED-PASSED') + '\\n');" +
    "    process.exit(0);" +
    "  } else { setTimeout(wait, 10); }" +
    "})();";

  var out = "";
  var done = false;
  var child = cp.spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.on("data", function (d) { out += d.toString(); });
  child.on("exit", function () { done = true; });
  await helpers.waitUntil(function () { return done; }, {
    timeoutMs: 20000,
    label: "app-shutdown: child reporting what onUncaught received",
  });

  // The child's own boot log shares stdout, so the marker is the last line.
  var lines = out.trim().split("\n").filter(function (l) { return l.indexOf("|") !== -1; });
  var marker = lines.length ? lines[lines.length - 1].trim() : "";
  var parts = marker.split("|");
  check("onUncaught receives the very error that was rejected, not a copy",
        parts[0] === "SAME", marker);
  check("so its stack still points at the throw site",
        parts[1] === "STACK-KEPT", marker);
  check("a non-error rejection is still wrapped in a real Error",
        parts[2] === "WRAPPED", marker);
  check("an object merely claiming Error.prototype is wrapped, since it has no stack",
        parts[3] === "FORGED-WRAPPED", marker);
}

async function testUncaughtLinesRedactTokenShapedValues() {
  var cp = require("node:child_process");
  var nodePath = require("node:path");
  var repoRoot = nodePath.resolve(__dirname, "..", "..");
  var token = "3f9a1c0e7b2d4f6a8c1e3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a4c6e8b1d3f5a";
  var script =
    "var appShutdown = require(" +
      JSON.stringify(nodePath.join(repoRoot, "lib", "app-shutdown.js")) + ");" +
    "var token = " + JSON.stringify(token) + ";" +
    "var calls = 0;" +
    "appShutdown.create({ phases: [], installSignalHandlers: true," +
    "  onUncaught: function () { calls += 1; throw new Error('hook ENOENT /data/uploads/' + token + '/1.bin'); } });" +
    "process.emit('unhandledRejection', new Error(\"ENOENT: open '/data/uploads/\" + token + \"/1.bin'\"));" +
    "var start = Date.now();" +
    "(function wait() {" +
    "  if (calls >= 1 || Date.now() - start > 4000) {" +
    "    setTimeout(function () { process.stdout.write('DONE\\n'); process.exit(0); }, 50);" +
    "  } else { setTimeout(wait, 10); }" +
    "})();";

  var out = "";
  var done = false;
  var child = cp.spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.on("data", function (d) { out += d.toString(); });
  child.stderr.on("data", function (d) { out += d.toString(); });
  child.on("exit", function () { done = true; });
  await helpers.waitUntil(function () { return done; }, {
    timeoutMs: 20000,
    label: "app-shutdown: child writing its uncaught lines",
  });
  var lines = out.split("\n");
  var uncaught = lines.filter(function (l) { return l.indexOf("uncaught unhandledRejection") !== -1; });
  var hookFailed = lines.filter(function (l) { return l.indexOf("onUncaught hook failed") !== -1; });
  check("the uncaught line is written", uncaught.length === 1, out.slice(0, 400));
  check("the onUncaught failure line is written", hookFailed.length === 1, out.slice(0, 400));
  check("no line carries the token", out.indexOf(token) === -1, out.slice(0, 600));
  check("the uncaught line keeps the rest of the message",
    uncaught.every(function (l) { return l.indexOf("/data/uploads/[redacted]/1.bin") !== -1; }),
    uncaught.join(" ~~ ").slice(0, 400));
}

async function testAppShutdownConfigValidation() {
  var threw = null;
  try {
    b.appShutdown.create({ phases: [{ name: "ok", run: "not-a-fn" }] });
  } catch (e) { threw = e; }
  check("create: bad-shaped phase rejected",   threw && threw.code === "app-shutdown/bad-phase");

  threw = null;
  try { b.appShutdown.create({ forceExitMarginMs: -1 }); } catch (e) { threw = e; }
  check("create: bad forceExitMarginMs rejected", threw && threw.code === "app-shutdown/bad-force-exit-margin-ms");

  threw = null;
  var o = b.appShutdown.create({ phases: [] });
  try { o.addPhase({ name: "x" }); } catch (e) { threw = e; }
  check("addPhase: missing run rejected",      threw && threw.code === "app-shutdown/bad-phase");
  o._resetForTest();
}

async function testAppShutdownWatchdogForcesExitOnHang() {
  // A shutdown phase that never settles must NOT hold the process open
  // until the supervisor SIGKILLs it (losing the final DB flush). When the
  // operator delegates lifecycle via installSignalHandlers, a watchdog
  // forces a clean exit graceMs + forceExitMarginMs after the signal so
  // exit handlers (the DB re-encrypt) still run. Verified in a child
  // process — the watchdog calls process.exit, which would kill the runner.
  if (process.platform === "win32") {
    // Node can't deliver SIGTERM to a JS handler on Windows (the OS
    // terminates the process), so the graceful signal path the watchdog
    // guards doesn't exist here. This defends a Linux-container SIGTERM
    // deployment; the container smoke leg exercises it for real.
    helpers.unavailable("watchdog test skipped on win32 (no deliverable SIGTERM)");
    return;
  }
  var cp = require("node:child_process");
  var nodePath = require("node:path");
  var repoRoot = nodePath.resolve(__dirname, "..", "..");
  // Require the module under test, not the package root. The child needs one
  // primitive, and pulling in the assembled framework to reach it cost 4.3s
  // uncontended in a container against a bind mount — against 188ms for the
  // module alone, measured. That 23x is what made the READY budget below a
  // budget at all: under SMOKE_PARALLEL=64 the cold require ran past 30s and
  // the test failed with a healthy child still loading. Every other suite
  // covers the assembled-framework require; for "does a hung shutdown phase
  // get force-exited", the module IS the unit.
  var script =
    "var appShutdown = require(" +
      JSON.stringify(nodePath.join(repoRoot, "lib", "app-shutdown.js")) + ");" +
    "appShutdown.create({" +
    "  graceMs: 100, forceExitMarginMs: 150, installSignalHandlers: true," +
    "  phases: [{ name: 'hang', run: function () { return new Promise(function () {}); } }]" +
    "});" +
    "setInterval(function () {}, 60000);" +     // keep the loop alive until the signal
    "process.stdout.write('READY\\n');";
  var spawnedAt = Date.now();
  var readyMs = null;
  var child = cp.spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "pipe"] });

  // Single exit observer + bounded waits so a misbehaving child can never
  // hang the test (it fails loudly via waitUntil's timeout instead).
  var sentAt = null;
  var exited = null;
  var stderr = "";
  child.stderr.on("data", function (d) { stderr += d.toString(); });
  child.on("exit", function (code, signal) {
    exited = { code: code, signal: signal, ms: sentAt === null ? 0 : Date.now() - sentAt };
  });

  var sawReady = false;
  child.stdout.on("data", function (d) { if (d.toString().indexOf("READY") !== -1) sawReady = true; });
  try {
    // The child cold-`require`s one module before printing READY — ~190ms in a
    // container against a bind mount, so this budget carries two orders of
    // magnitude of headroom for the contention SMOKE_PARALLEL creates.
    // waitUntil returns the instant READY arrives, so the headroom costs
    // nothing on a fast run.
    await helpers.waitUntil(function () { return sawReady || exited !== null; },
      { timeoutMs: 30000, label: "app-shutdown watchdog: child reached READY" });
    readyMs = Date.now() - spawnedAt;
  } catch (_e) { /* fall through to the check below */ }
  // Say WHICH of the two failures happened. They have opposite causes — a
  // child that exited early is a real defect in the framework it required, a
  // child still cold-requiring at the deadline is contention — and a message
  // carrying neither costs a whole container cycle to tell them apart.
  check("watchdog child reached READY (" +
        (exited !== null
          ? "child exited early: code=" + exited.code + " signal=" + exited.signal
          : sawReady ? "after " + readyMs + "ms"
          : "no READY within 30000ms and still running — cold require did not " +
            "finish") +
        "; stderr: " + stderr.slice(0, 160).replace(/\n/g, " ") + ")",
        sawReady && exited === null);
  if (!sawReady || exited !== null) { try { child.kill("SIGKILL"); } catch (_e2) { /* gone */ } return; }

  sentAt = Date.now();
  child.kill("SIGTERM");
  // The watchdog fires at graceMs(100) + forceExitMarginMs(150) = 250ms.
  await helpers.waitUntil(function () { return exited !== null; },
    { timeoutMs: 6000, label: "app-shutdown watchdog: child forced exit after SIGTERM" });
  // It EXITS (not hangs) and does so on its own — a forced process.exit
  // (numeric code, no kill signal), not because the OS killed it.
  check("hung shutdown forced to exit by watchdog (not hung)", exited && exited.ms < 4000);
  check("watchdog exit was a clean process.exit (not a kill signal)",
        exited && exited.signal === null && typeof exited.code === "number");
}

function testAppShutdownExitAfterPhasesValidation() {
  var threw = null;
  try { b.appShutdown.create({ exitAfterPhases: "yes" }); }
  catch (e) { threw = e; }
  check("exitAfterPhases: non-boolean → AppShutdownError",
        threw && threw.code === "app-shutdown/bad-exit-after-phases");
  // Default (unset) does NOT exit — a plain shutdown() resolves without
  // terminating the process (the surrounding suite proves this: every
  // prior shutdown() returned to the runner without exiting).
  var o = b.appShutdown.create({ phases: [], exitAfterPhases: false });
  check("exitAfterPhases:false accepted", typeof o.shutdown === "function");
  o._resetForTest();
}

async function testAppShutdownExitAfterPhasesExits() {
  // A non-signal shutdown() with exitAfterPhases:true must terminate the
  // process once phases complete, with an exit code reflecting phase
  // success. Verified in a child process — process.exit would kill the
  // runner. No signal is sent: the child calls shutdown() directly, which
  // distinguishes this from the signal-handler watchdog path.
  var cp = require("node:child_process");
  var nodePath = require("node:path");
  var repoRoot = nodePath.resolve(__dirname, "..", "..");
  // Same reason as the watchdog leg above: require the module, not the package
  // root. Two children spawn here, each paying the full-framework cold load to
  // reach one primitive, and each racing the same 30s budget.
  var modulePath = nodePath.join(repoRoot, "lib", "app-shutdown.js");
  function _spawnAndExit(phaseBody, label, expectCode) {
    var script =
      "var appShutdown = require(" + JSON.stringify(modulePath) + ");" +
      "var o = appShutdown.create({ graceMs: 2000, exitAfterPhases: true," +
      "  phases: [{ name: 'p', run: " + phaseBody + " }] });" +
      "o.shutdown().then(function (r) { process.stdout.write('RESOLVED:' + r.ok + '\\n'); });";
    return new Promise(function (resolve) {
      var child = cp.spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "pipe"] });
      var out = "";
      var done = null;
      child.stdout.on("data", function (d) { out += d.toString(); });
      child.on("exit", function (code, signal) { done = { code: code, signal: signal, out: out }; });
      helpers.waitUntil(function () { return done !== null; },
        { timeoutMs: 30000, label: "app-shutdown exitAfterPhases: " + label })
        .then(function () { resolve(done); }, function () {
          try { child.kill("SIGKILL"); } catch (_e) { /* gone */ }
          resolve(done || { code: -1, signal: null, out: out });
        });
    });
  }

  // `_spawnAndExit` reports code -1 when the wait timed out and the child was
  // killed. Saying so matters: an empty `out` then means the child never got
  // far enough to print, which is a different problem from a shutdown that
  // resolved wrongly, and a message that reads the same for both sends the
  // next reader looking at the shutdown logic.
  function _ranAtAll(r, label) {
    return r && r.code !== -1
      ? ""
      : " [" + label + " never completed: wait timed out and the child was " +
        "killed, out=" + JSON.stringify((r && r.out) || "") + "]";
  }

  var okRun = await _spawnAndExit("function () { return; }", "clean phase", 0);
  check("exitAfterPhases: clean phase resolved before exit" +
        _ranAtAll(okRun, "clean phase"),
        okRun && okRun.out.indexOf("RESOLVED:true") !== -1);
  check("exitAfterPhases: clean phase → process.exit(0) (no kill signal)",
        okRun && okRun.code === 0 && okRun.signal === null);

  var failRun = await _spawnAndExit("function () { throw new Error('boom'); }", "failed phase", 1);
  check("exitAfterPhases: failed phase resolved with ok=false" +
        _ranAtAll(failRun, "failed phase"),
        failRun && failRun.out.indexOf("RESOLVED:false") !== -1);
  check("exitAfterPhases: failed phase → process.exit(1)",
        failRun && failRun.code === 1 && failRun.signal === null);
}

async function testAppShutdownPidLock() {
  // Single-instance file lock. Verifies the advertised contract: acquire
  // writes our PID + creates the file, a LIVE foreign holder refuses the
  // acquire, release removes the file, and a stale lock (dead holder) is
  // reaped + re-acquired. The cross-process refusal is exercised with a
  // real child process because a second handle in THIS process shares our
  // PID and is treated as self (the guard keys off `pid !== process.pid`).
  var fs   = helpers.fs;
  var os   = helpers.os;
  var path = helpers.path;
  var cp   = require("node:child_process");
  var dir      = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-pidlock-"));
  var lockPath = path.join(dir, "svc.pid");

  // Config-time tier: empty path rejected at construction.
  var badThrew = null;
  try { b.appShutdown.pidLock(""); } catch (e) { badThrew = e; }
  check("pidLock: empty path rejected at construction",
        badThrew && badThrew.code === "app-shutdown/bad-pidlock-path");

  var lock  = b.appShutdown.pidLock(lockPath);
  var child = null;
  try {
    check("pidLock: path exposed on handle",       lock.path === lockPath);
    check("pidLock: held() false before acquire",  lock.held() === false);

    // Fresh acquire writes our PID and creates the lock file.
    lock.acquire();
    check("pidLock: held() true after acquire",    lock.held() === true);
    check("pidLock: lock file created",            fs.existsSync(lockPath) === true);
    check("pidLock: file records our PID",
          parseInt(fs.readFileSync(lockPath, "utf8").trim(), 10) === process.pid);

    // Owner re-acquire is a no-op (idempotent).
    lock.acquire();
    check("pidLock: owner re-acquire is a no-op",  lock.held() === true);

    // Release removes the file and drops ownership.
    lock.release();
    check("pidLock: held() false after release",   lock.held() === false);
    check("pidLock: file removed on release",      fs.existsSync(lockPath) === false);

    // A LIVE foreign PID holding the lock must refuse a fresh acquire.
    child = cp.spawn(process.execPath, ["-e", "setInterval(function () {}, 1e9)"],
      { stdio: "ignore" });
    await helpers.waitUntil(function () { return typeof child.pid === "number"; },
      { timeoutMs: 5000, label: "pidLock: foreign child spawned" });
    fs.writeFileSync(lockPath, String(child.pid) + "\n");
    var foreignThrew = null;
    try { lock.acquire(); } catch (e) { foreignThrew = e; }
    check("pidLock: acquire refused while a live foreign PID holds the lock",
          foreignThrew && foreignThrew.code === "app-shutdown/pidlock-held");
    check("pidLock: refused acquirer does not claim ownership", lock.held() === false);

    // Stale lock (holder dead) is reaped + re-acquired.
    var exited = false;
    child.on("exit", function () { exited = true; });
    child.kill("SIGKILL");
    await helpers.waitUntil(function () { return exited; },
      { timeoutMs: 5000, label: "pidLock: foreign holder exited" });
    child = null;
    lock.acquire();
    check("pidLock: stale lock reaped + re-acquired after holder died",
          lock.held() === true && fs.existsSync(lockPath) === true);
    check("pidLock: reaped file now records our PID",
          parseInt(fs.readFileSync(lockPath, "utf8").trim(), 10) === process.pid);
  } finally {
    if (child) { try { child.kill("SIGKILL"); } catch (_e) { /* gone */ } }
    try { lock.release(); } catch (_e) { /* best-effort */ }
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// #501 — pidLock.acquire() must ADOPT a lockfile that already records our own
// PID (a parent wrote it and handed off, or start() re-acquires after leaving
// its own live pidfile) instead of unlink+O_EXCL-recreate. The reap path opens
// a no-pidfile window a concurrent daemon.stop misreads as "no-pidfile"; the
// self-PID must be held in place with no unlink.
async function testPidLockAdoptsSelfPidWithoutUnlink() {
  var fs   = helpers.fs;
  var os   = helpers.os;
  var path = helpers.path;
  var dir      = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-pidlock-adopt-"));
  var lockPath = path.join(dir, "svc.pid");

  // Model a parent that wrote our PID into the lockfile and handed off.
  fs.writeFileSync(lockPath, String(process.pid) + "\n");
  var inoBefore = null;
  try { inoBefore = fs.statSync(lockPath).ino; } catch (_e) { /* stat best-effort */ }

  // Spy the fs singleton pidLock writes through: the self-PID adopt path must
  // NEVER unlink the lockfile (that is the no-pidfile window the bug opens).
  var origUnlink = fs.unlinkSync;
  var unlinkedSelf = false;
  fs.unlinkSync = function (p) {
    if (p === lockPath) unlinkedSelf = true;
    return origUnlink.apply(fs, arguments);
  };

  var lock = b.appShutdown.pidLock(lockPath);
  try {
    lock.acquire();
    check("pidLock adopt: held() true after adopting self-PID", lock.held() === true);
    check("pidLock adopt: self-PID lockfile never unlinked",     unlinkedSelf === false);
    check("pidLock adopt: lockfile still present",               fs.existsSync(lockPath) === true);
    check("pidLock adopt: lockfile still records our PID",
          parseInt(fs.readFileSync(lockPath, "utf8").trim(), 10) === process.pid);
    // On POSIX the inode is a strong witness that no unlink+recreate happened.
    // (Windows ino is unreliable; the unlink spy above is the win32 witness.)
    if (process.platform !== "win32" && inoBefore !== null) {
      check("pidLock adopt: inode preserved (no unlink+recreate)",
            fs.statSync(lockPath).ino === inoBefore);
    }
  } finally {
    fs.unlinkSync = origUnlink;
    try { lock.release(); } catch (_e) { /* best-effort */ }
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

async function run() {
  testAppShutdownSurface();
  await testAppShutdownEmpty();
  await testAppShutdownPhasesRunInOrder();
  await testAppShutdownPhaseFailureContinues();
  await testAppShutdownPhaseTimeout();
  await testAppShutdownIdempotent();
  await testAppShutdownDrainingFlag();
  await testAppShutdownMiddleware503DuringDrain();
  await testAppShutdownInFlightTracking();
  await testAppShutdownDrainPhaseWaitsForInFlight();
  await testAppShutdownDrainTimeoutWhenInFlightStuck();
  await testAppShutdownAddPhaseRejectsAfterStart();
  await testAppShutdownStandardPhasesBuilder();
  await testAppShutdownStandardPhasesOmitsAbsentComponents();
  await testAppShutdownSignalHandlersInstall();
  await testAppShutdownConfigValidation();
  await testAppShutdownWatchdogForcesExitOnHang();
  testAppShutdownExitAfterPhasesValidation();
  await testAppShutdownExitAfterPhasesExits();
  await testAppShutdownPidLock();
  await testPidLockAdoptsSelfPidWithoutUnlink();
  await testUncaughtHookGetsTheOriginalError();
  await testUncaughtLinesRedactTokenShapedValues();
}

module.exports = {
  run: run,
  _tests: {
    testPidLockAdoptsSelfPidWithoutUnlink:    testPidLockAdoptsSelfPidWithoutUnlink,
    testUncaughtLinesRedactTokenShapedValues: testUncaughtLinesRedactTokenShapedValues,
  },
};

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error("FAIL:", e.message); process.exit(1); }
  );
}
