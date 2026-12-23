// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.watcher — recursive fs.watch wrapper with cross-platform event
 * normalization.
 */

var helpers = require("../helpers");
var b              = helpers.b;
var check          = helpers.check;
var fs             = helpers.fs;
var os             = helpers.os;
var path           = helpers.path;
var waitForWatcher = helpers.waitForWatcher;

// On Linux, Node 24.22.1 and 26.12.1 refuse a recursive fs.watch whose tree
// holds a directory the process cannot read, where 24.21.0 skipped it. The
// watcher keeps working on such a tree by polling it, and says so through
// onError. Only a non-root POSIX process can be denied a directory.
async function testRecursiveWatchOverAnUnreadableDirectory() {
  if (process.platform === "win32" || (typeof process.getuid === "function" && process.getuid() === 0)) return;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-watch-unreadable-"));
  var locked = path.join(dir, "locked");
  fs.mkdirSync(locked);
  fs.writeFileSync(path.join(dir, "file.txt"), "one");
  fs.chmodSync(locked, 0o000);
  var w = null;
  try {
    var changes = [];
    var notices = [];
    var threw = null;
    try {
      w = b.watcher.create({ root: dir, mode: "fs", debounceMs: 50, pollIntervalMs: 100,
        onChange: function (ev) { changes.push(ev.relativePath); },
        onError: function (err) { notices.push(err && err.code); } });
    } catch (e) { threw = e; }
    check("watcher: a tree holding an unreadable directory starts",
      threw === null, threw && (threw.code + " " + threw.message));
    if (w) {
      check("watcher: a polling fallback is reported through onError, and only then",
        (w.mode === "poll") === (notices.indexOf("watcher/recursive-unreadable") !== -1),
        "mode=" + w.mode + " notices=" + JSON.stringify(notices));
    }
    if (w) {
      await w.ready;
      fs.writeFileSync(path.join(dir, "file.txt"), "two, a longer body");
      await helpers.waitUntil(function () { return changes.indexOf("file.txt") !== -1; },
        { timeoutMs: 5000, label: "watcher unreadable: change to a readable file is reported" });
      check("watcher: a change beside the unreadable directory is reported", changes.indexOf("file.txt") !== -1);
    }
  } finally {
    if (w) { try { w.stop(); } catch (_e) { /* best-effort */ } }
    try { fs.chmodSync(locked, 0o700); } catch (_e) { /* best-effort */ }
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// Counts the calls `fn` makes to the callback it is given, and answers the
// total and the most made in one event-loop turn. A count does not change when
// another process delays a turn, which a measured pause does.
async function _mostPerTurn(fn) {
  var seen = { total: 0, most: 0 };
  var thisTurn = 0;
  var ticking = true;
  function tick() { thisTurn = 0; if (ticking) setImmediate(tick); }
  setImmediate(tick);
  try {
    await fn(function (n) {
      seen.total += n;
      thisTurn += n;
      seen.most = Math.max(seen.most, thisTurn);
    });
  } finally { ticking = false; }
  return seen;
}

// Runs `fn` while counting every file stat and every directory entry read as
// one list, whichever form of the call the walk uses.
async function _mostFileReadsPerTurn(fn) {
  var restore = [];
  function wrap(target, name, count) {
    var original = target[name];
    restore.push(function () { target[name] = original; });
    target[name] = function () { return count(original.apply(target, arguments)); };
  }
  try {
    return await _mostPerTurn(function (add) {
      [[fs, "statSync"], [fs, "lstatSync"], [fs.promises, "stat"], [fs.promises, "lstat"]].forEach(function (call) {
        wrap(call[0], call[1], function (result) { add(1); return result; });
      });
      wrap(fs, "readdirSync", function (names) { add(names.length); return names; });
      wrap(fs.promises, "readdir", function (pending) {
        return pending.then(function (names) { add(names.length); return names; });
      });
      return fn();
    });
  } finally { restore.forEach(function (undo) { undo(); }); }
}

// The poll backend's walk reads a tree that can hold tens of thousands of
// entries on a filesystem where each stat is slow, so no event-loop turn may
// read a whole directory.
async function testPollWalkHoldsNoTurnThatGrowsWithTheTree() {
  var COUNT = 8000;
  var base = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-stall-"));
  var w = null;
  try {
    fs.mkdirSync(path.join(base, "big"));
    for (var i = 0; i < COUNT; i += 1) fs.writeFileSync(path.join(base, "big", "f" + i), "x");

    var whole = await _mostFileReadsPerTurn(async function () {
      fs.readdirSync(path.join(base, "big")).forEach(function (name) { fs.statSync(path.join(base, "big", name)); });
    });
    check("watcher poll: the count sees a directory read in one turn", whole.most >= COUNT, String(whole.most));

    var initial = await _mostFileReadsPerTurn(async function () {
      w = b.watcher.create({ root: base, mode: "poll", audit: false, pollIntervalMs: b.constants.TIME.hours(1) });
      await w.ready;
    });
    check("watcher poll: the first walk reads the directory across event-loop turns",
      initial.total >= COUNT && initial.most <= COUNT / 8, JSON.stringify(initial));

    var later = await _mostFileReadsPerTurn(function () { return w._flushForTest(); });
    check("watcher poll: a later walk reads the directory across event-loop turns",
      later.total >= COUNT && later.most <= COUNT / 8, JSON.stringify(later));
  } finally {
    if (w) { try { w.stop(); } catch (_e) { /* best-effort */ } }
    try { fs.rmSync(base, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// After a later poll walk, the watcher compares the new snapshot with the
// previous one. Both snapshots hold up to pollMaxFiles entries, so the
// comparison yields between chunks. Every entry differs here, so the paths
// reported in one turn are the entries compared in it.
async function testSnapshotComparisonHoldsNoTurnThatGrowsWithTheTree() {
  var compare = b.watcher._comparePollSnapshotsForTest;
  check("watcher poll: the snapshot comparison is reachable for measurement", typeof compare === "function");
  if (typeof compare !== "function") return;
  var SMALL = 20000;
  var LARGE = 320000;
  function snapshotPair(n) {
    var prev = new Map();
    var next = new Map();
    for (var i = 0; i < n; i += 1) {
      var info = { type: "file", size: 1, mtimeMs: 1 };
      prev.set("d/f" + i, info);
      next.set("d/f" + i, info);
    }
    prev.set("gone.txt", { type: "file", size: 1, mtimeMs: 1 });
    next.set("new.txt", { type: "file", size: 1, mtimeMs: 1 });
    next.set("d/f0", { type: "file", size: 2, mtimeMs: 2 });
    return { prev: prev, next: next };
  }
  var pairs = {};
  pairs[SMALL] = snapshotPair(SMALL);
  pairs[LARGE] = snapshotPair(LARGE);

  var seen = [];
  var finished = await compare(pairs[SMALL].prev, pairs[SMALL].next,
    function (p) { seen.push(p); }, function () { return false; });
  check("watcher poll: the comparison reports changed, added and removed paths in snapshot order",
    finished !== false && JSON.stringify(seen) === JSON.stringify(["d/f0", "new.txt", "gone.txt"]),
    JSON.stringify(seen));

  var stopAfter = 0;
  var stoppedSeen = [];
  var stoppedFinished = await compare(pairs[LARGE].prev, pairs[LARGE].next,
    function (p) { stoppedSeen.push(p); }, function () { stopAfter += 1; return stopAfter > 1; });
  check("watcher poll: the comparison stops early once the watcher has stopped",
    stoppedFinished === false && stoppedSeen.indexOf("gone.txt") === -1,
    "finished=" + stoppedFinished + " seen=" + JSON.stringify(stoppedSeen));

  var none = new Map();
  for (var given of [["added", none, pairs[LARGE].next], ["removed", pairs[LARGE].prev, none]]) {
    var compared = await _mostPerTurn(function (add) {
      return compare(given[1], given[2], function () { add(1); }, function () { return false; });
    });
    check("watcher poll: " + given[0] + " paths are compared across event-loop turns",
      compared.total === LARGE + 1 && compared.most <= LARGE / 16, JSON.stringify(compared));
  }
}

// A later poll walk can find every file in the tree changed. The changes are
// reported in chunks across event-loop turns, so the number of onChange calls
// in one turn does not grow with the number of changed files. Counted per turn
// between setImmediate ticks rather than timed.
async function testChangeDispatchHoldsNoTurnThatGrowsWithTheChangeCount() {
  var COUNT = 600;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-dispatch-"));
  var w = null;
  var ticking = true;
  try {
    for (var i = 0; i < COUNT; i += 1) fs.writeFileSync(path.join(dir, "f" + i), "x");
    var reported = [];
    var thisTurn = 0;
    var mostInOneTurn = 0;
    w = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: 200, debounceMs: 1, audit: false,
      onChange: function (ev) {
        reported.push(ev.relativePath);
        thisTurn += 1;
        if (thisTurn > mostInOneTurn) mostInOneTurn = thisTurn;
      } });
    await w.ready;
    for (var j = 0; j < COUNT; j += 1) fs.writeFileSync(path.join(dir, "f" + j), "a longer body");
    var tick = function () { thisTurn = 0; if (ticking) setImmediate(tick); };
    setImmediate(tick);
    await helpers.waitUntil(function () { return reported.length >= COUNT; },
      { timeoutMs: 15000, label: "watcher dispatch: every changed file is reported" });
    var unique = new Set(reported);
    check("watcher poll: every changed file is reported once",
      reported.length === COUNT && unique.size === COUNT, "reported " + reported.length + ", unique " + unique.size);
    check("watcher poll: no event-loop turn delivers a number of changes that grows with the change count",
      mostInOneTurn <= COUNT / 4, mostInOneTurn + " of " + COUNT + " changes delivered in one turn");
  } finally {
    ticking = false;
    if (w) { try { w.stop(); } catch (_e) { /* best-effort */ } }
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// create() answers before the first poll walk completes, so the handle carries
// a `ready` promise that settles once the baseline snapshot is taken.
async function testReadyContract() {
  var hourMs = b.constants.TIME.hours(1);
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-ready-"));
  try {
    fs.writeFileSync(path.join(dir, "pre.txt"), "old");
    var hits = [];
    var w = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, debounceMs: 5,
      audit: false, onChange: function (e) { hits.push(e.relativePath); } });
    check("watcher poll: the handle carries a ready promise",
      w.ready !== null && typeof w.ready === "object" && typeof w.ready.then === "function");
    if (w.ready && typeof w.ready.then === "function") {
      await w.ready;
      await w._flushForTest();
      check("watcher poll: a file present before ready does not fire", hits.indexOf("pre.txt") === -1);
      fs.writeFileSync(path.join(dir, "post.txt"), "new");
      await helpers.waitUntil(async function () {
        await w._flushForTest();
        return hits.indexOf("post.txt") !== -1;
      }, { label: "watcher ready: post.txt after the baseline" });
      check("watcher poll: a file created after ready fires", hits.indexOf("post.txt") !== -1);
    }
    w.stop();

    var fw = b.watcher.create({ root: dir, mode: "fs", audit: false });
    var fsReady = false;
    if (fw.ready && typeof fw.ready.then === "function") {
      await fw.ready;
      fsReady = true;
    }
    check("watcher fs: the ready promise resolves", fsReady === true);
    fw.stop();

    var sw = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, audit: false });
    sw.stop();
    var settled = null;
    if (sw.ready && typeof sw.ready.then === "function") {
      sw.ready.then(function () { settled = "resolved"; }, function () { settled = "rejected"; });
      await helpers.waitUntil(function () { return settled !== null; },
        { label: "watcher ready: stop() before the first walk settles ready" });
    }
    check("watcher poll: stop() before the first walk completes resolves ready", settled === "resolved");
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }

  var capDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-cap-"));
  try {
    fs.writeFileSync(path.join(capDir, "a.txt"), "a");
    fs.writeFileSync(path.join(capDir, "b.txt"), "b");
    var capErrs = [];
    var capHits = [];
    var capW = null;
    var threw = null;
    try {
      capW = b.watcher.create({ root: capDir, mode: "poll", pollIntervalMs: hourMs, pollMaxFiles: 1,
        debounceMs: 5, audit: false,
        onChange: function (e) { capHits.push(e.relativePath); },
        onError:  function (e) { capErrs.push(e); } });
    } catch (e) { threw = e; }
    check("watcher poll: an initial walk over pollMaxFiles does not throw from create()",
      threw === null, threw && (threw.code + " " + threw.message));
    if (capW && capW.ready && typeof capW.ready.then === "function") {
      var rejected = null;
      try { await capW.ready; } catch (e) { rejected = e; }
      check("watcher poll: ready rejects with watcher/start-failed when the first walk overflows",
        rejected && rejected.code === "watcher/start-failed" &&
        rejected.cause && rejected.cause.code === "watcher/poll-overflow",
        rejected && (rejected.code + " " + rejected.message));
      check("watcher poll: onError receives the same watcher/start-failed",
        capErrs.some(function (e) { return e === rejected; }));
      fs.writeFileSync(path.join(capDir, "c.txt"), "c");
      await capW._flushForTest();
      check("watcher poll: a watcher whose first walk failed reports nothing afterwards",
        capHits.length === 0, JSON.stringify(capHits));
    } else {
      check("watcher poll: ready rejects with watcher/start-failed when the first walk overflows", false);
    }
    if (capW) capW.stop();
  } finally {
    try { fs.rmSync(capDir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// stop() can run while a poll walk is waiting on the root's opendir. When that
// opendir then fails, the watcher has already been stopped: `ready` resolves
// and onError receives nothing. The root's opendir is held open by a stub so
// stop() lands inside it on every platform, as an unlistable root does on Linux.
async function testStopDuringRootOpendirIsQuiet() {
  var hourMs = b.constants.TIME.hours(1);
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-stop-opendir-"));
  var realOpendir = fs.promises.opendir;
  var held = [];
  var rootPath = null;
  function holdRootOpendir() {
    fs.promises.opendir = function (p, o) {
      if (path.resolve(String(p)) !== rootPath) return realOpendir.call(fs.promises, p, o);
      return new Promise(function (_resolve, reject) { held.push(reject); });
    };
  }
  function failHeld() {
    var e = new Error("EACCES: permission denied, opendir");
    e.code = "EACCES";
    held.splice(0).forEach(function (reject) { reject(e); });
  }
  try {
    fs.writeFileSync(path.join(dir, "a.txt"), "a");
    rootPath = fs.realpathSync.native(dir);

    holdRootOpendir();
    var firstErrs = [];
    var fw = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, audit: false,
      onError: function (e) { firstErrs.push(e && e.code); } });
    await helpers.waitUntil(function () { return held.length > 0; },
      { label: "watcher stop-in-opendir: the first walk reaches the root opendir" });
    fw.stop();
    failHeld();
    var firstSettled = null;
    fw.ready.then(function () { firstSettled = "resolved"; },
      function (e) { firstSettled = "rejected:" + (e && e.code); });
    await helpers.waitUntil(function () { return firstSettled !== null; },
      { label: "watcher stop-in-opendir: ready settles" });
    check("watcher poll: stop() during the first walk's root opendir resolves ready when the opendir fails",
      firstSettled === "resolved", firstSettled);
    check("watcher poll: stop() during the first walk's root opendir suppresses onError",
      firstErrs.length === 0, JSON.stringify(firstErrs));
    fs.promises.opendir = realOpendir;

    var laterErrs = [];
    var lw = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, audit: false,
      onError: function (e) { laterErrs.push(e && e.code); } });
    await lw.ready;
    holdRootOpendir();
    var flushed = false;
    lw._flushForTest().then(function () { flushed = true; });
    await helpers.waitUntil(function () { return held.length > 0; },
      { label: "watcher stop-in-opendir: a later walk reaches the root opendir" });
    lw.stop();
    failHeld();
    await helpers.waitUntil(function () { return flushed; },
      { label: "watcher stop-in-opendir: the later walk settles" });
    check("watcher poll: stop() during a later walk's root opendir suppresses onError",
      laterErrs.length === 0, JSON.stringify(laterErrs));
  } finally {
    fs.promises.opendir = realOpendir;
    failHeld();
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

// stop() settles `ready` at once, even while the first walk is waiting on a
// filesystem call that never returns. A start failure still rejects `ready`
// when onError itself calls stop() during that report.
async function testStopSettlesReadyWhileTheFirstWalkHangs() {
  var hourMs = b.constants.TIME.hours(1);
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-stop-hang-"));
  var realOpendir = fs.promises.opendir;
  var reached = 0;
  try {
    fs.writeFileSync(path.join(dir, "a.txt"), "a");
    var rootPath = fs.realpathSync.native(dir);
    fs.promises.opendir = function (p, o) {
      if (path.resolve(String(p)) !== rootPath) return realOpendir.call(fs.promises, p, o);
      reached += 1;
      return new Promise(function () {});
    };
    var errs = [];
    var hw = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, audit: false,
      onError: function (e) { errs.push(e && e.code); } });
    await helpers.waitUntil(function () { return reached > 0; },
      { label: "watcher stop-hang: the first walk reaches the root opendir" });
    var settled = null;
    hw.ready.then(function () { settled = "resolved"; },
      function (e) { settled = "rejected:" + (e && e.code); });
    hw.stop();
    await helpers.waitUntil(function () { return settled !== null; },
      { timeoutMs: 1000, label: "watcher stop-hang: ready settles after stop()" }).catch(function () {});
    check("watcher poll: stop() resolves ready while the first walk's opendir never returns",
      settled === "resolved", String(settled));
    check("watcher poll: stop() while the first walk hangs reports nothing to onError",
      errs.length === 0, JSON.stringify(errs));
  } finally {
    fs.promises.opendir = realOpendir;
  }

  try {
    fs.writeFileSync(path.join(dir, "b.txt"), "b");
    var capW = null;
    var capErrs = [];
    capW = b.watcher.create({ root: dir, mode: "poll", pollIntervalMs: hourMs, pollMaxFiles: 1,
      audit: false,
      onError: function (e) { capErrs.push(e && e.code); if (capW) capW.stop(); } });
    var outcome = null;
    capW.ready.then(function () { outcome = "resolved"; },
      function (e) { outcome = "rejected:" + (e && e.code); });
    await helpers.waitUntil(function () { return outcome !== null; },
      { label: "watcher stop-hang: an overflowing first walk settles ready" });
    check("watcher poll: a first-walk failure rejects ready even when onError calls stop()",
      outcome === "rejected:watcher/start-failed", String(outcome));
    check("watcher poll: onError receives the first-walk failure once",
      capErrs.length === 1 && capErrs[0] === "watcher/start-failed", JSON.stringify(capErrs));
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

async function run() {
  await testPollWalkHoldsNoTurnThatGrowsWithTheTree();
  await testSnapshotComparisonHoldsNoTurnThatGrowsWithTheTree();
  await testChangeDispatchHoldsNoTurnThatGrowsWithTheChangeCount();
  await testReadyContract();
  await testStopDuringRootOpendirIsQuiet();
  await testStopSettlesReadyWhileTheFirstWalkHangs();
  await testRecursiveWatchOverAnUnreadableDirectory();
  // ---- _validateOpts: bad-shape inputs surface as WatcherError ----
  var threw;
  try { b.watcher.create(); } catch (e) { threw = e; }
  check("watcher.create: missing opts throws",
    threw && threw.code === "watcher/bad-opts" &&
    threw instanceof b.frameworkError.WatcherError);

  threw = null;
  try { b.watcher.create({}); } catch (e) { threw = e; }
  check("watcher.create: missing root throws",
    threw && threw.code === "watcher/bad-root");

  threw = null;
  try { b.watcher.create({ root: "" }); } catch (e) { threw = e; }
  check("watcher.create: empty root throws",
    threw && threw.code === "watcher/bad-root");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), debounceMs: -1 }); } catch (e) { threw = e; }
  check("watcher.create: negative debounceMs throws",
    threw && threw.code === "watcher/bad-debounce-ms");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), debounceMs: Infinity }); } catch (e) { threw = e; }
  check("watcher.create: non-finite debounceMs throws",
    threw && threw.code === "watcher/bad-debounce-ms");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), onChange: "not-a-fn" }); } catch (e) { threw = e; }
  check("watcher.create: non-function hook throws",
    threw && threw.code === "watcher/bad-hook");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: "not-array" }); } catch (e) { threw = e; }
  check("watcher.create: non-array ignore throws",
    threw && threw.code === "watcher/bad-ignore");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: [""] }); } catch (e) { threw = e; }
  check("watcher.create: empty-string ignore entry throws",
    threw && threw.code === "watcher/bad-ignore");

  threw = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: ["foo/**/bar"] }); } catch (e) { threw = e; }
  check("watcher.create: mid-pattern ** throws",
    threw && threw.code === "watcher/bad-ignore");

  threw = null;
  try { b.watcher.create({ root: path.join(os.tmpdir(), "blamejs-watcher-missing-" + Date.now()) }); } catch (e) { threw = e; }
  check("watcher.create: missing root throws root-missing",
    threw && threw.code === "watcher/root-missing");

  // ---- live recursive watch on a real tmpdir ----
  var tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-watcher-"));
  try {
    var changes = [];
    var deletes = [];
    var errors = [];
    var w = b.watcher.create({
      root: tmpDir,
      ignore: ["*.log", "skip-dir/**", "exact-match.txt"],
      debounceMs: 25,
      onChange: function (ev) { changes.push(ev); },
      onDelete: function (ev) { deletes.push(ev); },
      onError: function (e) { errors.push(e); },
      audit: false,
    });

    // .root is canonicalized (realpathSync.native) so a Windows 8.3 short-name
    // or a macOS /var -> /private/var symlink resolves — fs.watch event paths
    // then prefix-match the watched root.
    check("watcher.create: returns stop + canonical root",
      typeof w.stop === "function" && w.root === fs.realpathSync.native(path.resolve(tmpDir)));

    // Drop the legacy "prime the watcher with a 200ms sleep" step —
    // helpers.waitForWatcher (15s default budget) absorbs fs.watch's
    // FSEvents priming latency on macOS without a fixed-budget sleep.
    // Write a regular file → onChange (after flush).
    fs.writeFileSync(path.join(tmpDir, "a.txt"), "hello");
    // Write an ignored file → no onChange.
    fs.writeFileSync(path.join(tmpDir, "noisy.log"), "log");
    // Write the exact-match-ignored file.
    fs.writeFileSync(path.join(tmpDir, "exact-match.txt"), "x");
    // Write inside an ignored prefix dir.
    fs.mkdirSync(path.join(tmpDir, "skip-dir"));
    fs.writeFileSync(path.join(tmpDir, "skip-dir", "inside.txt"), "x");

    // Poll until the watcher surfaces the target event. macOS fs.watch
    // on CI runners can take 2-3s to deliver write events under load;
    // the helper widens the default wait budget to 15s for that drift.
    // Re-write a.txt on every poll: FSEvents may not be listening yet
    // when the initial write (above) lands, and an event for a write
    // that happened before the watch primed is dropped entirely — no
    // amount of polling recovers it. Re-touching until the watch
    // catches one closes that start-up race without a fixed prime-sleep.
    try {
      await waitForWatcher(function () {
        fs.writeFileSync(path.join(tmpDir, "a.txt"), "hello");
        w._flushForTest();
        return changes.some(function (e) {
          return e.relativePath === "a.txt" && e.type === "file";
        });
      }, { label: "watcher onChange(a.txt)" });
    } catch (_e) { /* timeout — assertion below surfaces the failure */ }

    var sawA = changes.some(function (e) { return e.relativePath === "a.txt" && e.type === "file"; });
    check("watcher.create: surface onChange for non-ignored file", sawA);

    var sawNoisy = changes.some(function (e) { return e.relativePath === "noisy.log"; });
    check("watcher.create: glob ignore (*.log) suppresses onChange", !sawNoisy);

    var sawSkipDir = changes.some(function (e) { return e.relativePath.indexOf("skip-dir") === 0; });
    check("watcher.create: prefix ignore (skip-dir/**) suppresses onChange", !sawSkipDir);

    var sawExact = changes.some(function (e) { return e.relativePath === "exact-match.txt"; });
    check("watcher.create: exact-match ignore suppresses onChange", !sawExact);

    // Delete the file → onDelete.
    changes.length = 0;
    deletes.length = 0;
    fs.unlinkSync(path.join(tmpDir, "a.txt"));
    try {
      await waitForWatcher(function () {
        w._flushForTest();
        return deletes.some(function (e) { return e.relativePath === "a.txt"; });
      }, { label: "watcher onDelete(a.txt)" });
    } catch (_e) { /* timeout — assertion below surfaces the failure */ }
    var sawDelete = deletes.some(function (e) { return e.relativePath === "a.txt"; });
    check("watcher.create: emits onDelete on unlink", sawDelete);

    // onChange shape — exercise via fresh write + flush.
    fs.writeFileSync(path.join(tmpDir, "shape.txt"), "1234");
    try {
      await waitForWatcher(function () {
        w._flushForTest();
        return changes.some(function (e) { return e.relativePath === "shape.txt"; });
      }, { label: "watcher onChange(shape.txt)" });
    } catch (_e) { /* timeout — assertion below surfaces the failure */ }
    var shape = changes.find(function (e) { return e.relativePath === "shape.txt"; });
    check("watcher.create: onChange has type/relativePath/fullPath/size/mtime",
      shape && shape.type === "file" && shape.size === 4 &&
      // fullPath is rooted at the canonical (realpath'd) watcher root.
      shape.fullPath === path.join(w.root, "shape.txt") &&
      shape.mtime instanceof Date);

    // Symlinks must be skipped on the post-event lstat path. Skip on
    // Windows where symlink creation requires elevation.
    if (process.platform !== "win32") {
      changes.length = 0;
      try {
        fs.symlinkSync(os.tmpdir(), path.join(tmpDir, "symlink-out"));
        // Brief poll-until-flushed window. Even if the watcher were
        // GOING to surface a symlink event, the lstat-skip path drops
        // it — so the predicate that "passes" is the absence-of-event,
        // which requires a finite wait window before the check.
        try {
          await waitForWatcher(function () {
            w._flushForTest();
            return changes.length > 0;
          }, { label: "watcher symlink event (expected absent)", timeoutMs: 2_000 });
        } catch (_e) { /* timeout = no event = pass */ }
        var sawSymlink = changes.some(function (e) { return e.relativePath === "symlink-out"; });
        check("watcher.create: skips symlink events", !sawSymlink);
      } catch (_e) {
        // Some sandboxes refuse symlink even on POSIX; treat as a pass.
        helpers.unavailable("watcher.create: skips symlink events (skipped — symlink unavailable)");
      }
    }

    // stop() is idempotent and clears handles.
    w.stop();
    w.stop();
    check("watcher.create: stop() idempotent", true);
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // WatcherError class exposed via b.frameworkError + b.watcher.
  check("watcher.WatcherError class registered",
    typeof b.watcher.WatcherError === "function" &&
    b.watcher.WatcherError === b.frameworkError.WatcherError);

  // ---- Polling backend (mode: "poll") ----
  // For environments where fs.watch's native events don't reach
  // userspace — Docker Desktop bind-mounts on Windows / macOS,
  // NFS / SMB mounts that don't fire change notifications, etc.
  var pollDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-poll-"));
  try {
    var pollHits   = [];
    var pollDeletes = [];
    var pw = b.watcher.create({
      root:           pollDir,
      mode:           "poll",
      pollIntervalMs: 50,
      debounceMs:     5,
      onChange:       function (e) { pollHits.push(e.relativePath); },
      onDelete:       function (e) { pollDeletes.push(e.relativePath); },
      audit:          false,
    });
    check("watcher.create poll: returns mode='poll'",   pw.mode === "poll");
    await pw.ready;

    fs.writeFileSync(path.join(pollDir, "p1.txt"), "hello");
    fs.mkdirSync(path.join(pollDir, "sub"));
    fs.writeFileSync(path.join(pollDir, "sub", "p2.txt"), "world");
    await helpers.waitUntil(async function () {
      await pw._flushForTest();
      return pollHits.indexOf("p1.txt") !== -1 && pollHits.indexOf("sub/p2.txt") !== -1;
    }, { label: "watcher poll: create events delivered" });
    check("watcher poll: detects file create",          pollHits.indexOf("p1.txt") !== -1);
    check("watcher poll: detects nested file create",   pollHits.indexOf("sub/p2.txt") !== -1);

    // Modify the file — size changes, mtime changes, polling detects.
    pollHits.length = 0;
    fs.writeFileSync(path.join(pollDir, "p1.txt"), "hello world (modified)");
    await helpers.waitUntil(async function () {
      await pw._flushForTest();
      return pollHits.indexOf("p1.txt") !== -1;
    }, { label: "watcher poll: modify event delivered" });
    check("watcher poll: detects file modify",          pollHits.indexOf("p1.txt") !== -1);

    // Delete a file — diff produces missing-from-snapshot, fires onDelete.
    fs.unlinkSync(path.join(pollDir, "p1.txt"));
    await helpers.waitUntil(async function () {
      await pw._flushForTest();
      return pollDeletes.indexOf("p1.txt") !== -1;
    }, { label: "watcher poll: delete event delivered" });
    check("watcher poll: detects file delete",          pollDeletes.indexOf("p1.txt") !== -1);

    pw.stop();
  } finally {
    try { fs.rmSync(pollDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- mode validation + pollMaxFiles guard ----
  var threwM = null;
  try { b.watcher.create({ root: os.tmpdir(), mode: "bogus" }); } catch (e) { threwM = e; }
  check("watcher.create: bogus mode refused",
    threwM && threwM.code === "watcher/bad-mode");

  var threwP = null;
  try { b.watcher.create({ root: os.tmpdir(), pollIntervalMs: -1 }); } catch (e) { threwP = e; }
  check("watcher.create: negative pollIntervalMs refused",
    threwP && threwP.code === "watcher/bad-poll-interval-ms");

  // ---- mode: "auto" — Docker bind-mount / non-inotify fs detector ----
  // On the host (non-Linux OR no /proc/self/mountinfo), auto resolves
  // to fs without surprise. Inside a Linux container running over a
  // bind-mounted host FS, auto resolves to poll. The decision is
  // exposed via the watcher's `.mode` property AND emitted on the
  // audit chain as `watcher.mode_auto_decision`.
  var autoDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-auto-"));
  try {
    var autoW = b.watcher.create({
      root:     autoDir,
      mode:     "auto",
      onChange: function () {},
      audit:    false,
    });
    check("watcher auto: mode resolves to fs or poll",
      autoW && (autoW.mode === "fs" || autoW.mode === "poll"));
    autoW.stop();
  } finally {
    try { fs.rmSync(autoDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- config-time validation: remaining bad-shape opts ----
  // These surface at create() synchronously — no fs.watch priming needed.

  // root points at a plain file, not a directory → root-not-dir.
  var fileRootDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-filroot-"));
  try {
    var fileRoot = path.join(fileRootDir, "iam-a-file.txt");
    fs.writeFileSync(fileRoot, "not a dir");
    var threwFR = null;
    try { b.watcher.create({ root: fileRoot }); } catch (e) { threwFR = e; }
    check("watcher.create: root that is a file throws root-not-dir",
      threwFR && threwFR.code === "watcher/root-not-dir");
  } finally {
    try { fs.rmSync(fileRootDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // pollMaxFiles must be a positive finite integer.
  var threwPMF = null;
  try { b.watcher.create({ root: os.tmpdir(), pollMaxFiles: 0 }); } catch (e) { threwPMF = e; }
  check("watcher.create: pollMaxFiles < 1 throws bad-poll-max-files",
    threwPMF && threwPMF.code === "watcher/bad-poll-max-files");

  threwPMF = null;
  try { b.watcher.create({ root: os.tmpdir(), pollMaxFiles: "lots" }); } catch (e) { threwPMF = e; }
  check("watcher.create: non-number pollMaxFiles throws bad-poll-max-files",
    threwPMF && threwPMF.code === "watcher/bad-poll-max-files");

  // maxPending must be a positive finite number.
  var threwMP = null;
  try { b.watcher.create({ root: os.tmpdir(), maxPending: 0 }); } catch (e) { threwMP = e; }
  check("watcher.create: maxPending < 1 throws bad-max-pending",
    threwMP && threwMP.code === "watcher/bad-max-pending");

  threwMP = null;
  try { b.watcher.create({ root: os.tmpdir(), maxPending: Infinity }); } catch (e) { threwMP = e; }
  check("watcher.create: non-finite maxPending throws bad-max-pending",
    threwMP && threwMP.code === "watcher/bad-max-pending");

  // onDelete + onError are validated the same way as onChange.
  var threwHook = null;
  try { b.watcher.create({ root: os.tmpdir(), onDelete: 42 }); } catch (e) { threwHook = e; }
  check("watcher.create: non-function onDelete throws bad-hook",
    threwHook && threwHook.code === "watcher/bad-hook");

  threwHook = null;
  try { b.watcher.create({ root: os.tmpdir(), onError: {} }); } catch (e) { threwHook = e; }
  check("watcher.create: non-function onError throws bad-hook",
    threwHook && threwHook.code === "watcher/bad-hook");

  // ---- ignore-pattern parse-time guards ----

  // A `*` glob whose literal pieces contain a path separator is refused
  // (path separators only legal in the trailing dir/** prefix form).
  var threwSep = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: ["foo*/bar"] }); } catch (e) { threwSep = e; }
  check("watcher.create: glob with mid-pattern path separator throws bad-ignore",
    threwSep && threwSep.code === "watcher/bad-ignore");

  // Pattern length cap.
  var threwLen = null;
  var longPat = new Array(300).join("a") + "*";
  try { b.watcher.create({ root: os.tmpdir(), ignore: [longPat] }); } catch (e) { threwLen = e; }
  check("watcher.create: over-long ignore pattern throws bad-ignore",
    threwLen && threwLen.code === "watcher/bad-ignore");

  // Wildcard-count cap (17 stars > MAX_IGNORE_STAR_COUNT of 16).
  var threwStar = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: [new Array(18).join("*") + "x"] }); }
  catch (e) { threwStar = e; }
  check("watcher.create: too-many-wildcard ignore pattern throws bad-ignore",
    threwStar && threwStar.code === "watcher/bad-ignore");

  // Non-string ignore entry (a number in the array) → bad-ignore.
  var threwEntry = null;
  try { b.watcher.create({ root: os.tmpdir(), ignore: [123] }); } catch (e) { threwEntry = e; }
  check("watcher.create: non-string ignore entry throws bad-ignore",
    threwEntry && threwEntry.code === "watcher/bad-ignore");

  // ---- ignore-pattern matching across all three shapes (poll-driven,
  // fully deterministic via _flushForTest — no fs.watch priming race) ----
  var globDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-glob-"));
  try {
    var globHits = [];
    var gw = b.watcher.create({
      root:           globDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      // basename glob (suffix), prefix glob, multi-star glob, exact match.
      ignore:         ["*.tmp", "cache-*", "a*b*c.dat", "exact-ignore.txt"],
      onChange:       function (e) { globHits.push(e.relativePath); },
      audit:          false,
    });
    await gw.ready;
    fs.writeFileSync(path.join(globDir, "keep.txt"), "x");           // not ignored → fires
    fs.writeFileSync(path.join(globDir, "scratch.tmp"), "x");        // *.tmp
    fs.writeFileSync(path.join(globDir, "cache-abc"), "x");          // cache-*
    fs.writeFileSync(path.join(globDir, "aXXbYYc.dat"), "x");        // a*b*c.dat
    fs.writeFileSync(path.join(globDir, "exact-ignore.txt"), "x");   // exact
    fs.writeFileSync(path.join(globDir, "notcache.txt"), "x");       // NOT cache-* → fires
    await helpers.waitUntil(async function () {
      await gw._flushForTest();
      return globHits.indexOf("keep.txt") !== -1;
    }, { label: "watcher glob: keep.txt onChange" });

    check("watcher ignore: non-matching file fires onChange",
      globHits.indexOf("keep.txt") !== -1 && globHits.indexOf("notcache.txt") !== -1);
    check("watcher ignore: *.tmp suffix glob suppresses",
      globHits.indexOf("scratch.tmp") === -1);
    check("watcher ignore: cache-* prefix glob suppresses",
      globHits.indexOf("cache-abc") === -1);
    check("watcher ignore: a*b*c.dat multi-star glob suppresses",
      globHits.indexOf("aXXbYYc.dat") === -1);
    check("watcher ignore: exact-match ignore suppresses (poll)",
      globHits.indexOf("exact-ignore.txt") === -1);
    gw.stop();
  } finally {
    try { fs.rmSync(globDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- poll: pre-existing files establish the baseline silently ----
  // Files present at create() must NOT fire onChange on the first tick
  // (matches fs.watch semantics — you observe changes after start).
  var baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-base-"));
  try {
    fs.writeFileSync(path.join(baseDir, "pre-existing.txt"), "old");
    var baseHits = [];
    var bw = b.watcher.create({
      root:           baseDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      onChange:       function (e) { baseHits.push(e.relativePath); },
      audit:          false,
    });
    // One tick over an unchanged tree — no events for the baseline file.
    await bw.ready;
    await bw._flushForTest();
    check("watcher poll: pre-existing file does not fire on first tick",
      baseHits.indexOf("pre-existing.txt") === -1);

    // A brand-new file after start DOES fire.
    fs.writeFileSync(path.join(baseDir, "fresh.txt"), "new");
    await helpers.waitUntil(async function () {
      await bw._flushForTest();
      return baseHits.indexOf("fresh.txt") !== -1;
    }, { label: "watcher poll: fresh.txt after baseline" });
    check("watcher poll: post-start create fires onChange", baseHits.indexOf("fresh.txt") !== -1);
    bw.stop();
  } finally {
    try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- poll: directory create emits type="dir"; nested delete + dir
  // delete both surface via the snapshot diff ----
  var dirDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-dir-"));
  try {
    var dirChanges = [];
    var dirDeletes = [];
    var dw = b.watcher.create({
      root:           dirDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      onChange:       function (e) { dirChanges.push(e); },
      onDelete:       function (e) { dirDeletes.push(e.relativePath); },
      audit:          false,
    });
    await dw.ready;
    fs.mkdirSync(path.join(dirDir, "created-dir"));
    fs.writeFileSync(path.join(dirDir, "created-dir", "child.txt"), "x");
    await helpers.waitUntil(async function () {
      await dw._flushForTest();
      return dirChanges.some(function (e) { return e.relativePath === "created-dir" && e.type === "dir"; });
    }, { label: "watcher poll: created-dir onChange(type=dir)" });
    check("watcher poll: directory create fires onChange type='dir'",
      dirChanges.some(function (e) { return e.relativePath === "created-dir" && e.type === "dir"; }));
    check("watcher poll: nested child create fires onChange type='file'",
      dirChanges.some(function (e) { return e.relativePath === "created-dir/child.txt" && e.type === "file"; }));

    // Remove the whole directory subtree → onDelete for both entries.
    fs.rmSync(path.join(dirDir, "created-dir"), { recursive: true, force: true });
    await helpers.waitUntil(async function () {
      await dw._flushForTest();
      return dirDeletes.indexOf("created-dir") !== -1;
    }, { label: "watcher poll: created-dir onDelete" });
    check("watcher poll: directory delete fires onDelete", dirDeletes.indexOf("created-dir") !== -1);
    check("watcher poll: nested child delete fires onDelete",
      dirDeletes.indexOf("created-dir/child.txt") !== -1);
    dw.stop();
  } finally {
    try { fs.rmSync(dirDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- poll: symlink entries are skipped in the tree walk (never
  // follow an attacker-controlled link out of root). POSIX only ----
  if (process.platform !== "win32") {
    var symDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-sym-"));
    try {
      var symHits = [];
      var symW = b.watcher.create({
        root:           symDir,
        mode:           "poll",
        pollIntervalMs: 1000,
        debounceMs:     5,
        onChange:       function (e) { symHits.push(e.relativePath); },
        audit:          false,
      });
      await symW.ready;
      var symlinkMade = false;
      try {
        fs.symlinkSync(os.tmpdir(), path.join(symDir, "link-out"));
        symlinkMade = true;
      } catch (_e) { /* some sandboxes refuse symlink even on POSIX */ }
      // Also drop a real file so we have a positive control that the
      // tick ran and delivered SOMETHING.
      fs.writeFileSync(path.join(symDir, "real.txt"), "x");
      await helpers.waitUntil(async function () {
        await symW._flushForTest();
        return symHits.indexOf("real.txt") !== -1;
      }, { label: "watcher poll: real.txt control" });
      if (symlinkMade) {
        check("watcher poll: symlink entry skipped in walk",
          symHits.indexOf("link-out") === -1);
      } else {
        helpers.unavailable("watcher poll: symlink entry skipped (skipped — symlink unavailable)");
      }
      symW.stop();
    } finally {
      try { fs.rmSync(symDir, { recursive: true, force: true }); } catch (_e) {}
    }
  }

  // ---- maxPending overflow: too many distinct pending paths trips the
  // safety net → onError(watcher/overflow) + self-stop, dropping further
  // events. Deterministic via the synchronous poll tick ----
  var ovDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-ov-"));
  try {
    var ovErrs = [];
    var ovHits = [];
    var ow = b.watcher.create({
      root:           ovDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      maxPending:     2,
      onChange:       function (e) { ovHits.push(e.relativePath); },
      onError:        function (e) { ovErrs.push(e); },
      audit:          false,
    });
    await ow.ready;
    // Create more distinct new files than maxPending in a single tick.
    for (var oi = 0; oi < 5; oi += 1) {
      fs.writeFileSync(path.join(ovDir, "ov-" + oi + ".txt"), "x");
    }
    await ow._flushForTest();   // one tick enqueues → overflow
    check("watcher: maxPending overflow surfaces onError(watcher/overflow)",
      ovErrs.some(function (e) { return e && e.code === "watcher/overflow"; }));

    // Post-overflow the watcher self-stopped; a later change is dropped.
    ovHits.length = 0;
    fs.writeFileSync(path.join(ovDir, "after-stop.txt"), "x");
    await ow._flushForTest();
    check("watcher: overflow self-stops — later events dropped",
      ovHits.indexOf("after-stop.txt") === -1);
    ow.stop();   // idempotent after self-stop
  } finally {
    try { fs.rmSync(ovDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- poll: running-tick pollMaxFiles overflow routes through onError
  // (distinct from the first-walk overflow in testReadyContract, which
  // rejects ready with watcher/start-failed) ----
  var tickCapDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-tickcap-"));
  try {
    var tickErrs = [];
    var tw = b.watcher.create({
      root:           tickCapDir,   // starts empty → initial walk under cap
      mode:           "poll",
      pollIntervalMs: 1000,
      pollMaxFiles:   1,
      onChange:       function () {},
      onError:        function (e) { tickErrs.push(e); },
      audit:          false,
    });
    // Now blow past the cap so the NEXT tick's walk throws.
    await tw.ready;
    fs.writeFileSync(path.join(tickCapDir, "t1.txt"), "x");
    fs.writeFileSync(path.join(tickCapDir, "t2.txt"), "x");
    await tw._flushForTest();
    check("watcher poll: running-tick pollMaxFiles overflow surfaces onError(poll-overflow)",
      tickErrs.some(function (e) { return e && e.code === "watcher/poll-overflow"; }));
    tw.stop();
  } finally {
    try { fs.rmSync(tickCapDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- operator hooks that throw must not crash dispatch ----
  var throwDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-throw-"));
  try {
    var afterChange = [];
    var thw = b.watcher.create({
      root:           throwDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      onChange:       function (e) {
        afterChange.push(e.relativePath);
        throw new Error("operator onChange blew up");
      },
      onDelete:       function () { throw new Error("operator onDelete blew up"); },
      audit:          false,
    });
    await thw.ready;
    fs.writeFileSync(path.join(throwDir, "boom.txt"), "x");
    await helpers.waitUntil(async function () {
      await thw._flushForTest();
      return afterChange.indexOf("boom.txt") !== -1;
    }, { label: "watcher: throwing onChange still dispatched" });
    check("watcher: throwing onChange hook does not crash dispatch",
      afterChange.indexOf("boom.txt") !== -1);

    // A second, distinct change still dispatches (proves dispatch loop
    // survived the earlier throw).
    fs.writeFileSync(path.join(throwDir, "boom2.txt"), "x");
    await helpers.waitUntil(async function () {
      await thw._flushForTest();
      return afterChange.indexOf("boom2.txt") !== -1;
    }, { label: "watcher: dispatch survives prior hook throw" });
    check("watcher: dispatch continues after a hook throw",
      afterChange.indexOf("boom2.txt") !== -1);

    // Deleting the file drives the throwing onDelete — must not crash.
    fs.unlinkSync(path.join(throwDir, "boom.txt"));
    var delThrewCrash = false;
    try {
      await helpers.waitUntil(async function () {
        await thw._flushForTest();
        // We can't observe onDelete's arg (it throws), but reaching here
        // without an unhandled exception is the assertion.
        return true;
      }, { label: "watcher: throwing onDelete tolerated", timeoutMs: 1000 });
    } catch (_e) { delThrewCrash = true; }
    check("watcher: throwing onDelete hook does not crash dispatch", !delThrewCrash);
    thw.stop();
  } finally {
    try { fs.rmSync(throwDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- onError hook that itself throws must not crash the watcher ----
  // Drive the overflow path with an onError that throws; _safeError wraps
  // the operator callback in try/catch so the throw is swallowed.
  var errThrowDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-errthrow-"));
  try {
    var reachedAfter = false;
    var ew = b.watcher.create({
      root:           errThrowDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      maxPending:     1,
      onChange:       function () {},
      onError:        function () { throw new Error("operator onError blew up"); },
      audit:          false,
    });
    await ew.ready;
    fs.writeFileSync(path.join(errThrowDir, "e1.txt"), "x");
    fs.writeFileSync(path.join(errThrowDir, "e2.txt"), "x");
    fs.writeFileSync(path.join(errThrowDir, "e3.txt"), "x");
    await ew._flushForTest();   // overflow → _safeError → onError throws → swallowed
    reachedAfter = true;
    check("watcher: throwing onError hook does not crash the watcher", reachedAfter);
    ew.stop();
  } finally {
    try { fs.rmSync(errThrowDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- debounce: one observed change produces exactly one dispatch, and
  // a same-tick modification (size/mtime delta) re-fires on the next tick ----
  var coalDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-coal-"));
  try {
    var coalCount = 0;
    var cw = b.watcher.create({
      root:           coalDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      onChange:       function (e) { if (e.relativePath === "c.txt") coalCount += 1; },
      audit:          false,
    });
    await cw.ready;              // baseline (empty tree)
    coalCount = 0;

    fs.writeFileSync(path.join(coalDir, "c.txt"), "one");
    await helpers.waitUntil(async function () {
      await cw._flushForTest();
      return coalCount >= 1;
    }, { label: "watcher debounce: c.txt first dispatch" });
    check("watcher: a single observed change dispatches exactly one onChange",
      coalCount === 1);

    // No further change → no further dispatch across extra ticks (the
    // snapshot diff is empty, so nothing re-enqueues).
    await cw._flushForTest();
    await cw._flushForTest();
    check("watcher: an unchanged tree re-tick fires no onChange", coalCount === 1);

    // A real modification (content grows → size + mtime differ) re-fires.
    fs.writeFileSync(path.join(coalDir, "c.txt"), "one-two-three");
    await helpers.waitUntil(async function () {
      await cw._flushForTest();
      return coalCount >= 2;
    }, { label: "watcher debounce: c.txt modify re-dispatch" });
    check("watcher: a subsequent modification re-fires onChange", coalCount === 2);
    cw.stop();
  } finally {
    try { fs.rmSync(coalDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- #505: ignore-pattern caps are exported so a consumer pre-filtering
  // operator patterns aligns with what create() enforces, instead of pinning
  // hand-copied mirror constants that silently drift on an upstream refresh ----
  check("watcher: MAX_IGNORE_PATTERN_LEN exported and matches the enforced cap",
    typeof b.watcher.MAX_IGNORE_PATTERN_LEN === "number" &&
    b.watcher.MAX_IGNORE_PATTERN_LEN === 256);
  check("watcher: MAX_IGNORE_STAR_COUNT exported and matches the enforced cap",
    typeof b.watcher.MAX_IGNORE_STAR_COUNT === "number" &&
    b.watcher.MAX_IGNORE_STAR_COUNT === 16);
  // The exported caps must actually gate create() (a pattern one under the cap
  // is accepted; one over is refused) so a pre-filter that trusts them agrees.
  var underCap = new Array(b.watcher.MAX_IGNORE_PATTERN_LEN).join("a") + "*"; // len = cap
  var overCap  = new Array(b.watcher.MAX_IGNORE_PATTERN_LEN + 2).join("a") + "*";
  var threwUnder = null, threwOver = null;
  var lengthCapDir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-watch-cap-"));
  try {
    try { var uw = b.watcher.create({ root: lengthCapDir, ignore: [underCap], onChange: function () {} }); uw.stop(); }
    catch (e) { threwUnder = e; }
    try { b.watcher.create({ root: lengthCapDir, ignore: [overCap], onChange: function () {} }); }
    catch (e) { threwOver = e; }
  } finally {
    try { fs.rmSync(lengthCapDir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
  check("watcher: pattern at the exported length cap is accepted",
    threwUnder === null, threwUnder && (threwUnder.code + " " + threwUnder.message));
  check("watcher: pattern over the exported length cap is refused",
    threwOver && threwOver.code === "watcher/bad-ignore");

  // ---- #508: ignoreCaseFold folds the walk-prune identically to a
  // case-insensitive consumer's own filter, so an on-disk 'Node_Modules' is
  // pruned by a 'node_modules/**' ignore (else the walk stats the whole
  // subtree toward pollMaxFiles and can overflow into the degraded state) ----
  var cfDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-casefold-"));
  try {
    var cfHits = [];
    var cfW = b.watcher.create({
      root:           cfDir,
      mode:           "poll",
      pollIntervalMs: 1000,
      debounceMs:     5,
      ignore:         ["node_modules/**", "*.log", "exact-ignore.txt"],
      ignoreCaseFold: true,
      onChange:       function (e) { cfHits.push(e.relativePath); },
      audit:          false,
    });
    await cfW.ready;
    fs.mkdirSync(path.join(cfDir, "Node_Modules"));
    fs.writeFileSync(path.join(cfDir, "Node_Modules", "pkg.js"), "x"); // prefix ignore, case-folded
    fs.writeFileSync(path.join(cfDir, "App.LOG"), "x");                // glob ignore, case-folded
    fs.writeFileSync(path.join(cfDir, "Exact-Ignore.TXT"), "x");       // exact ignore, case-folded
    fs.writeFileSync(path.join(cfDir, "keep.txt"), "x");               // NOT ignored → fires (control)
    await helpers.waitUntil(async function () {
      await cfW._flushForTest();
      return cfHits.indexOf("keep.txt") !== -1;
    }, { label: "watcher casefold: keep.txt control" });
    check("watcher ignoreCaseFold: case-different dir pruned by prefix ignore",
      cfHits.indexOf("Node_Modules/pkg.js") === -1);
    check("watcher ignoreCaseFold: case-different basename pruned by glob ignore",
      cfHits.indexOf("App.LOG") === -1);
    check("watcher ignoreCaseFold: case-different name pruned by exact ignore",
      cfHits.indexOf("Exact-Ignore.TXT") === -1);
    cfW.stop();
  } finally {
    try { fs.rmSync(cfDir, { recursive: true, force: true }); } catch (_e) {}
  }
  // ...and case-fold is opt-in: without it, a case-different name is NOT pruned
  // (default stays case-sensitive so existing consumers are unaffected).
  var csDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-casesens-"));
  try {
    var csHits = [];
    var csW = b.watcher.create({
      root: csDir, mode: "poll", pollIntervalMs: 1000, debounceMs: 5,
      ignore: ["node_modules/**"],
      onChange: function (e) { csHits.push(e.relativePath); }, audit: false,
    });
    await csW.ready;
    fs.mkdirSync(path.join(csDir, "Node_Modules"));
    fs.writeFileSync(path.join(csDir, "Node_Modules", "pkg.js"), "x");
    await helpers.waitUntil(async function () {
      await csW._flushForTest();
      return csHits.indexOf("Node_Modules/pkg.js") !== -1;
    }, { label: "watcher case-sensitive default: Node_Modules NOT pruned" });
    check("watcher: default (no ignoreCaseFold) stays case-sensitive",
      csHits.indexOf("Node_Modules/pkg.js") !== -1);
    csW.stop();
  } finally {
    try { fs.rmSync(csDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // ---- #506: a lost ROOT (unmounted volume / deleted root) surfaces a
  // DISTINCT root-lost signal, not an empty snapshot that diffs as a delete of
  // every tracked entry (a mass-delete a consumer can't distinguish from a real
  // rm -rf) ----
  var rlDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-rootlost-"));
  var rlDeletes = [];
  var rlErrs = [];
  var rlW = b.watcher.create({
    root:           rlDir,
    mode:           "poll",
    pollIntervalMs: 1000,
    debounceMs:     5,
    onChange:       function () {},
    onDelete:       function (e) { rlDeletes.push(e.relativePath); },
    onError:        function (e) { rlErrs.push(e); },
    audit:          false,
  });
  await rlW.ready;
  fs.writeFileSync(path.join(rlDir, "one.txt"), "x");
  fs.writeFileSync(path.join(rlDir, "two.txt"), "x");
  await rlW._flushForTest();    // one.txt and two.txt are now tracked
  rlDeletes.length = 0;
  // Remove the ROOT out from under the watcher (models an unmounted volume).
  fs.rmSync(rlDir, { recursive: true, force: true });
  await rlW._flushForTest();    // tick over an unreadable root
  check("watcher: a lost root surfaces watcher/root-lost via onError",
    rlErrs.some(function (e) { return e && e.code === "watcher/root-lost"; }));
  check("watcher: a lost root does NOT mass-delete every tracked entry",
    rlDeletes.indexOf("one.txt") === -1 && rlDeletes.indexOf("two.txt") === -1);
  rlW.stop();

  // ---- #507: a dead native FSWatcher handle (EPERM after the watched root is
  // deleted/recreated on Windows) is classified FATAL, so a wrapper can tell
  // change detection has permanently stopped rather than treating it as a
  // transient blip ----
  var hdDir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-handledead-"));
  try {
    var hdErrs = [];
    var hdW = b.watcher.create({
      root:     hdDir,
      mode:     "fs",
      onChange: function () {},
      onError:  function (e) { hdErrs.push(e); },
      audit:    false,
    });
    // Drive the native-backend error path via the test seam (the real trigger —
    // the OS killing the handle — isn't deterministically reproducible).
    var eperm = new Error("EPERM: operation not permitted, watch"); eperm.code = "EPERM";
    hdW._simulateBackendErrorForTest(eperm);
    check("watcher: a handle-dead backend error is classified fatal for consumers",
      hdErrs.some(function (e) { return e && e.fatal === true && e.code === "watcher/handle-dead"; }));
    check("watcher: the classified handle-dead error carries the underlying cause",
      hdErrs.some(function (e) { return e && e.cause && e.cause.code === "EPERM"; }));
    hdW.stop();
  } finally {
    try { fs.rmSync(hdDir, { recursive: true, force: true }); } catch (_e) {}
  }

  // Auto-mode when the kernel's mount table cannot be read.
  //
  // The probe asks /proc/self/mountinfo which filesystem carries the root, and
  // on a restricted or /proc-less container that question has no answer. The
  // two possible replies are not equally safe. Polling costs stat calls the
  // operator can measure. fs.watch on a filesystem whose inotify chain does not
  // reach the watcher drops events with no error and no signal, so a consumer
  // waiting on a change waits forever and cannot tell why.
  //
  // So "I could not find out" resolves to poll. This used to answer fs, which
  // handed the silent mode to precisely the environment the probe was written
  // for.
  var noEntries = function () { return null; };
  var blindRead = b.watcher._detectAutoModeForTest("/srv/app", {
    platform: "linux", readEntries: noEntries,
  });
  check("watcher: an unreadable mount table on Linux selects polling, not fs.watch",
    blindRead.mode === "poll" && blindRead.reason === "no-mountinfo",
    JSON.stringify(blindRead));

  var noMatch = b.watcher._detectAutoModeForTest("/srv/app", {
    platform: "linux", readEntries: function () { return []; },
  });
  check("watcher: an empty mount table is unknown too, so it also polls",
    noMatch.mode === "poll", JSON.stringify(noMatch));

  // A mount table that DOES describe the root, on a filesystem inotify serves,
  // still picks fs.watch. Without this the two checks above would pass on a
  // probe that had simply been hardcoded to poll, which would answer the
  // correctness question by throwing the cheap mode away for everyone.
  var known = b.watcher._detectAutoModeForTest("/srv/app", {
    platform: "linux",
    readEntries: function () {
      return [{ mountPoint: "/", fstype: "ext4", root: "/" }];
    },
  });
  check("watcher: a known local filesystem still takes the native backend",
    known.mode === "fs" && known.fsType === "ext4", JSON.stringify(known));

  // The container probe reads "/.dockerenv", which is a path only Linux can
  // answer: on Windows a leading slash is drive-relative, so a direct read
  // there asks whether C:\.dockerenv exists. It is reached below the non-Linux
  // return, and it goes through the injected reader anyway — the ordering
  // should not be the only thing holding it up.
  // A bind mount inside a container is the case the marker decides: inotify
  // chains across the host/guest boundary unreliably, so it polls. The same
  // bind mount outside a container keeps the native backend, which is what
  // makes the marker — and therefore the reader that answers it — load-bearing.
  var bindEntries = function () {
    return [{ mountPoint: "/srv", fstype: "ext4", root: "/exported/app" }];
  };
  var containerProbes = [];
  var inContainer = b.watcher._detectAutoModeForTest("/srv/app", {
    platform: "linux",
    exists: function (p) { containerProbes.push(p); return true; },
    readEntries: bindEntries,
  });
  check("watcher: the container marker is read through the injected reader",
    containerProbes.length === 1 && containerProbes[0] === "/.dockerenv",
    JSON.stringify(containerProbes));
  check("watcher: a bind mount inside a container polls rather than trusting inotify",
    inContainer.inContainer === true && inContainer.mode === "poll" &&
    inContainer.reason === "container-bind-mount", JSON.stringify(inContainer));

  // Control: the identical mount table with the marker absent keeps fs.watch,
  // so the check above turns on the probe's answer and not on the mount shape.
  var notContainer = b.watcher._detectAutoModeForTest("/srv/app", {
    platform: "linux",
    exists: function () { return false; },
    readEntries: bindEntries,
  });
  check("watcher: the same bind mount outside a container keeps the native backend",
    notContainer.inContainer === false && notContainer.mode === "fs",
    JSON.stringify(notContainer));

  // A non-Linux host never reaches the probe at all.
  var win = b.watcher._detectAutoModeForTest("C:\\srv\\app", {
    platform: "win32",
    exists: function () { throw new Error("the container marker was probed on win32"); },
    readEntries: function () { throw new Error("mountinfo was read on win32"); },
  });
  check("watcher: win32 answers from the platform alone, probing nothing",
    win.mode === "fs" && win.reason === "non-linux-host", JSON.stringify(win));

  await _testBothBackendsHoldTheProcessOpen();
}

// fs.watch keeps the process alive and the poll backend's interval was
// unref'd, so a program whose only work was watching kept running on a local
// disk and exited straight away on a bind mount, an NFS or an SMB mount, which
// is where mode "auto" picks poll. Driven as a child process, because process
// lifetime is the claim.
async function _testBothBackendsHoldTheProcessOpen() {
  var childProcess = require("node:child_process");
  var REPO = path.resolve(__dirname, "..", "..");

  // The watcher module alone, not the whole framework: loading index.js in a
  // child takes long enough over a bind mount under runner contention that
  // the wait below timed out in the container while the host passed.
  function _spawnWatching(mode, dir) {
    return childProcess.spawn(process.execPath, ["-e",
      "var watcher = require(" + JSON.stringify(path.join(REPO, "lib", "watcher.js")) + ");" +
      "watcher.create({ root: " + JSON.stringify(dir) + ", mode: " +
      JSON.stringify(mode) + ", audit: false, pollIntervalMs: 50 });" +
      "process.stdout.write('created\\n');"
    ], { cwd: REPO, stdio: ["ignore", "pipe", "pipe"] });
  }

  // One scope per mode: `var` is function-scoped, so a shared `exited` set by
  // killing the first child made the second read as already gone.
  async function _checkMode(mode) {
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), "watcher-life-"));
    var child = _spawnWatching(mode, dir);
    var state = { exited: false, ready: false, stderr: "" };
    child.stdout.on("data", function (c) {
      if (String(c).indexOf("created") !== -1) state.ready = true;
    });
    child.stderr.on("data", function (c) { state.stderr += String(c); });
    child.on("exit", function () { state.exited = true; });
    try {
      await helpers.waitUntil(function () { return state.ready || state.exited; },
        { timeoutMs: 20000, label: "watcher: the " + mode + " child created its watcher" });
      check("the " + mode + " child created its watcher",
        state.ready === true, state.stderr.slice(0, 200));
      // It has nothing left to do. A backend that does not hold the loop open
      // exits here within a tick or two.
      await helpers.passiveObserve(600,
        "watcher: the " + mode + " child stays alive with only a watcher open");
      check("the " + mode + " backend keeps the process alive",
        state.exited === false, "exited=" + state.exited);
    } finally {
      try { child.kill(); } catch (_e) { /* best-effort */ }
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
    }
  }

  await _checkMode("poll");
  await _checkMode("fs");
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[watcher] OK"); },
    function (e) { console.error(e); process.exit(1); }
  );
}
