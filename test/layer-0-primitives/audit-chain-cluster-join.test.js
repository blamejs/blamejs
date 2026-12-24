// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * A node that writes audit and consent rows before `cluster.init` has two
 * chains: one in its local database and one in the external database. Each chain
 * keeps its own counter and its own links. A chain whose first counter is above
 * 1 can be exported, archived and purged.
 */

var helpers = require("../helpers");
var b              = helpers.b;
var fs             = helpers.fs;
var os             = helpers.os;
var path           = helpers.path;
var check          = helpers.check;
var setupTestDb    = helpers.setupTestDb;
var teardownTestDb = helpers.teardownTestDb;

var PASS = Buffer.from("audit-bundle-passphrase-not-secret-1234567890", "utf8");

function _tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-chain-join-")); }

async function _code(fn) {
  try { await fn(); return null; } catch (e) { return e.code || e.message; }
}

async function _join(driver) {
  b.externalDb.init({ backends: { ops: {
    connect: driver.connect, query: driver.query, close: driver.close, dialect: "sqlite",
  } } });
  await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "sqlite" });
  await b.audit.flush();
  await _init("leader");
}

async function _leave() {
  await b.audit.flush();
  await b.cluster.shutdown();
  b.cluster._resetForTest();
  await b.externalDb.shutdown();
}

function _grant(subjectId) {
  return b.consent.grant({ subjectId: subjectId, purpose: "marketing.email", lawfulBasis: "consent", channel: "ui" });
}

async function _rows(driver, table) {
  var client = await driver.connect();
  var out = await driver.query(client, "SELECT * FROM " + table + " ORDER BY monotonicCounter ASC", []);
  return out.rows;
}

async function testCountersFollowTheDatabase() {
  var tmpDir = _tmp();
  b.cluster._resetForTest();
  await setupTestDb(tmpDir);
  var driver = helpers._makeSqliteDriver(path.join(tmpDir, "ops.db"));
  try {
    for (var i = 0; i < 5; i++) await b.audit.record({ action: "system.boot", outcome: "success" });
    for (var g = 0; g < 3; g++) await _grant("local-" + g);

    await _join(driver);
    await b.audit.record({ action: "system.boot", outcome: "success" });
    var first = await _grant("cluster-0");
    var audited = await _rows(driver, "_blamejs_audit_log");
    check("audit: the first row in the external database is number 1",
      Number(audited[0].monotonicCounter) === 1, audited[0].monotonicCounter);
    check("audit: and it links to nothing", audited[0].prevHash === b.auditChain.ZERO_HASH);
    check("consent: the first row in the external database is number 1",
      first.monotonicCounter === 1 && first.prevHash === b.auditChain.ZERO_HASH, first.monotonicCounter);
    for (var c = 1; c < 5; c++) await _grant("cluster-" + c);
    await _leave();

    var back = await _grant("local-3");
    check("consent: back on the local database, its own counter continues", back.monotonicCounter === 4, back.monotonicCounter);

    await _join(driver);
    var rejoined = null;
    var refused = await _code(async function () { rejoined = await _grant("cluster-5"); });
    check("consent: the first grant after rejoining succeeds", refused === null, refused);
    check("consent: and continues the external database's counter",
      rejoined !== null && rejoined.monotonicCounter === 6, rejoined && rejoined.monotonicCounter);
    await b.audit.flush();
    var auditOk = await b.audit.verify({});
    var consentOk = await b.auditChain.verifyChain(b.clusterStorage.executeAll, "consent_log");
    check("audit: the external chain verifies", auditOk.ok === true, auditOk.reason);
    check("consent: the external chain verifies", consentOk.ok === true, consentOk.reason);
    await _leave();
  } finally {
    b.cluster._resetForTest();
    try { await b.externalDb.shutdown(); } catch (_e) { /* already shut down */ }
    await teardownTestDb(tmpDir);
    driver._close();
  }
}

// The database changes while appends are queued, so each one is written to the
// database in use at the time, with that database's counter and link.
async function testAppendsInFlightDuringTheJoin() {
  var tmpDir = _tmp();
  b.cluster._resetForTest();
  await setupTestDb(tmpDir);
  var driver = helpers._makeSqliteDriver(path.join(tmpDir, "ops.db"));
  try {
    for (var i = 0; i < 4; i++) await _grant("before-" + i);
    b.externalDb.init({ backends: { ops: {
      connect: driver.connect, query: driver.query, close: driver.close, dialect: "sqlite",
    } } });
    await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "sqlite" });
    var joined = false;
    var joining = _init("leader")
      .then(function () { joined = true; });
    var failures = [];
    var written = 0;
    while (!joined) {
      var batch = [];
      for (var k = 0; k < 4; k++) batch.push(_grant("during-" + written + "-" + k));
      (await Promise.allSettled(batch)).forEach(function (r) {
        if (r.status === "fulfilled") written += 1;
        else if (r.reason.code !== "cluster/not-leader") failures.push(r.reason.code || r.reason.message);
      });
      await new Promise(function (resolve) { setImmediate(resolve); });
    }
    await joining;
    await _grant("after");
    check("consent: no append fails because the database changed", failures.length === 0, failures.slice(0, 3).join("; "));
    var ok = await b.auditChain.verifyChain(b.clusterStorage.executeAll, "consent_log");
    var stored = await _rows(driver, "_blamejs_consent_log");
    check("consent: the external chain verifies after a join with appends queued",
      ok.ok === true && Number(stored[0].monotonicCounter) === 1, ok.reason + " first=" + stored[0].monotonicCounter);
    await _leave();
  } finally {
    b.cluster._resetForTest();
    try { await b.externalDb.shutdown(); } catch (_e) { /* already shut down */ }
    await teardownTestDb(tmpDir);
    driver._close();
  }
}

function _writerFrom(origin) {
  var hashable = ["_id", "recordedAt", "monotonicCounter", "actorUserId", "actorUserIdHash", "actorIp",
    "actorUserAgent", "actorSessionId", "action", "resourceKind", "resourceId", "resourceIdHash",
    "outcome", "reason", "metadata", "requestId"];
  return b.chainWriter.create({
    table: "audit_log", hashableColumns: hashable,
    columnsForInsert: hashable.concat(["prevHash", "rowHash", "nonce", "fencingToken"]),
    resolveOrigin: function () { return origin; },
  });
}

async function _withChainFrom(origin, fn) {
  var tmpDir = _tmp();
  b.cluster._resetForTest();
  await setupTestDb(tmpDir);
  var driver = helpers._makeSqliteDriver(path.join(tmpDir, "ops.db"));
  try {
    b.externalDb.init({ backends: { ops: {
      connect: driver.connect, query: driver.query, close: driver.close, dialect: "sqlite",
    } } });
    await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "sqlite" });
    await b.audit.flush();
    await _init("leader", { nodeId: "offset-node" });
    var writer = _writerFrom(origin);
    await writer.append({ action: "system.boot", outcome: "success" });
    b.audit._resetForTest();
    for (var i = 0; i < 3; i++) await b.audit.record({ action: "system.boot", outcome: "success" });
    await fn(tmpDir, driver);
  } finally {
    b.cluster._resetForTest();
    try { await b.externalDb.shutdown(); } catch (_e) { /* already shut down */ }
    await teardownTestDb(tmpDir);
    driver._close();
  }
}

async function testChainThatStartsAboveOne() {
  await _withChainFrom({ hash: b.auditChain.ZERO_HASH, counter: 44 }, async function (tmpDir, driver) {
    var stored = await _rows(driver, "_blamejs_audit_log");
    check("the chain under test starts at 45 and links to nothing",
      Number(stored[0].monotonicCounter) === 45 && stored[0].prevHash === b.auditChain.ZERO_HASH,
      stored[0].monotonicCounter);
    check("audit.verify accepts it", (await b.audit.verify({})).ok === true);

    var exportDir = path.join(tmpDir, "export");
    var refused = await _code(function () { return b.auditTools.exportSlice({ out: exportDir, passphrase: PASS }); });
    check("exportSlice refuses it unless told where the chain starts", refused === "audit-tools/no-predecessor", refused);
    refused = await _code(function () {
      return b.auditTools.exportSlice({ out: exportDir, passphrase: PASS, chainStartsAt: 44 });
    });
    check("exportSlice refuses a start that is not the first row", refused === "audit-tools/no-predecessor", refused);
    for (var bad of [0, 1.5, "45", Infinity]) {
      var badValue = bad;
      refused = await _code(function () {
        return b.auditTools.exportSlice({ out: exportDir, passphrase: PASS, chainStartsAt: badValue });
      });
      check("chainStartsAt " + JSON.stringify(bad) + " is refused", refused === "audit-tools/bad-opt", refused);
    }
    refused = await _code(function () {
      return b.auditTools.exportSlice({ out: exportDir, passphrase: PASS, chainStartsAt: 45 });
    });
    check("exportSlice exports it from the stated start", refused === null, refused);
    var exported = await b.auditTools.verifyBundle({ in: exportDir, passphrase: PASS });
    check("and the bundle verifies", exported.ok === true, exported.reason);

    await b.audit.checkpoint({});
    var archiveDir = path.join(tmpDir, "archive");
    refused = await _code(function () {
      return b.auditTools.archive({ out: archiveDir, passphrase: PASS, before: Date.now() + 1000, chainStartsAt: 45 });
    });
    check("archive archives it from the stated start", refused === null, refused);
    var purged = [];
    function purge(chainStartsAt) {
      return _code(function () {
        return b.auditTools.purge({
          confirm: true, archive: archiveDir, passphrase: PASS, chainStartsAt: chainStartsAt,
          apply: function (args) { purged.push(args); return { rowsDeleted: 4 }; },
        });
      });
    }
    refused = await purge(undefined);
    check("purge refuses it unless told where the chain starts",
      refused === "audit-tools/non-monotonic-purge" && purged.length === 0, refused);
    refused = await purge(45);
    check("purge accepts the archive as the start of the chain", refused === null && purged.length === 1, refused);
  });
}

// Rows are missing before the first one, and nothing on record explains it.
async function testMissingRowsAreStillRefused() {
  await _withChainFrom({ hash: "ab".repeat(64), counter: 44 }, async function (tmpDir) {
    var refused = await _code(function () {
      return b.auditTools.exportSlice({ out: path.join(tmpDir, "export"), passphrase: PASS, chainStartsAt: 45 });
    });
    check("exportSlice refuses a chain whose first row links to a missing row",
      refused === "audit-tools/no-predecessor", refused);
  });
}

// Every row is deleted behind the framework while the process runs. The rows
// written next link to nothing, and the stored checkpoint covers a row before them.
async function testDeletedHistoryIsStillRefused() {
  await _withChainFrom(null, async function (tmpDir, driver) {
    await b.audit.checkpoint({});
    var client = await driver.connect();
    var triggers = await driver.query(client, "SELECT name FROM sqlite_master WHERE type = 'trigger'", []);
    for (var t of triggers.rows) await driver.query(client, "DROP TRIGGER \"" + t.name + "\"", []);
    await driver.query(client, "DELETE FROM _blamejs_audit_log", []);
    await b.audit.record({ action: "system.boot", outcome: "success" });
    await b.audit.checkpoint({});
    var stored = await _rows(driver, "_blamejs_audit_log");
    var first = Number(stored[0].monotonicCounter);
    check("the row written after the deletion links to nothing",
      first > 1 && stored[0].prevHash === b.auditChain.ZERO_HASH, first);
    for (var verb of ["exportSlice", "archive"]) {
      for (var start of [undefined, first]) {
        var name = verb;
        var opts = { out: path.join(tmpDir, verb + "-" + start), passphrase: PASS, chainStartsAt: start };
        if (verb === "archive") opts.before = Date.now() + 1000;
        var args = opts;
        var refused = await _code(function () { return b.auditTools[name](args); });
        check(verb + " refuses a deleted history, chainStartsAt " + start,
          refused === "audit-tools/no-predecessor", refused);
      }
    }
  });
}

// Grants are issued until the moment the node changes databases, so one is
// written locally and finishes after the change.
async function testJoinWithAGrantFinishing() {
  await _withLocalNode(async function (driver) {
    for (var i = 0; i < 5; i++) await _grant("local-" + i);
    var pending = [];
    var refused = _code(function () { return _init("leader"); });
    while (!b.cluster.isClusterMode()) {
      pending.push(_code(_grant.bind(null, "straddle-" + pending.length)));
      await Promise.resolve();
    }
    refused = await refused;
    check("cluster.init succeeds while a local grant is finishing", refused === null, refused);
    await Promise.allSettled(pending);
    await _grant("after");
    var stored = await _rows(driver, "_blamejs_consent_log");
    var tip = await _rows(driver, "_blamejs_consent_log c JOIN _blamejs_consent_tip t ON c.monotonicCounter = t.atMonotonicCounter AND c.rowHash = t.rowHash");
    check("the consent tip names a row of the external chain", tip.length === 1, "rows=" + stored.length);
  });
}

// Only a leader writes to the external database, including appends that were
// already queued when the node joined or shut down.
async function testQueuedAppendsNeedTheLease() {
  await _withLocalNode(async function (driver) {
    var pending = [];
    var joining = _init("follower");
    while (!b.cluster.isClusterMode()) {
      for (var i = 0; i < 20; i++) pending.push(_code(_grant.bind(null, "follower-" + pending.length)));
      await new Promise(function (resolve) { setImmediate(resolve); });
    }
    await joining;
    await Promise.allSettled(pending);
    check("a node that joins as a follower writes no consent row to the external database",
      (await _rows(driver, "_blamejs_consent_log")).length === 0);
  });
  await _withLocalNode(async function () {
    await _init("leader");
    await _grant("before");
    var pending = [];
    for (var i = 0; i < 20; i++) pending.push(_grant("shutdown-" + i));
    var settling = Promise.allSettled(pending);
    await b.cluster.shutdown();
    var settled = await settling;
    var refused = settled.filter(function (r) { return r.status === "rejected"; });
    check("grants queued behind a shutdown are refused, not written locally",
      refused.length > 0 && refused.every(function (r) { return /leader|terminat/i.test(r.reason.code + r.reason.message); }) &&
      b.db.prepare("SELECT count(*) AS n FROM consent_log").get().n === 0,
      refused.length + " refused, " + b.db.prepare("SELECT count(*) AS n FROM consent_log").get().n + " local");
  });
}

// The lease takes a while to arrive. Consent rows queued before it, and audit
// events emitted while it is pending, are written once the node is the leader.
async function testRowsWaitForTheFirstLease() {
  var leasePending = null;
  await _withLocalNode(async function (driver) {
    var release;
    leasePending = new Promise(function (resolve) { release = resolve; });
    var joining = _init("leader");
    var pending = [];
    while (!b.cluster.isClusterMode()) {
      for (var i = 0; i < 20; i++) pending.push(_code(_grant.bind(null, "queued-" + pending.length)));
      await new Promise(function (resolve) { setImmediate(resolve); });
    }
    check("the node has no lease yet", b.cluster.isLeader() === false);
    for (var e = 0; e < 10; e++) b.audit.emit({ action: "system.boot", outcome: "success", metadata: { waiting: e } });
    var flushed = b.audit.flush();
    await helpers.passiveObserve(100, "appends wait for the pending lease");
    release();
    leasePending = null;
    await joining;
    var refused = (await Promise.all(pending)).filter(Boolean);
    check("no queued consent row is refused while the first lease is pending", refused.length === 0,
      refused.length + " refused: " + refused[0]);
    await flushed;
    await b.audit.flush();
    var booted = (await _rows(driver, "_blamejs_audit_log")).filter(function (r) { return r.action === "system.boot"; });
    check("audit events emitted while the first lease is pending are stored", booted.length === 10, booted.length);
    var ok = await b.consent.verify();
    check("the external consent chain verifies", ok.ok === true, ok.reason);
  }, function (sql) { return b.cluster.isClusterMode() && /_blamejs_leader/.test(sql) ? leasePending : null; });
}

// The first counter read after a join fails; the next append reads it again.
async function testCounterReadFailureIsNotRemembered() {
  var failing = false;
  await _withLocalNode(async function () {
    await _grant("local");
    await _init("leader");
    failing = true;
    var refused = await _code(function () { return _grant("during-outage"); });
    check("a grant fails while the counter cannot be read", refused !== null, refused);
    failing = false;
    var row = null;
    refused = await _code(async function () { row = await _grant("after-outage"); });
    check("the next grant succeeds once the database answers", refused === null && row.monotonicCounter === 1, refused);
  }, function (sql) {
    if (failing && /MAX\(/i.test(sql) && /consent_log/.test(sql)) {
      throw Object.assign(new Error("read failed"), { code: "BACKEND_DOWN" });
    }
  });
}

// The lease outlasts a jump of the system clock, so no check depends on it.
var LEASE_TTL_MS = b.constants.TIME.minutes(10);

function _init(role, extra) {
  return b.cluster.init(Object.assign({
    nodeId: "join-node", role: role, leaseTtl: LEASE_TTL_MS,
    externalDbBackend: "ops", dialect: "sqlite",
  }, extra));
}

// A lease provider whose acquire and renew calls the test controls.
function _provider(calls) {
  function lease() {
    return { nodeId: "join-node", fencingToken: 1, expiresAt: Date.now() + LEASE_TTL_MS };
  }
  return {
    released:     [],
    acquireLease: async function () { if (calls.acquire) await calls.acquire(); return lease(); },
    renewLease:   async function () { if (calls.renew) await calls.renew(); return lease(); },
    releaseLease: async function (held) { this.released.push(held.fencingToken); },
    currentLeader: async function () { return null; },
  };
}

function _gate() {
  var gate = {};
  gate.opened = new Promise(function (resolve) { gate.open = resolve; });
  return gate;
}

// The wait for the first lease ends at shutdown, and after one heartbeat
// interval when the provider has not answered.
async function testTheWaitForTheFirstLeaseEnds() {
  await _withLocalNode(async function (driver) {
    var gate = _gate();
    var provider = _provider({ acquire: function () { return gate.opened; } });
    var joining = _code(function () { return _init("leader", { provider: provider }); });
    await helpers.waitUntil(function () { return b.cluster.isClusterMode(); }, { label: "join: node is clustered" });
    var settled = null;
    _code(function () { return b.audit.record({ action: "system.boot", outcome: "success" }); })
      .then(function (code) { settled = code || "written"; });
    await helpers.passiveObserve(50, "join: the append waits for the lease");
    check("an append waits while the lease is pending", settled === null, settled);
    await b.cluster.shutdown();
    await helpers.waitUntil(function () { return settled !== null; }, { label: "join: shutdown ends the wait" });
    check("shutdown refuses the waiting append", settled === "cluster/not-leader", settled);

    var refused = await _within(joining);
    check("cluster.init reports the shutdown without waiting for the provider",
      refused === "cluster/shutdown-during-init", refused);
    gate.open();
    await helpers.waitUntil(function () { return provider.released.length > 0; },
      { label: "join: the late lease is released" });
    check("a lease granted after shutdown is released", provider.released.length === 1, provider.released.length);
    check("and the node does not become the leader", b.cluster.isLeader() === false);
    check("nothing was written", (await _rows(driver, "_blamejs_audit_log")).length === 0);
  });

  await _withLocalNode(async function () {
    var inside = null;
    var provider = _provider({ acquire: async function () {
      inside = await _code(function () { return b.audit.record({ action: "system.boot", outcome: "success" }); });
    } });
    var joined = null;
    _code(function () { return _init("leader", { provider: provider, heartbeatInterval: 1000 }); })
      .then(function (code) { joined = code || "joined"; });
    await helpers.waitUntil(function () { return joined !== null; },
      { timeoutMs: 15000, label: "join: a provider that writes an audit row can finish" });
    check("a provider that writes an audit row does not block the join", joined === "joined", joined);
    check("its own audit row is refused", inside === "cluster/not-leader", inside);
    check("and the node becomes the leader", b.cluster.isLeader() === true);
    await b.cluster.shutdown();
  });
}

function _within(promise) {
  return b.safeAsync.withTimeout(promise, b.constants.TIME.seconds(5), { name: "join" })
    .catch(function (e) { return e.code; });
}

// A node is shut down while its provider prepares the schema.
async function testShutdownDuringTheSchemaStep() {
  await _withLocalNode(async function () {
    var gate = _gate();
    var provider = _provider({});
    provider.ensureSchema = function () { return gate.opened; };
    var joining = _code(function () { return _init("leader", { provider: provider }); });
    var second = await _within(_code(function () { return _init("leader", { provider: _provider({}) }); }));
    check("a second cluster.init is refused while the first prepares the schema",
      second === "cluster/already-initialized", second);
    await b.cluster.shutdown();
    var refused = await _within(joining);
    check("a shutdown during the schema step ends the join", refused === "cluster/shutdown-during-init", refused);
    gate.open();
    await helpers.passiveObserve(50, "join: the schema step finishes after shutdown");
    check("the node does not join afterwards", !b.cluster.isClusterMode() && !b.cluster.isLeader());
  });

  await _withLocalNode(async function () {
    var provider = _provider({});
    provider.ensureSchema = async function () { throw Object.assign(new Error("no schema"), { code: "SCHEMA_DOWN" }); };
    var refused = await _code(function () { return _init("leader", { provider: provider }); });
    check("a failed schema step is reported", refused === "SCHEMA_DOWN", refused);
    refused = await _code(function () { return _init("leader", { provider: _provider({}) }); });
    check("and cluster.init can be called again", refused === null, refused);
    await b.cluster.shutdown();
  });
}

// A node that shuts down and joins again leads and writes.
async function testJoinAgainAfterShutdown() {
  await _withLocalNode(async function (driver) {
    await _init("leader");
    await _grant("first-term");
    await b.cluster.shutdown();
    check("a node that shut down is not the leader", b.cluster.isLeader() === false);
    await _init("leader");
    check("it is the leader after it joins again", b.cluster.isLeader() === true);
    var refused = await _code(function () { return _grant("second-term"); });
    check("and it can write", refused === null, refused);
    var stored = await _rows(driver, "_blamejs_consent_log");
    var ok = await b.consent.verify();
    check("the consent chain continues", stored.length === 2 && ok.ok === true, stored.length);
    await b.cluster.shutdown();
  });
}

// A node shuts down and joins again with a different external database.
async function testJoinAnotherDatabase() {
  await _withLocalNode(async function (driver, tmpDir, other) {
    await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops2", dialect: "sqlite" });
    await _init("leader");
    for (var i = 0; i < 5; i++) await _grant("first-" + i);
    for (var a = 0; a < 5; a++) await b.audit.record({ action: "system.boot", outcome: "success" });
    await b.audit.flush();
    await b.cluster.shutdown();
    await _init("leader", { externalDbBackend: "ops2" });
    await b.audit.record({ action: "system.boot", outcome: "success" });
    await _grant("second");
    await b.audit.flush();
    for (var table of ["_blamejs_audit_log", "_blamejs_consent_log"]) {
      var stored = await _rows(other, table);
      check(table + ": the other database starts at 1",
        Number(stored[0].monotonicCounter) === 1 && stored[0].prevHash === b.auditChain.ZERO_HASH,
        stored[0].monotonicCounter);
    }
    var ok = await b.consent.verify();
    check("the other consent chain verifies", ok.ok === true, ok.reason);
    await b.cluster.shutdown();
  });
}

// Every shutdown call returns after the lease is released.
async function testConcurrentShutdowns() {
  await _withLocalNode(async function () {
    var gate = _gate();
    var provider = _provider({});
    provider.releaseLease = function () { return gate.opened; };
    await _init("leader", { provider: provider });
    var first = b.cluster.shutdown();
    var returned = false;
    var second = b.cluster.shutdown().then(function () { returned = true; });
    await helpers.passiveObserve(50, "shutdown: the lease is still being released");
    check("a second shutdown waits for the release", returned === false);
    gate.open();
    await first;
    await second;
    check("and returns after it", returned === true);
  });
}

// A renewal that finishes after shutdown does not bring the lease back.
async function testRenewalAfterShutdown() {
  await _withLocalNode(async function () {
    var gate = _gate();
    var renewing = false;
    var provider = _provider({ renew: function () { renewing = true; return gate.opened; } });
    await _init("leader", { provider: provider });
    var beat = b.cluster._heartbeatNowForTest();
    check("a renewal is running", renewing);
    await b.cluster.shutdown();
    gate.open();
    await beat;
    await _init("follower", { provider: _provider({}) });
    check("a renewal that finishes after shutdown leaves no lease", b.cluster.fencingToken() === 0,
      String(b.cluster.fencingToken()));
  });
}

async function _withLocalNode(fn, beforeQuery) {
  var tmpDir = _tmp();
  b.cluster._resetForTest();
  await setupTestDb(tmpDir);
  var driver = helpers._makeSqliteDriver(path.join(tmpDir, "ops.db"));
  var other = helpers._makeSqliteDriver(path.join(tmpDir, "ops2.db"));
  try {
    b.externalDb.init({ backends: { ops: {
      connect: driver.connect, close: driver.close, dialect: "sqlite",
      query: async function (client, sql, params) {
        if (beforeQuery) await beforeQuery(sql);
        return driver.query(client, sql, params);
      },
    }, ops2: { connect: other.connect, query: other.query, close: other.close, dialect: "sqlite" } } });
    await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "sqlite" });
    await b.audit.flush();
    await fn(driver, tmpDir, other);
  } finally {
    b.cluster._resetForTest();
    try { await b.externalDb.shutdown(); } catch (_e) { /* already shut down */ }
    await teardownTestDb(tmpDir);
    driver._close();
    other._close();
  }
}

async function run() {
  await testCountersFollowTheDatabase();
  await testAppendsInFlightDuringTheJoin();
  await testChainThatStartsAboveOne();
  await testMissingRowsAreStillRefused();
  await testDeletedHistoryIsStillRefused();
  await testJoinWithAGrantFinishing();
  await testQueuedAppendsNeedTheLease();
  await testRowsWaitForTheFirstLease();
  await testTheWaitForTheFirstLeaseEnds();
  await testRenewalAfterShutdown();
  await testShutdownDuringTheSchemaStep();
  await testJoinAgainAfterShutdown();
  await testJoinAnotherDatabase();
  await testConcurrentShutdowns();
  await testCounterReadFailureIsNotRemembered();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { console.log("OK — " + helpers.getChecks() + " checks passed"); })
       .catch(function (e) { process.exitCode = 1; throw e; });
}
