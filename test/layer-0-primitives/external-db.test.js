// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * external-db — error / defensive / adversarial branch coverage for
 * b.externalDb. Drives the PUBLIC API with in-memory fake drivers (no real
 * Postgres): init/config validation, backend-pick precedence, query retry +
 * connection-destroy paths, transaction (deadlock retry / rollback /
 * sessionGucs / non-atomic refusal), health checks, pool internals
 * (waiter/drain/destroy/reap), read-replica routing + health + config
 * residency, connectAs SET wiring, runAs role routing, and the internal SQL
 * classifiers.
 *
 * Fault injection covers every catch/else: a driver that throws a chosen
 * SQLSTATE on a matched statement, a connect() that throws, a ping() that
 * throws, and transaction bodies that throw transient (40P01/40001) vs
 * permanent errors.
 */

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

// ---- shared fixtures -------------------------------------------------------

// In-memory driver. Records every SQL string on `seen`. Options:
//   connectThrows: <code>   → connect() rejects with err.code = <code>
//   pingThrows:    <code>   → adds a ping() that rejects
//   ping:          true     → adds a resolving ping()
//   failOn: { re, code, times } → query() throws err.code=<code> the first
//                                  <times> statements matching <re>
//   roles: [names]          → a pg_roles SELECT returns those rolname rows
function mkDriver(label, opts) {
  opts = opts || {};
  var seen = [];
  var roles = opts.roles || [];
  var failOn = opts.failOn ? { re: opts.failOn.re, code: opts.failOn.code, times: opts.failOn.times } : null;
  var d = {
    label: label,
    seen:  seen,
    connect: async function () {
      if (opts.connectThrows) {
        var ce = new Error(label + " connect fail");
        ce.code = opts.connectThrows;
        throw ce;
      }
      return { id: label };
    },
    query: async function (_client, sql, _params) {
      seen.push(sql);
      if (failOn && failOn.re.test(sql) && failOn.times > 0) {
        failOn.times -= 1;
        var e = new Error(label + " query fail");
        e.code = failOn.code;
        throw e;
      }
      if (/pg_roles/i.test(sql)) {
        return { rows: roles.map(function (n) { return { rolname: n }; }), rowCount: roles.length };
      }
      if (/^SELECT\s+1\b/i.test(sql)) return { rows: [{ n: 1 }], rowCount: 1 };
      if (/^(BEGIN|COMMIT|ROLLBACK|SET\b|SAVEPOINT|RELEASE)/i.test(sql)) return { rows: [], rowCount: 0 };
      if (/^(SELECT|SHOW|PRAGMA|DESC|VALUES|TABLE)\b/i.test(sql)) return { rows: [{ src: label }], rowCount: 1 };
      return { rows: [], rowCount: 1 };
    },
    close: async function () { /* no-op */ },
  };
  if (opts.pingThrows) {
    d.ping = async function () { var pe = new Error(label + " ping fail"); pe.code = opts.pingThrows; throw pe; };
  } else if (opts.ping) {
    d.ping = async function () { return true; };
  }
  return d;
}

function _saw(driver, re) {
  return driver.seen.some(function (s) { return re.test(s); });
}

function okBackend() {
  return {
    connect: async function () { return {}; },
    query:   async function () { return { rows: [], rowCount: 0 }; },
  };
}

async function expectThrow(label, fn, code) {
  var threw = null;
  try { await fn(); } catch (e) { threw = e; }
  check(label, threw !== null && (code === null || threw.code === code));
  return threw;
}

function expectThrowSync(label, fn, code) {
  var threw = null;
  try { fn(); } catch (e) { threw = e; }
  check(label, threw !== null && (code === null || threw.code === code));
  return threw;
}

function expectInitThrow(label, initOpts, code) {
  b.externalDb._resetForTest();
  var threw = null;
  try { b.externalDb.init(initOpts); } catch (e) { threw = e; }
  check(label, threw !== null && (code === null || threw.code === code));
  b.externalDb._resetForTest();
}

// Run fn() under the gdpr (cross-border-regulated) posture, restoring
// whatever posture was pinned before in a finally so the rest of this
// file's checks run unregulated. clear()+set() because compliance.set
// refuses a runtime switch when a different posture is already pinned.
async function _underGdpr(fn) {
  var prior = b.compliance.current();
  b.compliance.clear();
  b.compliance.set("gdpr");
  try { await fn(); }
  finally { b.compliance.clear(); if (prior) b.compliance.set(prior); }
}

// ---- not-initialized guards ------------------------------------------------

async function testNotInitialized() {
  b.externalDb._resetForTest();
  await expectThrow("query before init → NOT_INITIALIZED",
    function () { return b.externalDb.query("SELECT 1"); }, "external-db/not-initialized");
  await expectThrow("transaction before init → NOT_INITIALIZED",
    function () { return b.externalDb.transaction(async function () {}); }, "external-db/not-initialized");
  await expectThrow("healthCheck before init → NOT_INITIALIZED",
    function () { return b.externalDb.healthCheck(); }, "external-db/not-initialized");
  await expectThrow("read.query before init → NOT_INITIALIZED",
    function () { return b.externalDb.read.query("SELECT 1"); }, "external-db/not-initialized");
  await expectThrow("assertRoleHardening before init → NOT_INITIALIZED",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: [] }); }, "external-db/not-initialized");
  expectThrowSync("configurePool before init → NOT_INITIALIZED",
    function () { b.externalDb.configurePool("main", { min: 1 }); }, "external-db/not-initialized");
  expectThrowSync("supportsTransactions before init → NOT_INITIALIZED",
    function () { b.externalDb.supportsTransactions(); }, "external-db/not-initialized");

  check("listBackends before init → []",
    Array.isArray(b.externalDb.listBackends()) && b.externalDb.listBackends().length === 0);
  await b.externalDb.shutdown();
  check("shutdown before init is a no-op", true);
}

// ---- init config validation ------------------------------------------------

function testInitValidation() {
  expectInitThrow("init(undefined) → throws", undefined, null);
  expectInitThrow("init missing backends → throws", {}, null);
  expectInitThrow("init backend missing connect → INVALID_CONFIG",
    { backends: { main: { query: async function () {} } } }, "external-db/invalid-config");
  expectInitThrow("init backend missing query → INVALID_CONFIG",
    { backends: { main: { connect: async function () {} } } }, "external-db/invalid-config");
  expectInitThrow("init unknown dialect → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, dialect: "oracle" } } },
    "external-db/invalid-config");
  expectInitThrow("init applicationName empty string → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, applicationName: "" } } },
    "external-db/invalid-config");
  expectInitThrow("init supportsTransactions non-boolean → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, supportsTransactions: "yes" } } },
    "external-db/invalid-config");
  expectInitThrow("init batch non-function → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, batch: "nope" } } },
    "external-db/invalid-config");

  // dbRoleBackends validation
  expectInitThrow("dbRoleBackends non-object → INVALID_CONFIG",
    { backends: { main: okBackend() }, dbRoleBackends: [] }, "external-db/invalid-config");
  expectInitThrow("dbRoleBackends invalid role identifier → INVALID_CONFIG",
    { backends: { main: okBackend() }, dbRoleBackends: { "1bad": "main" } }, "external-db/invalid-config");
  expectInitThrow("dbRoleBackends backend name non-string → INVALID_CONFIG",
    { backends: { main: okBackend() }, dbRoleBackends: { good_role: 123 } }, "external-db/invalid-config");
  expectInitThrow("dbRoleBackends unknown backend → INVALID_CONFIG",
    { backends: { main: okBackend() }, dbRoleBackends: { good_role: "nope" } }, "external-db/invalid-config");

  // replica config validation
  expectInitThrow("replicas non-array → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, replicas: "x" } } },
    "external-db/invalid-config");
  expectInitThrow("replicas empty array → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {}, replicas: [] } } },
    "external-db/invalid-config");
  expectInitThrow("replica missing connect → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {},
      replicas: [{ query: async function () {} }] } } }, "external-db/invalid-config");
  expectInitThrow("replica missing query → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {},
      replicas: [{ connect: async function () {} }] } } }, "external-db/invalid-config");
  expectInitThrow("replica weight non-positive → INVALID_CONFIG",
    { backends: { main: { connect: async function () {}, query: async function () {},
      replicas: [{ connect: async function () {}, query: async function () {}, weight: 0 }] } } },
    "external-db/invalid-config");
  expectInitThrow("replica cross-border residency mismatch → RESIDENCY_MISMATCH",
    { backends: { main: { connect: async function () {}, query: async function () {}, residencyTag: "EU",
      replicas: [{ connect: async function () {}, query: async function () {}, residencyTag: "US" }] } } },
    "external-db/residency-mismatch");
}

// ---- init idempotency ------------------------------------------------------

function testInitIdempotent() {
  b.externalDb._resetForTest();
  var idemD = mkDriver("idem");
  b.externalDb.init({ backends: { main: { connect: idemD.connect, query: idemD.query, close: idemD.close } } });
  b.externalDb.init({ backends: { other: okBackend() } });   // second init ignored
  var names = b.externalDb.listBackends().map(function (x) { return x.name; });
  check("init is idempotent — second init ignored", names.length === 1 && names[0] === "main");
  var row = b.externalDb.listBackends()[0];
  check("listBackends surfaces dialect/classifications/breaker/pool",
    row.dialect === "postgres" && Array.isArray(row.classifications) &&
    row.breakerState === "closed" && row.pool && typeof row.pool.idle === "number");
  b.externalDb._resetForTest();
}

// ---- backend-pick precedence ----------------------------------------------

async function testPickBackend() {
  b.externalDb._resetForTest();
  var persD = mkDriver("personal");
  var opsD  = mkDriver("ops");
  b.externalDb.init({ backends: {
    p: { connect: persD.connect, query: persD.query, close: persD.close, classifications: ["personal"] },
    o: { connect: opsD.connect,  query: opsD.query,  close: opsD.close,  classifications: ["operational"] },
  } });
  var cRes = await b.externalDb.query("SELECT id FROM t", [], { classification: "personal" });
  check("classification routes to serving backend", cRes.rows[0].src === "personal");
  await expectThrow("classification with no serving backend → NO_BACKEND_FOR_CLASSIFICATION",
    function () { return b.externalDb.query("SELECT 1", [], { classification: "secret" }); },
    "external-db/no-backend-for-classification");
  await expectThrow("explicit backend not serving classification → CLASSIFICATION_MISMATCH",
    function () { return b.externalDb.query("SELECT 1", [], { backend: "p", classification: "operational" }); },
    "external-db/classification-mismatch");
  await expectThrow("explicit unknown backend → UNKNOWN_BACKEND",
    function () { return b.externalDb.query("SELECT 1", [], { backend: "nope" }); }, "external-db/unknown-backend");
  b.externalDb._resetForTest();
}

// defaultBackend must name a REGISTERED backend — a typo is refused at
// init() with a typed INVALID_CONFIG error rather than surfacing as an
// opaque TypeError when the first query dereferences a missing pool.
async function testDefaultBackendValidation() {
  expectInitThrow("init defaultBackend typo → INVALID_CONFIG",
    { backends: { main: okBackend() }, defaultBackend: "does_not_exist" }, "external-db/invalid-config");
  expectInitThrow("init defaultBackend non-string → INVALID_CONFIG",
    { backends: { main: okBackend() }, defaultBackend: 123 }, "external-db/invalid-config");
  expectInitThrow("init defaultBackend empty string → INVALID_CONFIG",
    { backends: { main: okBackend() }, defaultBackend: "" }, "external-db/invalid-config");

  // valid defaultBackend routes the default (no opts.backend / classification
  // / role) query to the named backend — not the first-declared one.
  b.externalDb._resetForTest();
  var aD = mkDriver("A");
  var bD = mkDriver("B");
  b.externalDb.init({
    backends: {
      a: { connect: aD.connect, query: aD.query, close: aD.close },
      b: { connect: bD.connect, query: bD.query, close: bD.close },
    },
    defaultBackend: "b",
  });
  var dres = await b.externalDb.query("SELECT id FROM t");
  check("valid defaultBackend routes default query to the named backend", dres.rows[0].src === "B");
  b.externalDb._resetForTest();

  // omitted defaultBackend still falls back to the first declared backend
  b.externalDb._resetForTest();
  var cD = mkDriver("C");
  var dD = mkDriver("D");
  b.externalDb.init({
    backends: {
      c: { connect: cD.connect, query: cD.query, close: cD.close },
      d: { connect: dD.connect, query: dD.query, close: dD.close },
    },
  });
  var fres = await b.externalDb.query("SELECT id FROM t");
  check("omitted defaultBackend falls back to first declared backend", fres.rows[0].src === "C");
  b.externalDb._resetForTest();
}

// ---- query retry + error paths --------------------------------------------

async function testQueryPaths() {
  // transient ECONNRESET retried, then succeeds (connection-destroy path)
  b.externalDb._resetForTest();
  var qD = mkDriver("q", { failOn: { re: /RETRYME/, code: "ECONNRESET", times: 1 } });
  b.externalDb.init({ backends: { main: { connect: qD.connect, query: qD.query, close: qD.close,
    retry: { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 1, jitterFactor: 0 } } } });
  var qr = await b.externalDb.query("SELECT RETRYME FROM t");
  check("query retries transient ECONNRESET then succeeds", qr.rows[0].src === "q");
  check("query attempted twice (retry re-acquired)",
    qD.seen.filter(function (s) { return /RETRYME/.test(s); }).length === 2);

  // connection error exhausts retries and rethrows (destroy path each attempt)
  b.externalDb._resetForTest();
  var qD2 = mkDriver("q2", { failOn: { re: /SELECT/i, code: "ECONNRESET", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: qD2.connect, query: qD2.query, close: qD2.close,
    retry: { maxAttempts: 2, baseDelayMs: 1, maxDelayMs: 1, jitterFactor: 0 } } } });
  await expectThrow("query connection error exhausts retries and rethrows",
    function () { return b.externalDb.query("SELECT id FROM t"); }, "ECONNRESET");

  // non-connection 42501 → release path + db.role.denied + auth audit
  b.externalDb._resetForTest();
  var qD3 = mkDriver("q3", { failOn: { re: /secret/i, code: "42501", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: qD3.connect, query: qD3.query, close: qD3.close } } });
  await expectThrow("query 42501 surfaces (release path + auth audit)",
    function () { return b.externalDb.query("SELECT * FROM secret"); }, "42501");

  // 28P01 auth-failure path
  b.externalDb._resetForTest();
  var qD4 = mkDriver("q4", { failOn: { re: /login/i, code: "28P01", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: qD4.connect, query: qD4.query, close: qD4.close } } });
  await expectThrow("query 28P01 surfaces + auth audit",
    function () { return b.externalDb.query("SELECT login FROM t"); }, "28P01");

  b.externalDb._resetForTest();
}

// ---- transaction validation + execution -----------------------------------

async function testTransactionValidation() {
  b.externalDb._resetForTest();
  var okD = mkDriver("txok");
  var noD = mkDriver("txno");
  b.externalDb.init({ backends: {
    ok: { connect: okD.connect, query: okD.query, close: okD.close },
    no: { connect: noD.connect, query: noD.query, close: noD.close, supportsTransactions: false },
  } });
  check("supportsTransactions default backend → true", b.externalDb.supportsTransactions() === true);
  check("supportsTransactions non-atomic backend → false", b.externalDb.supportsTransactions({ backend: "no" }) === false);

  await expectThrow("transaction fn not function → INVALID_FN",
    function () { return b.externalDb.transaction("notfn"); }, "external-db/invalid-fn");
  await expectThrow("transaction on non-atomic backend → NON_ATOMIC_BACKEND",
    function () { return b.externalDb.transaction(async function () {}, { backend: "no" }); }, "external-db/non-atomic-backend");
  check("non-atomic tx refused before BEGIN reached the wire",
    noD.seen.every(function (s) { return !/BEGIN/i.test(s); }));

  await expectThrow("deadlockRetries 2.5 → INVALID_OPT",
    function () { return b.externalDb.transaction(async function () {}, { deadlockRetries: 2.5 }); }, "external-db/invalid-opt");
  await expectThrow("deadlockRetries -1 → INVALID_OPT",
    function () { return b.externalDb.transaction(async function () {}, { deadlockRetries: -1 }); }, "external-db/invalid-opt");
  await expectThrow("deadlockRetries Infinity → INVALID_OPT",
    function () { return b.externalDb.transaction(async function () {}, { deadlockRetries: Infinity }); }, "external-db/invalid-opt");
  await expectThrow("deadlockRetries string → INVALID_OPT",
    function () { return b.externalDb.transaction(async function () {}, { deadlockRetries: "3" }); }, "external-db/invalid-opt");
  await expectThrow("tx rowResidencyTag empty → INVALID_OPT",
    function () { return b.externalDb.transaction(async function () {}, { rowResidencyTag: "" }); }, "external-db/invalid-opt");

  await expectThrow("sessionGucs non-object → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: "x" }); }, "external-db/invalid-session-gucs");
  await expectThrow("sessionGucs null value → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: { "app.k": null } }); }, "external-db/invalid-session-gucs");
  await expectThrow("sessionGucs object value → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: { "app.k": {} } }); }, "external-db/invalid-session-gucs");
  await expectThrow("sessionGucs invalid identifier → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: { "1bad name": "v" } }); }, "external-db/invalid-session-gucs");
  await expectThrow("sessionGucs oversized value → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: { "app.k": "x".repeat(5000) } }); }, "external-db/invalid-session-gucs");

  b.externalDb._resetForTest();
}

async function testTransactionExec() {
  // deadlock retry then success
  b.externalDb._resetForTest();
  var txD = mkDriver("tx");
  b.externalDb.init({ backends: { main: { connect: txD.connect, query: txD.query, close: txD.close } } });
  var dlAttempts = 0;
  var dlResult = await b.externalDb.transaction(async function (tx) {
    dlAttempts += 1;
    if (dlAttempts === 1) { var e = new Error("deadlock"); e.code = "40P01"; throw e; }
    await tx.query("SELECT id FROM t");
    return "committed";
  }, { deadlockRetries: 3 });
  check("transaction retries transient 40P01 then commits", dlResult === "committed" && dlAttempts === 2);
  check("transaction retry issued ROLLBACK then COMMIT", _saw(txD, /^ROLLBACK\b/) && _saw(txD, /^COMMIT\b/));

  // deadlock exhausted → throws the transient code
  b.externalDb._resetForTest();
  var txD2 = mkDriver("tx2");
  b.externalDb.init({ backends: { main: { connect: txD2.connect, query: txD2.query, close: txD2.close } } });
  await expectThrow("transaction deadlock exhausted (0 retries) → throws 40001",
    function () {
      return b.externalDb.transaction(async function () { var e = new Error("dl"); e.code = "40001"; throw e; },
        { deadlockRetries: 0 });
    }, "40001");
  check("exhausted deadlock issued ROLLBACK", _saw(txD2, /^ROLLBACK\b/));

  // non-transient body throw rolls back and rethrows
  b.externalDb._resetForTest();
  var txD3 = mkDriver("tx3");
  b.externalDb.init({ backends: { main: { connect: txD3.connect, query: txD3.query, close: txD3.close } } });
  await expectThrow("transaction body throw rolls back and rethrows",
    function () { return b.externalDb.transaction(async function () { throw new Error("body boom"); }); }, null);
  check("non-transient tx failure issued ROLLBACK", _saw(txD3, /^ROLLBACK\b/));
  check("non-transient tx failure did not COMMIT", txD3.seen.every(function (s) { return !/^COMMIT\b/i.test(s); }));

  // commit success + sessionGucs (string/number/boolean) + timeouts
  b.externalDb._resetForTest();
  var txD4 = mkDriver("tx4");
  b.externalDb.init({ backends: { main: { connect: txD4.connect, query: txD4.query, close: txD4.close } } });
  var okVal = await b.externalDb.transaction(async function (tx) {
    var r = await tx.query("SELECT id FROM t");
    return r.rows[0].src;
  }, { sessionGucs: { "app.tenant_id": "acme", "app.flag": true, "app.n": 7 },
       statementTimeoutMs: 5000, idleInTransactionTimeoutMs: 3000 });
  check("transaction commits and returns body value", okVal === "tx4");
  check("transaction issued BEGIN + COMMIT", _saw(txD4, /^BEGIN\b/) && _saw(txD4, /^COMMIT\b/));
  check("transaction applied SET LOCAL statement_timeout", _saw(txD4, /^SET LOCAL statement_timeout = 5000$/));
  check("transaction applied SET LOCAL idle timeout", _saw(txD4, /^SET LOCAL idle_in_transaction_session_timeout = 3000$/));
  check("transaction applied sessionGucs string", _saw(txD4, /^SET LOCAL "app"\."tenant_id" = 'acme'$/));
  check("transaction applied sessionGucs boolean", _saw(txD4, /^SET LOCAL "app"\."flag" = true$/));
  check("transaction applied sessionGucs number", _saw(txD4, /^SET LOCAL "app"\."n" = 7$/));

  // write.query / write.transaction aliases route to primary
  var wRes = await b.externalDb.write.query("SELECT id FROM t");
  check("write.query routes to primary", wRes.rows[0].src === "tx4");
  var wtRes = await b.externalDb.write.transaction(async function (tx) { await tx.query("SELECT 1"); return 42; });
  check("write.transaction runs a transaction and returns", wtRes === 42);

  b.externalDb._resetForTest();
}

// ---- health check ----------------------------------------------------------

async function testHealthCheck() {
  b.externalDb._resetForTest();
  var hcD = mkDriver("hc", { ping: true });
  b.externalDb.init({ backends: { main: { connect: hcD.connect, query: hcD.query, close: hcD.close, ping: hcD.ping } } });
  var h1 = await b.externalDb.healthCheck("main");
  check("healthCheck(main) with ping hook → ok + breaker state + pool",
    h1.ok === true && h1.breakerState === "closed" && h1.pool && typeof h1.pool.idle === "number");
  var hAll = await b.externalDb.healthCheck();
  check("healthCheck() → map keyed by backend", hAll.main && hAll.main.ok === true);
  var hUnknown = await b.externalDb.healthCheck("nope");
  check("healthCheck(unknown) → ok:false unknown backend", hUnknown.ok === false && /unknown backend/.test(hUnknown.error));

  // no ping hook → falls back to SELECT 1
  b.externalDb._resetForTest();
  var hc2 = mkDriver("hc2");
  b.externalDb.init({ backends: { main: { connect: hc2.connect, query: hc2.query, close: hc2.close } } });
  var h2 = await b.externalDb.healthCheck("main");
  check("healthCheck without ping hook uses SELECT 1", h2.ok === true && _saw(hc2, /^SELECT 1$/));

  // ping throws → destroy client, ok:false
  b.externalDb._resetForTest();
  var hc3 = mkDriver("hc3", { pingThrows: "ETIMEDOUT" });
  b.externalDb.init({ backends: { main: { connect: hc3.connect, query: hc3.query, close: hc3.close, ping: hc3.ping } } });
  var h3 = await b.externalDb.healthCheck("main");
  check("healthCheck ping failure → ok:false with error", h3.ok === false && /ping fail/.test(h3.error));

  // connect throws → outer catch, ok:false
  b.externalDb._resetForTest();
  var hc4 = mkDriver("hc4", { connectThrows: "ECONNREFUSED" });
  b.externalDb.init({ backends: { main: { connect: hc4.connect, query: hc4.query, close: hc4.close } } });
  var h4 = await b.externalDb.healthCheck("main");
  check("healthCheck connect failure → ok:false", h4.ok === false && /connect fail/.test(h4.error));

  b.externalDb._resetForTest();
}

// ---- shutdown (with replicas) ---------------------------------------------

async function testShutdown() {
  b.externalDb._resetForTest();
  var sdP = mkDriver("sdP");
  var sdR = mkDriver("sdR");
  b.externalDb.init({ backends: { main: { connect: sdP.connect, query: sdP.query, close: sdP.close,
    replicas: [{ connect: sdR.connect, query: sdR.query, close: sdR.close }] } } });
  await b.externalDb.shutdown();
  check("shutdown drains and clears backends", b.externalDb.listBackends().length === 0);
  b.externalDb._resetForTest();
}

// ---- configurePool ---------------------------------------------------------

function testConfigurePool() {
  b.externalDb._resetForTest();
  var cpD = mkDriver("cp");
  b.externalDb.init({ backends: { main: { connect: cpD.connect, query: cpD.query, close: cpD.close } } });
  expectThrowSync("configurePool bad backendName type → INVALID_CONFIG",
    function () { b.externalDb.configurePool(123, { min: 1 }); }, "external-db/invalid-config");
  expectThrowSync("configurePool unknown backend → UNKNOWN_BACKEND",
    function () { b.externalDb.configurePool("nope", { min: 1 }); }, "external-db/unknown-backend");
  expectThrowSync("configurePool opts not object → INVALID_CONFIG",
    function () { b.externalDb.configurePool("main", null); }, "external-db/invalid-config");
  expectThrowSync("configurePool unknown option → INVALID_CONFIG",
    function () { b.externalDb.configurePool("main", { bogus: 1 }); }, "external-db/invalid-config");
  expectThrowSync("configurePool non-positive min → INVALID_CONFIG",
    function () { b.externalDb.configurePool("main", { min: 0 }); }, "external-db/invalid-config");
  expectThrowSync("configurePool min > max → INVALID_CONFIG",
    function () { b.externalDb.configurePool("main", { min: 10, max: 2 }); }, "external-db/invalid-config");
  var cpOk = true;
  try { b.externalDb.configurePool("main", { min: 2, max: 20, idleTimeoutMs: 120000 }); } catch (_e) { cpOk = false; }
  check("configurePool valid resize succeeds", cpOk);
  b.externalDb._resetForTest();
}

// A pool arms a repeating reaper the moment it is constructed, and the backend
// entry that owns it is only assigned once the whole object literal has been
// evaluated, replicas included. A replica that fails validation therefore
// throws with the primary pool and every earlier replica pool already built and
// reaping, and the failure path walked `backends`, which has no entry to find.
// The reaper interval is unref'd, so nothing about the process says it is there.
async function testARefusedInitLeavesNoPoolReaping() {
  b.externalDb._resetForTest();
  var realSetInterval = global.setInterval;
  var realClearInterval = global.clearInterval;
  var live = new Set();
  global.setInterval = function () {
    var t = realSetInterval.apply(global, arguments);
    live.add(t);
    return t;
  };
  global.clearInterval = function (t) {
    live.delete(t);
    return realClearInterval.apply(global, arguments);
  };
  var refused = null;
  try {
    var ok = { connect: async function () { return {}; }, query: async function () { return { rows: [], rowCount: 0 }; } };
    try {
      b.externalDb.init({
        backends: {
          main: {
            connect: ok.connect, query: ok.query,
            // The first replica is valid and builds a pool; the second is not,
            // so the throw lands with two pools already constructed.
            replicas: [
              { connect: ok.connect, query: ok.query },
              { connect: ok.connect },
            ],
          },
        },
      });
    } catch (e) { refused = e; }
    check("an invalid replica refuses the init",
      refused !== null && /invalid-config/.test((refused && refused.code) || ""),
      "code=" + (refused && refused.code));
    check("  and leaves no pool reaper running",
      live.size === 0, live.size + " interval(s) still armed after the refusal");
  } finally {
    global.setInterval = realSetInterval;
    global.clearInterval = realClearInterval;
    live.forEach(function (t) { realClearInterval(t); });
    b.externalDb._resetForTest();
  }
}

// A connect that rejects frees the slot it had taken, and that is one more way
// a slot becomes free: the release and the discard both re-offer the pool to the
// queue, and this path did not. So a resize that admitted one caller whose
// connection then failed transiently left the rest queued against free slots
// until some unrelated client happened to come back.
// Pool is exported, so an operator can construct one that belongs to no
// backend initialization. Registering every instance for module-wide cleanup
// put those pools inside `_drainAllPools()`, so a refused `init()`, or a
// `shutdown()` before init which is documented as a no-op, stopped their
// reapers, closed their idle clients and rejected their waiters.
async function testAStandalonePoolIsNotDrainedByModuleCleanup() {
  b.externalDb._resetForTest();
  var connects = 0;
  var closed = 0;
  var mine = new b.externalDb.Pool("operator-owned", {
    connect: async function () { connects += 1; return { id: "c" + connects }; },
    close:   async function () { closed += 1; },
    pool:    { min: 0, max: 2, idleTimeoutMs: b.constants.TIME.minutes(1) },
  });
  try {
    var first = await mine.acquire();
    check("a standalone pool hands out a connection", !!first && connects === 1,
      "connects=" + connects);
    mine.release(first);
    check("  and keeps it idle for reuse", mine.idle.length === 1,
      "idle=" + mine.idle.length);

    // shutdown() before any init is documented as doing nothing.
    await b.externalDb.shutdown();
    check("a shutdown before init leaves a standalone pool's connection idle",
      mine.idle.length === 1 && closed === 0,
      "idle=" + mine.idle.length + " closed=" + closed);
    check("  and leaves its reaper running",
      mine._reaper !== null, "reaper=" + String(mine._reaper));

    // A refused init must not reach it either.
    var refused = null;
    try {
      b.externalDb.init({ backends: { bad: { query: async function () { return {}; } } } });
    } catch (e) { refused = e; }
    check("an init with a bad backend is refused",
      refused !== null && /invalid-config/.test((refused && refused.code) || ""),
      "code=" + (refused && refused.code));
    check("  and the standalone pool is untouched",
      mine.idle.length === 1 && closed === 0 && mine._reaper !== null,
      "idle=" + mine.idle.length + " closed=" + closed + " reaper=" + String(mine._reaper));
    var second = await mine.acquire();
    check("  so it still serves its owner",
      !!second && mine.active >= 1, "active=" + mine.active);
    mine.release(second);
  } finally {
    try { await mine.drain(); } catch (_e) { /* best effort */ }
    b.externalDb._resetForTest();
  }
}

// A connect() that throws SYNCHRONOUSLY runs the acquire catch in the same
// tick, and that catch offers the pool to the queue, which acquires again and
// throws again: one stack frame per queued caller rather than one loop
// iteration. The depth therefore grew with the queue, and a long enough queue
// overflowed the stack and left callers unsettled. Admission is measured here
// by how deep connect() is called rather than by whether a particular queue
// length happens to exhaust the stack on a given runtime.
async function _syncConnectFailureDepth(queuedCount) {
  b.externalDb._resetForTest();
  var held = [];
  var connects = 0;
  var failSynchronously = false;
  var maxDepth = 0;
  // Error.stackTraceLimit is 10 by default, so an unraised limit caps every
  // reading at eleven lines and reports a flat depth however deep the
  // recursion actually goes.
  var realStackLimit = Error.stackTraceLimit;
  Error.stackTraceLimit = 20000;
  var driver = {
    connect: function () {
      var depth = String(new Error().stack || "").split("\n").length;
      if (depth > maxDepth) maxDepth = depth;
      connects += 1;
      if (failSynchronously) {
        var e = new Error("connect refused");
        e.code = "ECONNREFUSED";
        throw e;
      }
      return { id: "c" + connects };
    },
    query: function (_client, sql) {
      if (/^SELECT\s+hold\b/i.test(sql)) {
        return new Promise(function (resolve) {
          held.push(function () { resolve({ rows: [], rowCount: 0 }); });
        });
      }
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
    close: async function () { /* no-op */ },
  };
  b.externalDb.init({
    backends: {
      main: {
        connect: driver.connect, query: driver.query, close: driver.close,
        pool: { min: 1, max: 1, idleTimeoutMs: b.constants.TIME.minutes(1) },
      },
    },
  });
  var holding = null;
  var settled = 0;
  try {
    holding = b.externalDb.query("SELECT hold", []);
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.active >= 1;
    }, { timeoutMs: 5000, label: "sync connect failure: the only connection is busy" });

    var queued = [];
    for (var i = 0; i < queuedCount; i += 1) {
      queued.push(b.externalDb.query("SELECT 1", [])
        .then(function () { settled += 1; }, function () { settled += 1; }));
    }
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.waiters >= queuedCount;
    }, { timeoutMs: 20000, label: "sync connect failure: every caller queued" });

    failSynchronously = true;
    b.externalDb.configurePool("main", { max: 2 });

    var drained = false;
    await Promise.race([
      Promise.all(queued).then(function () { drained = true; }),
      helpers.passiveObserve(20000, "sync connect failure: the queue drains"),
    ]);
    return { depth: maxDepth, drained: drained, settled: settled, queued: queuedCount };
  } finally {
    Error.stackTraceLimit = realStackLimit;
    failSynchronously = false;
    held.forEach(function (release) { release(); });
    try { await holding; } catch (_e) { /* the hold may be refused */ }
    try { await b.externalDb.shutdown(); } catch (_e) { /* best effort */ }
    b.externalDb._resetForTest();
  }
}

async function testASynchronousConnectFailureAdmitsWithoutRecursing() {
  var few = await _syncConnectFailureDepth(10);
  var many = await _syncConnectFailureDepth(200);

  check("a queue of 10 settles when connect throws synchronously",
    few.drained === true && few.settled === few.queued, JSON.stringify(few));
  check("a queue of 200 settles the same way",
    many.drained === true && many.settled === many.queued, JSON.stringify(many));
  // Twenty times the queue must not mean twenty times the stack: admission
  // iterates, so the depth connect() is reached at does not track the queue.
  check("the admission depth does not grow with the queue",
    many.depth - few.depth < 20,
    "depth10=" + few.depth + " depth200=" + many.depth +
    " grew by " + (many.depth - few.depth));
}

async function testAFailedConnectStillRelievesTheQueue() {
  b.externalDb._resetForTest();
  var held = [];
  var connects = 0;
  var failFrom = Infinity;
  var driver = {
    connect: async function () {
      connects += 1;
      if (connects >= failFrom) {
        var e = new Error("connect refused");
        e.code = "ECONNREFUSED";
        throw e;
      }
      return { id: "c" + connects };
    },
    query: function (_client, sql) {
      if (/^SELECT\s+hold\b/i.test(sql)) {
        return new Promise(function (resolve) {
          held.push(function () { resolve({ rows: [], rowCount: 0 }); });
        });
      }
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
    close: async function () { /* no-op */ },
  };
  b.externalDb.init({
    backends: {
      main: {
        connect: driver.connect, query: driver.query, close: driver.close,
        pool: { min: 1, max: 1, idleTimeoutMs: b.constants.TIME.minutes(1) },
      },
    },
  });
  try {
    var holding = b.externalDb.query("SELECT hold", []);
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.active >= 1;
    }, { timeoutMs: 5000, label: "failed connect: the only connection is busy" });

    var settled = 0;
    var queued = [];
    for (var i = 0; i < 3; i += 1) {
      queued.push(b.externalDb.query("SELECT 1", [])
        .then(function () { settled += 1; }, function () { settled += 1; }));
    }
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.waiters >= 3;
    }, { timeoutMs: 5000, label: "failed connect: three callers queued" });

    // The next connection attempt fails, so the first caller the resize admits
    // is refused and gives its slot straight back. The resize opens exactly ONE
    // slot: raising max far enough to admit every queued caller in a single
    // pass hides this, because then the loop never has to be re-entered.
    failFrom = connects + 1;
    b.externalDb.configurePool("main", { max: 2 });

    var drained = false;
    await Promise.race([
      Promise.all(queued).then(function () { drained = true; }),
      helpers.passiveObserve(6000, "failed connect: the queue drains anyway"),
    ]);
    check("a resize whose first connect fails still relieves the rest of the queue",
      drained === true && settled === 3,
      "settled=" + settled + " pool=" + JSON.stringify(b.externalDb.listBackends()[0].pool));
  } finally {
    failFrom = Infinity;
    held.forEach(function (release) { release(); });
    try { await holding; } catch (_e) { /* the hold may be refused */ }
    try { await b.externalDb.shutdown(); } catch (_e) { /* best effort */ }
    b.externalDb._resetForTest();
  }
}

// Raising max is how an operator relieves a pool that callers are queued on,
// and the queue was only ever served when a connection came back: the slack the
// resize created reached nobody until one of the in-flight queries finished,
// which is exactly the query the operator is waiting out.
async function testConfigurePoolAdmitsCallersAlreadyQueued() {
  b.externalDb._resetForTest();
  var held = [];
  var driver = mkDriver("resize");
  driver.query = function (_client, sql) {
    if (/^SELECT\s+hold\b/i.test(sql)) {
      return new Promise(function (resolve) {
        held.push(function () { resolve({ rows: [], rowCount: 0 }); });
      });
    }
    return Promise.resolve({ rows: [], rowCount: 0 });
  };
  b.externalDb.init({
    backends: {
      main: {
        connect: driver.connect, query: driver.query, close: driver.close,
        pool: { min: 1, max: 1, idleTimeoutMs: b.constants.TIME.minutes(1) },
      },
    },
  });
  try {
    var holding = b.externalDb.query("SELECT hold", []);
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.active >= 1;
    }, { timeoutMs: 5000, label: "configurePool resize: the only connection is busy" });

    var queuedSettled = false;
    var queued = b.externalDb.query("SELECT 1", [])
      .then(function () { queuedSettled = true; },
            function () { queuedSettled = true; });
    await helpers.waitUntil(function () {
      return b.externalDb.listBackends()[0].pool.waiters >= 1;
    }, { timeoutMs: 5000, label: "configurePool resize: a caller is queued" });

    b.externalDb.configurePool("main", { max: 4 });
    await Promise.race([
      queued,
      helpers.passiveObserve(4000, "configurePool resize: the queued caller is admitted"),
    ]);
    check("raising max admits a caller already queued, without waiting for a release",
      queuedSettled === true,
      "still queued: " + JSON.stringify(b.externalDb.listBackends()[0].pool));

    held.forEach(function (release) { release(); });
    await holding;
    await queued;
  } finally {
    held.forEach(function (release) { release(); });
    try { await b.externalDb.shutdown(); } catch (_e) { /* best effort */ }
    b.externalDb._resetForTest();
  }
}

// ---- adapters.connectAs ----------------------------------------------------

async function testConnectAs() {
  var fn = function () { return {}; };
  expectThrowSync("connectAs opts not object → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, null); }, "external-db/invalid-config");
  expectThrowSync("connectAs missing query → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, {}); }, "external-db/invalid-config");
  expectThrowSync("connectAs connect not function → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(null, { query: fn }); }, "external-db/invalid-config");
  expectThrowSync("connectAs unknown option → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, bogus: 1 }); }, "external-db/invalid-config");
  expectThrowSync("connectAs searchPath empty → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, searchPath: [] }); }, "external-db/invalid-config");
  expectThrowSync("connectAs applicationName non-string → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, applicationName: 123 }); }, "external-db/invalid-config");
  expectThrowSync("connectAs statementTimeoutMs non-positive → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, statementTimeoutMs: 0 }); }, "external-db/invalid-config");
  expectThrowSync("connectAs gucs not object → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, gucs: "x" }); }, "external-db/invalid-config");
  expectThrowSync("connectAs gucs non-finite number → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, gucs: { work_mem: Infinity } }); }, "external-db/invalid-config");
  expectThrowSync("connectAs gucs string with newline → INVALID_CONFIG",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, gucs: { search_path: "a\nb" } }); }, "external-db/invalid-config");
  expectThrowSync("connectAs role invalid identifier → throws",
    function () { b.externalDb.adapters.connectAs(fn, { query: fn, role: "1bad" }); }, null);

  // valid connectAs wiring — every SET runs on the freshly-acquired client
  b.externalDb._resetForTest();
  var caD = mkDriver("ca");
  var wrapped = b.externalDb.adapters.connectAs(caD.connect, {
    query: caD.query,
    role: "analytics_user",
    searchPath: ["analytics", "public"],
    applicationName: "wiki:analytics",
    statementTimeoutMs: 30000,
    gucs: { idle_in_transaction_session_timeout: "60s", work_mem: 4096 },
  });
  b.externalDb.init({ backends: { main: { dialect: "postgres", connect: wrapped, query: caD.query, close: caD.close } } });
  await b.externalDb.query("SELECT id FROM t");
  check("connectAs issues SET ROLE", _saw(caD, /^SET ROLE "analytics_user"$/));
  check("connectAs issues SET search_path", _saw(caD, /^SET search_path TO "analytics", "public"$/));
  check("connectAs issues SET application_name", _saw(caD, /^SET application_name TO 'wiki:analytics'$/));
  check("connectAs issues SET statement_timeout", _saw(caD, /^SET statement_timeout TO 30000$/));
  check("connectAs issues numeric guc", _saw(caD, /^SET "work_mem" TO 4096$/));
  check("connectAs issues string guc", _saw(caD, /^SET "idle_in_transaction_session_timeout" TO '60s'$/));
  b.externalDb._resetForTest();
}

// ---- runAs / currentRole ---------------------------------------------------

async function testRunAs() {
  check("currentRole() outside runAs → null", b.externalDb.currentRole() === null);
  expectThrowSync("runAs fn not function → INVALID_FN",
    function () { b.externalDb.runAs("r", "notfn"); }, "external-db/invalid-fn");
  expectThrowSync("runAs role not string → INVALID_ROLE",
    function () { b.externalDb.runAs(123, function () {}); }, "external-db/invalid-role");
  expectThrowSync("runAs role empty → INVALID_ROLE",
    function () { b.externalDb.runAs("", function () {}); }, "external-db/invalid-role");
  expectThrowSync("runAs role invalid identifier → throws",
    function () { b.externalDb.runAs("1bad", function () {}); }, null);

  b.externalDb._resetForTest();
  var mainD = mkDriver("main");
  var anaD  = mkDriver("analytics");
  b.externalDb.init({
    backends: {
      main:      { connect: mainD.connect, query: mainD.query, close: mainD.close },
      analytics: { connect: anaD.connect,  query: anaD.query,  close: anaD.close },
    },
    dbRoleBackends: { analytics_user: "analytics" },
  });
  var routedSrc = await b.externalDb.runAs("analytics_user", async function () {
    check("currentRole inside runAs", b.externalDb.currentRole() === "analytics_user");
    var r = await b.externalDb.query("SELECT id FROM t");
    return r.rows[0].src;
  });
  check("runAs routes query to role-mapped backend", routedSrc === "analytics");
  check("currentRole after runAs → null", b.externalDb.currentRole() === null);
  await b.externalDb.runAs(null, async function () {
    check("runAs(null) clears role", b.externalDb.currentRole() === null);
  });
  b.externalDb._resetForTest();
}

// ---- assertRoleHardening (uncovered branches) -----------------------------

async function testAssertRoleHardening() {
  b.externalDb._resetForTest();
  var arD = mkDriver("ar", { roles: ["app_user", "postgres", "pg_signal_backend"] });
  b.externalDb.init({ backends: { main: { connect: arD.connect, query: arD.query, close: arD.close } } });
  await expectThrow("assertRoleHardening opts missing → INVALID_CONFIG",
    function () { return b.externalDb.assertRoleHardening(); }, "external-db/invalid-config");
  await expectThrow("assertRoleHardening mode invalid → INVALID_CONFIG",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: ["app_user"], mode: "bogus" }); }, "external-db/invalid-config");
  await expectThrow("assertRoleHardening declaredRoles element not string → INVALID_CONFIG",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: [123] }); }, "external-db/invalid-config");
  await expectThrow("assertRoleHardening unknown backend → UNKNOWN_BACKEND",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: ["x"], backend: "nope" }); }, "external-db/unknown-backend");
  var arOk = await b.externalDb.assertRoleHardening({ declaredRoles: ["app_user"], mode: "audit" });
  check("assertRoleHardening ok path filters system roles",
    arOk.unrecognized.length === 0 && arOk.missing.length === 0 && arOk.observed.indexOf("postgres") === -1);

  // non-postgres dialect → skipped
  b.externalDb._resetForTest();
  var arSqlite = mkDriver("arsqlite");
  b.externalDb.init({ backends: { main: { dialect: "sqlite", connect: arSqlite.connect, query: arSqlite.query, close: arSqlite.close } } });
  var arSkip = await b.externalDb.assertRoleHardening({ declaredRoles: ["x"] });
  check("assertRoleHardening non-postgres → skipped with empty observed",
    arSkip.observed.length === 0 && arSkip.unrecognized.length === 0);

  // pg_roles unreadable → ROLE_HARDENING_UNREADABLE
  b.externalDb._resetForTest();
  var arFail = mkDriver("arfail", { failOn: { re: /pg_roles/i, code: "XX000", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: arFail.connect, query: arFail.query, close: arFail.close } } });
  await expectThrow("assertRoleHardening pg_roles unreadable → ROLE_HARDENING_UNREADABLE",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: ["x"] }); }, "external-db/role-hardening-unreadable");

  b.externalDb._resetForTest();
}

// ---- statement classifiers -------------------------------------------------

function testStatementHelpers() {
  var srr = b.externalDb._statementReturnsRows;
  check("statementReturnsRows SELECT → true", srr("SELECT * FROM t") === true);
  check("statementReturnsRows INSERT → false", srr("INSERT INTO t (a) VALUES (1)") === false);
  check("statementReturnsRows INSERT RETURNING → true", srr("INSERT INTO t (a) VALUES (1) RETURNING id") === true);
  check("statementReturnsRows WITH CTE SELECT → true", srr("WITH x AS (SELECT 1) SELECT * FROM x") === true);
  check("statementReturnsRows SHOW → true", srr("SHOW TABLES") === true);
  check("statementReturnsRows empty → false", srr("") === false);
  check("statementReturnsRows non-string → false", srr(null) === false);
  check("statementReturnsRows UPDATE RETURNING → true", srr("UPDATE t SET a = 1 RETURNING *") === true);

  // EXPLAIN always returns a plan row set to the caller — with or without
  // ANALYZE, wrapping any inner statement (EXPLAIN ANALYZE INSERT executes
  // the write AND yields the plan). This is the row-set question, distinct
  // from the residency gate's read/write class. An EXPLAIN prefix that does
  // not resolve (no inner statement, unbalanced option parens, unterminated
  // span) stays fail-closed false.
  check("statementReturnsRows EXPLAIN SELECT → true (plan rows)", srr("EXPLAIN SELECT a FROM t") === true);
  check("statementReturnsRows EXPLAIN ANALYZE SELECT → true (plan rows)", srr("EXPLAIN ANALYZE SELECT a FROM t") === true);
  check("statementReturnsRows EXPLAIN ANALYZE INSERT → true (executes write, returns plan)", srr("EXPLAIN ANALYZE INSERT INTO t (a) VALUES (1)") === true);
  check("statementReturnsRows EXPLAIN (ANALYZE, FORMAT JSON) SELECT → true", srr("EXPLAIN (ANALYZE, FORMAT JSON) SELECT a FROM t") === true);
  check("statementReturnsRows EXPLAIN (VERBOSE) SELECT → true (plan rows)", srr("EXPLAIN (VERBOSE) SELECT a FROM t") === true);
  check("statementReturnsRows EXPLAIN ANALYZE with no inner statement → false (unresolvable)", srr("EXPLAIN ANALYZE") === false);
  check("statementReturnsRows EXPLAIN unbalanced option parens → false (unresolvable)", srr("EXPLAIN (ANALYZE SELECT 1") === false);
  check("statementReturnsRows EXPLAIN unterminated string → false (unresolvable)", srr("EXPLAIN 'oops") === false);

  // WITH (CTE) main-verb resolution walks past the CTE list (opaque spans
  // skipped, parens depth-tracked) to the effective verb.
  check("statementReturnsRows WITH CTE INSERT → false (effective write)", srr("WITH s AS (SELECT 1) INSERT INTO t (a) SELECT 1 FROM s") === false);
  check("statementReturnsRows WITH CTE string span → SELECT read", srr("WITH s AS (SELECT 'x') SELECT * FROM s") === true);
  check("statementReturnsRows WITH RECURSIVE ... SELECT → true", srr("WITH RECURSIVE s AS (SELECT 1) SELECT * FROM s") === true);
  check("statementReturnsRows unresolvable WITH (no main verb) → false", srr("WITH x AS (SELECT 1)") === false);
  check("statementReturnsRows WITH + unterminated span → false", srr("WITH x AS (SELECT 'oops") === false);

  // _hasTopLevelReturning skips every opaque-span shape before matching a
  // top-level RETURNING (a doubled-quote string, a bracket identifier, a
  // dollar-quoted body, a bare $n placeholder, line / block comments).
  check("statementReturnsRows INSERT string literal + RETURNING → true", srr("INSERT INTO t (a) VALUES ('o''k') RETURNING id") === true);
  check("statementReturnsRows UPDATE bracket identifier + RETURNING → true", srr("UPDATE [my tbl] SET a = 1 RETURNING x") === true);
  check("statementReturnsRows INSERT dollar-quoted body + RETURNING → true", srr("INSERT INTO t (a) VALUES ($tag$hi$tag$) RETURNING id") === true);
  check("statementReturnsRows INSERT $1 placeholder (not a span) + RETURNING → true", srr("INSERT INTO t1 (a) VALUES ($1) RETURNING id1") === true);
  check("statementReturnsRows INSERT line comment before RETURNING → true", srr("INSERT INTO t (a) VALUES (1) -- note\n RETURNING id") === true);
  check("statementReturnsRows INSERT block comment before RETURNING → true", srr("INSERT INTO t /* c */ (a) VALUES (1) RETURNING id") === true);
  check("statementReturnsRows INSERT unterminated string swallows RETURNING → false", srr("INSERT INTO t (a) VALUES ('oops RETURNING id") === false);
  check("statementReturnsRows RETURNING inside a subquery paren does not count → false", srr("INSERT INTO t SELECT * FROM (SELECT returning FROM x) y") === false);

  // Leading-keyword classification fall-throughs.
  check("statementReturnsRows VALUES row constructor → true (SELECT class)", srr("VALUES (1), (2)") === true);
  check("statementReturnsRows TABLE t → true (SELECT class)", srr("TABLE users") === true);
  check("statementReturnsRows DESCRIBE → true (READ_INFO)", srr("DESCRIBE users") === true);
  check("statementReturnsRows PRAGMA → true (READ_INFO)", srr("PRAGMA table_info(t)") === true);
  check("statementReturnsRows unknown leading keyword → false (OTHER class)", srr("FLOOB t") === false);
  check("statementReturnsRows no leading keyword → false (UNKNOWN)", srr("### not sql") === false);

  var xr = b.externalDb._extractTargetRelation;
  check("extractTargetRelation NUL in quoted identifier → null",
    xr('SELECT * FROM "a' + String.fromCharCode(0) + 'b"') === null);
  check("extractTargetRelation non-string → null", xr(null) === null);
}

// ---- residency advisory (unregulated posture) -----------------------------

async function testResidencyAdvisory() {
  b.compliance.clear();   // ensure no cross-border-regulated posture is pinned
  b.externalDb._resetForTest();
  var advD = mkDriver("adv");
  b.externalDb.init({ backends: { main: { connect: advD.connect, query: advD.query, close: advD.close, residencyTag: "eu" } } });
  await b.externalDb.query("INSERT INTO t (a) VALUES (1)", [], { rowResidencyTag: "eu" });
  check("unregulated posture + tag on write → advisory, statement reaches wire", _saw(advD, /INSERT INTO t/));
  var advRead = await b.externalDb.query("SELECT a FROM t", [], { rowResidencyTag: "eu" });
  check("unregulated posture + tag on read → passes (no advisory branch)", advRead.rows[0].src === "adv");
  b.externalDb._resetForTest();
}

// ---- residency write gate (cross-border-regulated posture) ----------------

// Under a cross-border-regulated posture (gdpr) the per-row residency write
// gate engages for a residency-tagged backend: untagged writes are refused,
// reads / matching tags / COPY ... TO exports pass, and write verbs wearing a
// harmless leading keyword (CTE-INSERT, EXPLAIN ANALYZE write, COPY ... FROM,
// CALL, a COPY with neither FROM/TO) are still gated fail-closed. Exercises
// _assertRowResidency's enforced path, _hasTrailingStatement, _copyLoadsRows,
// and the read-replica residency read gate.
async function testResidencyGate() {
  function initEu() {
    b.externalDb._resetForTest();
    var d = mkDriver("eu");
    b.externalDb.init({ backends: { main: {
      connect: d.connect, query: d.query, close: d.close, residencyTag: "EU",
    } } });
    return d;
  }

  var g1 = initEu();
  await _underGdpr(async function () {
    await expectThrow("gdpr + EU backend + untagged DML → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("INSERT INTO t (a) VALUES (1)"); },
      "external-db/residency-gate-required");
  });
  check("RESIDENCY_GATE_REQUIRED refused before the wire",
    g1.seen.every(function (s) { return !/INSERT INTO t/.test(s); }));

  var g2 = initEu();
  await _underGdpr(async function () {
    await b.externalDb.query("INSERT INTO t (a) VALUES (1)", [], { rowResidencyTag: "EU" });
  });
  check("matching rowResidencyTag reaches the wire", _saw(g2, /INSERT INTO t/));

  var g3 = initEu();
  await _underGdpr(async function () {
    await expectThrow("mismatched rowResidencyTag → RESIDENCY_TAG_MISMATCH",
      function () { return b.externalDb.query("UPDATE t SET a = 1", [], { rowResidencyTag: "US" }); },
      "external-db/residency-tag-mismatch");
  });
  check("RESIDENCY_TAG_MISMATCH refused before the wire",
    g3.seen.every(function (s) { return !/UPDATE t/.test(s); }));

  var g4 = initEu();
  await _underGdpr(async function () {
    await expectThrow("empty rowResidencyTag on the gated path → INVALID_OPT",
      function () { return b.externalDb.query("DELETE FROM t", [], { rowResidencyTag: "" }); },
      "external-db/invalid-opt");
  });
  check("empty-tag refusal never reached the wire",
    g4.seen.every(function (s) { return !/DELETE FROM t/.test(s); }));

  var g5 = initEu();
  await _underGdpr(async function () {
    await expectThrow("trailing statement on the gated path → MULTI_STATEMENT_REFUSED",
      function () { return b.externalDb.query("SELECT 1; INSERT INTO t (a) VALUES (1)"); },
      "external-db/multi-statement-refused");
  });
  check("multi-statement refused before the wire",
    g5.seen.every(function (s) { return !/INSERT INTO t/.test(s); }));

  var g5b = initEu();
  await _underGdpr(async function () {
    await b.externalDb.query("INSERT INTO t (a) VALUES (1);", [], { rowResidencyTag: "EU" });
  });
  check("single statement with a bare trailing ; reaches the wire", _saw(g5b, /INSERT INTO t/));

  initEu();
  await _underGdpr(async function () {
    await expectThrow("unresolvable WITH on the gated path → STATEMENT_UNRESOLVED_REFUSED",
      function () { return b.externalDb.query("WITH x AS (SELECT 1)"); },
      "external-db/statement-unresolved-refused");
  });

  initEu();
  await _underGdpr(async function () {
    await expectThrow("WITH ... INSERT (CTE write) untagged → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("WITH s AS (SELECT 1 AS id) INSERT INTO t (id) SELECT id FROM s"); },
      "external-db/residency-gate-required");
  });

  var g8 = initEu();
  await _underGdpr(async function () {
    await expectThrow("COPY ... FROM (bulk load) untagged → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("COPY t (id) FROM STDIN"); },
      "external-db/residency-gate-required");
    await b.externalDb.query("COPY (SELECT id FROM t) TO STDOUT");   // export → read → passes
  });
  check("COPY ... TO export reached the wire", _saw(g8, /COPY \(SELECT id FROM t\) TO STDOUT/));

  initEu();
  await _underGdpr(async function () {
    await expectThrow("COPY with neither FROM/TO → fail-closed write → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("COPY t"); },
      "external-db/residency-gate-required");
  });

  var g9 = initEu();
  await _underGdpr(async function () {
    await expectThrow("EXPLAIN ANALYZE INSERT untagged → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("EXPLAIN ANALYZE INSERT INTO t (a) VALUES (1)"); },
      "external-db/residency-gate-required");
    await b.externalDb.query("EXPLAIN SELECT a FROM t");   // plan-only read → passes
  });
  check("plain EXPLAIN reached the wire (read, not gated)", _saw(g9, /EXPLAIN SELECT a FROM t/));

  initEu();
  await _underGdpr(async function () {
    await expectThrow("CALL routine untagged → RESIDENCY_GATE_REQUIRED",
      function () { return b.externalDb.query("CALL do_load('x')"); },
      "external-db/residency-gate-required");
  });

  var g11 = initEu();
  await _underGdpr(async function () {
    var r = await b.externalDb.query("SELECT a FROM t");
    check("SELECT under the gate passes untagged, rows returned", r.rows[0].src === "eu");
  });
  check("SELECT under the gate reached the wire", _saw(g11, /SELECT a FROM t/));

  // ---- read-replica residency read gate ----
  // Primary is unrestricted so init accepts a US replica with
  // allowCrossBorder:false (the config gate compares primary↔replica); the
  // ROW↔replica gate is separate and fires at read time under gdpr.
  b.externalDb._resetForTest();
  var rp = mkDriver("rp");
  var rr = mkDriver("usrep");
  b.externalDb.init({ backends: { main: {
    connect: rp.connect, query: rp.query, close: rp.close,
    replicas: [{ connect: rr.connect, query: rr.query, close: rr.close, residencyTag: "US", allowCrossBorder: false }],
    replicaFallbackToPrimary: false,
  } } });
  await _underGdpr(async function () {
    await expectThrow("omitted tag to a residency-tagged replica → REPLICA_RESIDENCY_TAG_REQUIRED",
      function () { return b.externalDb.read.query("SELECT a FROM t"); },
      "external-db/replica-residency-tag-required");
    await expectThrow("EU row to US replica (no cross-border) → REPLICA_RESIDENCY_INCOMPATIBLE",
      function () { return b.externalDb.read.query("SELECT a FROM t", [], { rowResidencyTag: "EU" }); },
      "external-db/replica-residency-incompatible");
  });
  check("residency-refused replica reads never touched the replica wire",
    rr.seen.every(function (s) { return !/SELECT a FROM t/.test(s); }));

  b.externalDb._resetForTest();
  var rp2 = mkDriver("rp2");
  var rr2 = mkDriver("usrep2");
  b.externalDb.init({ backends: { main: {
    connect: rp2.connect, query: rp2.query, close: rp2.close,
    replicas: [{ connect: rr2.connect, query: rr2.query, close: rr2.close, residencyTag: "US", allowCrossBorder: true }],
    replicaFallbackToPrimary: false,
  } } });
  await _underGdpr(async function () {
    var r = await b.externalDb.read.query("SELECT a FROM t", [], { rowResidencyTag: "EU" });
    check("allowCrossBorder replica serves the audited cross-border read", r.rows[0].src === "usrep2");
  });

  b.externalDb._resetForTest();
  b.compliance.clear();
}

// ---- read-replica routing + health ----------------------------------------

async function testReplicas() {
  // no replicas → read.query routes to primary
  b.externalDb._resetForTest();
  var np = mkDriver("noreprimary");
  b.externalDb.init({ backends: { main: { connect: np.connect, query: np.query, close: np.close } } });
  var nrRes = await b.externalDb.read.query("SELECT id FROM t");
  check("read.query without replicas routes to primary", nrRes.rows[0].src === "noreprimary");

  // healthy replica → read routes to replica, not primary
  b.externalDb._resetForTest();
  var primary = mkDriver("primary");
  var rep = mkDriver("replica");
  b.externalDb.init({ backends: { main: { connect: primary.connect, query: primary.query, close: primary.close,
    replicas: [{ connect: rep.connect, query: rep.query, close: rep.close }] } } });
  var rr = await b.externalDb.read.query("SELECT id FROM t");
  check("read.query routes to replica", rr.rows[0].src === "replica");
  check("read.query did not touch primary", primary.seen.length === 0);

  // replica connection error → fallback to primary
  b.externalDb._resetForTest();
  var primary2 = mkDriver("primary2");
  var rep2 = mkDriver("replica2", { failOn: { re: /SELECT/i, code: "ECONNRESET", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: primary2.connect, query: primary2.query, close: primary2.close,
    replicas: [{ connect: rep2.connect, query: rep2.query, close: rep2.close }], replicaFallbackToPrimary: true } } });
  var rr2 = await b.externalDb.read.query("SELECT id FROM t");
  check("replica ECONNRESET falls back to primary", rr2.rows[0].src === "primary2");

  // all replicas unhealthy + fallback disabled → ALL_REPLICAS_UNHEALTHY
  b.externalDb._resetForTest();
  var primary3 = mkDriver("primary3");
  var rep3 = mkDriver("replica3", { failOn: { re: /SELECT/i, code: "ECONNRESET", times: 99 } });
  b.externalDb.init({ backends: { main: { connect: primary3.connect, query: primary3.query, close: primary3.close,
    replicas: [{ connect: rep3.connect, query: rep3.query, close: rep3.close }], replicaFallbackToPrimary: false } } });
  await expectThrow("replica read failure, fallback disabled → surfaces the error",
    function () { return b.externalDb.read.query("SELECT id FROM t"); }, "ECONNRESET");
  await expectThrow("all replicas unhealthy + fallback disabled → ALL_REPLICAS_UNHEALTHY",
    function () { return b.externalDb.read.query("SELECT id FROM t"); }, "external-db/all-replicas-unhealthy");

  // cross-border replica with allowCrossBorder:true → init accepts, read serves
  b.externalDb._resetForTest();
  var pX = mkDriver("pX");
  var rX = mkDriver("rX");
  b.externalDb.init({ backends: { main: { connect: pX.connect, query: pX.query, close: pX.close, residencyTag: "EU",
    replicas: [{ connect: rX.connect, query: rX.query, close: rX.close, residencyTag: "US", allowCrossBorder: true }] } } });
  var rX1 = await b.externalDb.read.query("SELECT id FROM t");
  check("cross-border replica with allowCrossBorder serves read", rX1.rows[0].src === "rX");

  b.externalDb._resetForTest();
}

// ---- Pool internals (waiter / drain / destroy / reap / connect-error) ------

async function testPoolInternals() {
  var Pool = b.externalDb.Pool;

  // waiter resolves on release
  var pA = new Pool("poolA", { connect: async function () { return { id: "a" }; }, close: async function () {}, pool: { max: 1 } });
  try {
    var a1 = await pA.acquire();
    var pendingA = pA.acquire();
    check("pool at max queues a waiter", pA.stats().waiters === 1);
    pA.release(a1);
    var a2 = await pendingA;
    check("pool waiter resolved on release with the released client", a2 === a1);
    check("pool stats after waiter resolve", pA.stats().active === 1 && pA.stats().waiters === 0);
    pA.release(a2);
    check("pool stats after final release", pA.stats().idle === 1 && pA.stats().active === 0);
  } finally { await pA.drain(); }

  // drain rejects queued waiter with POOL_DRAINED
  var pB = new Pool("poolB", { connect: async function () { return { id: "b" }; }, pool: { max: 1 } });
  await pB.acquire();
  var pendingB = pB.acquire();
  await pB.drain();
  var rejB = null;
  try { await pendingB; } catch (e) { rejB = e; }
  check("drain rejects queued waiter with POOL_DRAINED", rejB && rejB.code === "external-db/pool-drained");

  // destroy resolves a queued waiter via a fresh acquire
  var pC = new Pool("poolC", { connect: async function () { return { id: "c" + Math.random() }; }, close: async function () {}, pool: { max: 1 } });
  try {
    var c1 = await pC.acquire();
    var pendingC = pC.acquire();
    await pC.destroy(c1);
    var c2 = await pendingC;
    check("destroy resolves queued waiter via fresh acquire", !!c2);
    pC.release(c2);
  } finally { await pC.drain(); }

  // reaper removes expired idle clients (min:0 opts out of the warm floor)
  var pD = new Pool("poolD", { connect: async function () { return { id: "d" }; }, close: async function () {}, pool: { min: 0, max: 2, idleTimeoutMs: 1 } });
  try {
    var d1 = await pD.acquire();
    pD.release(d1);
    check("released client goes idle", pD.stats().idle === 1);
    pD.idle[0].lastUsedAt = Date.now() - 1000;   // backdate past idleTimeoutMs
    pD._reapIdle();
    check("reaper removes expired idle client", pD.stats().idle === 0);
  } finally { await pD.drain(); }

  // a pool with no close hook falls back to the default no-op close on drain
  var pClose = new Pool("poolClose", { connect: async function () { return { id: "x" }; }, pool: { max: 1 } });
  var pc1 = await pClose.acquire();
  pClose.release(pc1);
  await pClose.drain();
  check("pool without a close hook drains via the default close", pClose.stats().idle === 0);

  // acquire surfaces a connect error and decrements active
  var pE = new Pool("poolE", { connect: async function () { var e = new Error("nope"); e.code = "ECONNREFUSED"; throw e; }, pool: { max: 2 } });
  try {
    var eThrew = null;
    try { await pE.acquire(); } catch (e) { eThrew = e; }
    check("pool acquire surfaces connect error and decrements active",
      eThrew && eThrew.code === "ECONNREFUSED" && pE.stats().active === 0);
  } finally { await pE.drain(); }
}

// ---- Pool min floor (reaper honors the idle-client floor) ------------------

// Pool `min` is documented as a floor on idle clients: the reaper must
// retain at least `min` warm idle clients even when they have all gone
// idle past idleTimeoutMs, so a warm connection survives quiet periods.
async function testPoolMinFloor() {
  var Pool = b.externalDb.Pool;

  // reaper honors min=1: with two idle clients both expired, one warm
  // client survives (the floor), and repeat reaps never drop below it.
  var pF = new Pool("poolF", { connect: async function () { return { id: "f" }; }, close: async function () {},
    pool: { min: 1, max: 3, idleTimeoutMs: 1 } });
  try {
    var f1 = await pF.acquire();
    var f2 = await pF.acquire();
    pF.release(f1);
    pF.release(f2);
    check("two clients idle before reap", pF.stats().idle === 2);
    pF.idle.forEach(function (e) { e.lastUsedAt = Date.now() - 1000; });   // backdate all past idleTimeoutMs
    pF._reapIdle();
    check("reaper keeps min=1 idle client as the floor (never drops below min)", pF.stats().idle === 1);
    pF.idle[0].lastUsedAt = Date.now() - 1000;
    pF._reapIdle();
    check("reaper holds the floor across repeat runs", pF.stats().idle === 1);
  } finally { await pF.drain(); }

  // reaper keeps every idle client when all are within the floor
  var pH = new Pool("poolH", { connect: async function () { return { id: "h" }; }, close: async function () {},
    pool: { min: 4, max: 4, idleTimeoutMs: 1 } });
  try {
    var h1 = await pH.acquire();
    var h2 = await pH.acquire();
    pH.release(h1);
    pH.release(h2);
    pH.idle.forEach(function (e) { e.lastUsedAt = Date.now() - 1000; });
    pH._reapIdle();
    check("idle count at/below min is fully retained by reaper", pH.stats().idle === 2);
  } finally { await pH.drain(); }

  // min=0 opts out of the floor — every expired idle client is reaped
  var pG = new Pool("poolG", { connect: async function () { return { id: "g" }; }, close: async function () {},
    pool: { min: 0, max: 2, idleTimeoutMs: 1 } });
  try {
    var g1 = await pG.acquire();
    pG.release(g1);
    pG.idle[0].lastUsedAt = Date.now() - 1000;
    pG._reapIdle();
    check("min=0 reaps every expired idle client", pG.stats().idle === 0);
  } finally { await pG.drain(); }
}

// ---- config validation + error-path coverage ------------------------------

// Additional init-config validation (applicationName / requireTls), the
// transaction residency + 42501 failure paths, sessionGucs empty-name guard,
// the residency gate's trailing-comment scan, a replica non-connection read
// error with fallback, a connectAs SET failure surfaced from connect, and the
// assertRoleHardening unrecognized / throw-mode branches.
async function testMoreConfigAndPaths() {
  var no = async function () {};

  // ---- includeSqlInAudit stamps db.statement on the OTel audit metadata ----
  b.externalDb._resetForTest();
  var incD = mkDriver("inc");
  b.externalDb.init({ backends: { main: { dialect: "postgres", connect: incD.connect, query: incD.query, close: incD.close } } });
  var incRes = await b.externalDb.query("SELECT id FROM t", [], { includeSqlInAudit: true });
  check("query with includeSqlInAudit:true succeeds (db.statement audit path)", incRes.rows[0].src === "inc");

  // ---- applicationName validation + postgres SET-application_name wiring ----
  expectInitThrow("init applicationName with newline → INVALID_CONFIG",
    { backends: { main: { connect: no, query: no, applicationName: "bad\nname" } } }, "external-db/invalid-config");
  expectInitThrow("init applicationName over 63 bytes → INVALID_CONFIG",
    { backends: { main: { connect: no, query: no, applicationName: "x".repeat(120) } } }, "external-db/invalid-config");

  // A valid applicationName on a postgres backend makes the connect wrapper
  // issue SET application_name (single-quote escaped) on every fresh client.
  b.externalDb._resetForTest();
  var anD = mkDriver("an");
  b.externalDb.init({ backends: { main: {
    dialect: "postgres", connect: anD.connect, query: anD.query, close: anD.close,
    applicationName: "app's-name",
  } } });
  await b.externalDb.query("SELECT id FROM t");
  check("postgres applicationName issues escaped SET application_name",
    _saw(anD, /^SET application_name TO 'app''s-name'$/));

  // A driver that refuses SET application_name is tolerated best-effort — the
  // connection is kept and the operator's real query still runs.
  b.externalDb._resetForTest();
  var anD2 = mkDriver("an2", { failOn: { re: /^SET application_name/, code: "0A000", times: 99 } });
  b.externalDb.init({ backends: { main: {
    dialect: "postgres", connect: anD2.connect, query: anD2.query, close: anD2.close,
    applicationName: "app2",
  } } });
  var anRes = await b.externalDb.query("SELECT id FROM t");
  check("SET application_name failure is best-effort (query still runs)", anRes.rows[0].src === "an2");

  // ---- requireTls posture gate (init-time) ----
  expectInitThrow("requireTls non-boolean → INVALID_CONFIG",
    { backends: { main: { connect: no, query: no, requireTls: "yes" } } }, "external-db/invalid-config");
  expectInitThrow("requireTls true, no TLS declared → TLS_REQUIRED",
    { backends: { main: { connect: no, query: no, requireTls: true } } }, "external-db/tls-required");
  expectInitThrow("requireTls true, sslmode 'prefer' (plaintext fallback) → TLS_REQUIRED",
    { backends: { main: { connect: no, query: no, requireTls: true, sslmode: "prefer" } } }, "external-db/tls-required");
  expectInitThrow("requireTls true, tls:false → TLS_REQUIRED",
    { backends: { main: { connect: no, query: no, requireTls: true, tls: false } } }, "external-db/tls-required");
  b.externalDb._resetForTest();
  var tlsOk = true;
  try {
    b.externalDb.init({ backends: {
      a:  { connect: no, query: no, requireTls: true, tls: true },
      b2: { connect: no, query: no, requireTls: true, ssl: { rejectUnauthorized: true } },
      c:  { connect: no, query: no, requireTls: true, sslmode: "verify-full" },
    } });
  } catch (_e) { tlsOk = false; }
  check("requireTls satisfied by tls:true / ssl object / sslmode verify-full", tlsOk);
  b.externalDb._resetForTest();

  // ---- transaction: per-call residency refusal rolls back; body 42501 ----
  b.externalDb._resetForTest();
  var txR = mkDriver("txr");
  b.externalDb.init({ backends: { main: { connect: txR.connect, query: txR.query, close: txR.close, residencyTag: "EU" } } });
  await _underGdpr(async function () {
    await expectThrow("tx per-call mismatched residency tag → RESIDENCY_TAG_MISMATCH (rolls back)",
      function () {
        return b.externalDb.transaction(async function (tx) {
          await tx.query("INSERT INTO t (a) VALUES (1)", [], { rowResidencyTag: "US" });
        }, { rowResidencyTag: "EU" });
      }, "external-db/residency-tag-mismatch");
  });
  check("tx residency refusal issued ROLLBACK, never COMMIT",
    _saw(txR, /^ROLLBACK\b/) && txR.seen.every(function (s) { return !/^COMMIT\b/i.test(s); }));

  b.externalDb._resetForTest();
  var txDenied = mkDriver("txden");
  b.externalDb.init({ backends: { main: { connect: txDenied.connect, query: txDenied.query, close: txDenied.close } } });
  await expectThrow("transaction body 42501 rethrows after rollback",
    function () {
      return b.externalDb.transaction(async function () { var e = new Error("denied"); e.code = "42501"; throw e; });
    }, "42501");
  check("transaction 42501 issued ROLLBACK", _saw(txDenied, /^ROLLBACK\b/));

  // ---- sessionGucs empty-string GUC name → INVALID_SESSION_GUCS ----
  b.externalDb._resetForTest();
  var gD = mkDriver("g");
  b.externalDb.init({ backends: { main: { connect: gD.connect, query: gD.query, close: gD.close } } });
  await expectThrow("sessionGucs empty-string name → INVALID_SESSION_GUCS",
    function () { return b.externalDb.transaction(async function () {}, { sessionGucs: { "": "v" } }); },
    "external-db/invalid-session-gucs");

  // ---- residency gate: a trailing comment after ; is not a second statement ----
  b.externalDb._resetForTest();
  var tcD = mkDriver("tc");
  b.externalDb.init({ backends: { main: { connect: tcD.connect, query: tcD.query, close: tcD.close, residencyTag: "EU" } } });
  await _underGdpr(async function () {
    await b.externalDb.query("INSERT INTO t (a) VALUES (1); -- to-EOF note", [], { rowResidencyTag: "EU" });
    await b.externalDb.query("INSERT INTO t (a) VALUES (2); -- newline note\n", [], { rowResidencyTag: "EU" });
    await b.externalDb.query("INSERT INTO t (a) VALUES (3); /* closed block */", [], { rowResidencyTag: "EU" });
    await b.externalDb.query("INSERT INTO t (a) VALUES (4); /* unterminated block", [], { rowResidencyTag: "EU" });
  });
  check("trailing line/block comments after ; are not second statements (all 4 reached the wire)",
    tcD.seen.filter(function (s) { return /INSERT INTO t/.test(s); }).length === 4);

  // ---- replica non-connection (42501) read error → release + db.role.denied + fallback ----
  b.externalDb._resetForTest();
  var rpF = mkDriver("rpf");
  var rrF = mkDriver("rrf", { failOn: { re: /SELECT/i, code: "42501", times: 99 } });
  b.externalDb.init({ backends: { main: {
    connect: rpF.connect, query: rpF.query, close: rpF.close,
    replicas: [{ connect: rrF.connect, query: rrF.query, close: rrF.close }],
    replicaFallbackToPrimary: true,
  } } });
  var rfRes = await b.externalDb.read.query("SELECT id FROM t");
  check("replica non-connection (42501) read releases the client and falls back to primary",
    rfRes.rows[0].src === "rpf");

  // ---- connectAs wrapper: a SET failing during connect surfaces from query ----
  b.externalDb._resetForTest();
  var caFail = mkDriver("cafail", { failOn: { re: /^SET ROLE/, code: "XX000", times: 99 } });
  var wrappedFail = b.externalDb.adapters.connectAs(caFail.connect, { query: caFail.query, role: "some_role" });
  b.externalDb.init({ backends: { main: { dialect: "postgres", connect: wrappedFail, query: caFail.query, close: caFail.close } } });
  await expectThrow("connectAs SET failure during connect surfaces from query",
    function () { return b.externalDb.query("SELECT id FROM t"); }, "XX000");

  // ---- assertRoleHardening: non-array declaredRoles + unrecognized (audit + throw) ----
  b.externalDb._resetForTest();
  var arU = mkDriver("aru", { roles: ["app_user", "leftover_role"] });
  b.externalDb.init({ backends: { main: { connect: arU.connect, query: arU.query, close: arU.close } } });
  await expectThrow("assertRoleHardening non-array declaredRoles → INVALID_CONFIG",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: "nope" }); }, "external-db/invalid-config");
  var arAudit = await b.externalDb.assertRoleHardening({ declaredRoles: ["app_user"], mode: "audit" });
  check("assertRoleHardening audit mode surfaces the unrecognized role",
    arAudit.unrecognized.length === 1 && arAudit.unrecognized[0] === "leftover_role");
  await expectThrow("assertRoleHardening throw mode raises ROLE_HARDENING_FAIL",
    function () { return b.externalDb.assertRoleHardening({ declaredRoles: ["app_user"], mode: "throw" }); },
    "external-db/role-hardening-fail");

  b.externalDb._resetForTest();
  b.compliance.clear();
}

// ---- runner ----------------------------------------------------------------

// ---- a refused init drains the pools it already built ---------------------

// init builds one pool per backend, and each pool arms a reaper interval in
// its constructor. A later backend's config can be refused, and because
// `initialized` is still false at that point, shutdown() returned at its own
// guard: every pool built before the refusal kept its reaper armed with
// nothing left holding the pool. The refusal and the teardown are
// assertable; the reaper itself is not, so that part is recorded as
// unmeasured rather than asserted.
async function testARefusedInitDrainsThePoolsItBuilt() {
  b.externalDb._resetForTest();

  var threw = null;
  try {
    b.externalDb.init({
      backends: {
        built:  okBackend(),
        broken: { query: async function () { return { rows: [], rowCount: 0 }; } },
      },
    });
  } catch (e) { threw = e; }
  check("init refuses a backend with no connect() after building an earlier pool",
    threw && threw.code === "external-db/invalid-config",
    "code=" + (threw && threw.code));

  // The operator's teardown call, on a module that never finished init.
  var shutdownThrew = null;
  try { await b.externalDb.shutdown(); } catch (e) { shutdownThrew = e; }
  check("  and shutdown() after the refusal completes",
    shutdownThrew === null, "threw=" + (shutdownThrew && shutdownThrew.message));

  helpers.unavailable("externalDb pool-reaper release after a refused init is not " +
    "observable: the orphaned pool is unreachable and its reaper is an unref'd " +
    "interval, which neither getActiveResourcesInfo() nor the libuv report " +
    "distinguishes (Node coalesces JS timers onto one handle)");

  // The module must still take a fresh config.
  b.externalDb.init({ backends: { fresh: okBackend() } });
  var names = b.externalDb.listBackends().map(function (x) { return x.name; });
  check("  and a later init takes a fresh config",
    names.length === 1 && names[0] === "fresh", "names=" + names.join(","));
  await b.externalDb.shutdown();
  b.externalDb._resetForTest();
}

// The breaker opens when the database cannot be reached. An error the database
// returns for one statement, or one the application throws, does not count.
async function testBreakerCountsOnlyAnUnavailableDatabase() {
  var failure = null;
  function driver() {
    var d = mkDriver("main");
    var answer = d.query;
    d.query = async function (client, sql, params) {
      if (failure && /widgets/.test(sql)) throw Object.assign(new Error("statement failed"), failure);
      return answer(client, sql, params);
    };
    return d;
  }
  function start() {
    b.externalDb._resetForTest();
    b.externalDb.init({ backends: { main: Object.assign(driver(), {
      dialect: "postgres", breaker: { failureThreshold: 3 }, retry: { maxAttempts: 1 },
    }) } });
  }
  function state() { return b.externalDb.listBackends()[0].breakerState; }
  async function times(n, fn) {
    var last = null;
    for (var i = 0; i < n; i++) { try { await fn(); } catch (e) { last = e; } }
    return last;
  }
  function query() { return b.externalDb.query("INSERT INTO widgets VALUES (1)", []); }
  function transaction() {
    return b.externalDb.transaction(function (tx) { return tx.query("INSERT INTO widgets VALUES (1)", []); });
  }

  var answered = [
    ["a duplicate key",            { code: "23505" }],
    ["a missing table",            { code: "42P01" }],
    ["a MySQL missing table",      { code: "ER_NO_SUCH_TABLE", errno: 1146, sqlState: "42S02" }],
    ["a MySQL duplicate key",      { code: "ER_DUP_ENTRY", errno: 1062, sqlState: "23000" }],
    ["a SQLite constraint",        { code: "ERR_SQLITE_ERROR", errcode: 2067 }],
  ];
  var unavailable = [
    ["a refused connection",       { code: "ECONNREFUSED" }],
    ["a database shutting down",   { code: "57P01" }],
    ["a MySQL connection limit",   { code: "ER_TOO_MANY_USER_CONNECTIONS", errno: 1203, sqlState: "42000" }],
    ["an error without a code",    {}],
    ["a standby that is read-only", { code: "25006" }],
    ["a session timeout",          { code: "25P03" }],
    ["an unknown commit result",   { code: "40003" }],
    ["a MySQL statement limit",    { code: "ER_MAX_PREPARED_STMT_COUNT_REACHED", errno: 1461, sqlState: "42000" }],
  ];
  for (var run of [["query", query], ["transaction", transaction]]) {
    for (var one of answered) {
      failure = one[1];
      start();
      var last = await times(5, run[1]);
      check(run[0] + ": " + one[0] + " leaves the breaker closed", state() === "closed", state());
      check(run[0] + ": " + one[0] + " still reaches the caller", last && last.code === one[1].code, last && last.code);
    }
    for (var other of unavailable) {
      failure = other[1];
      start();
      await times(5, run[1]);
      check(run[0] + ": " + other[0] + " opens the breaker", state() === "open", state());
    }
  }

  failure = null;
  start();
  var thrown = await times(5, function () {
    return b.externalDb.transaction(async function () { throw new Error("order is already paid"); });
  });
  check("transaction: an error the application throws leaves the breaker closed", state() === "closed", state());
  check("transaction: and reaches the caller", thrown.message === "order is already paid", thrown.message);

  failure = { code: "ECONNRESET" };
  start();
  await times(5, function () {
    return b.externalDb.transaction(async function (tx) {
      try { await tx.query("INSERT INTO widgets VALUES (1)", []); }
      catch (_e) { throw new Error("could not save the order"); }
    });
  });
  check("transaction: a lost connection counts when the application rethrows its own error",
    state() === "open", state());

  start();
  await times(5, function () {
    return b.externalDb.transaction(async function () {
      try { await query(); } catch (_e) { throw new Error("could not save the order"); }
    });
  });
  check("transaction: a lost connection in a separate query inside it counts", state() === "open", state());

  failure = null;
  function startWith(change) {
    b.externalDb._resetForTest();
    b.externalDb.init({ backends: { main: Object.assign(driver(), {
      dialect: "postgres", breaker: { failureThreshold: 3 }, retry: { maxAttempts: 1 },
    }, change) } });
  }
  for (var refusal of [{ code: "42501" }, { code: "ER_BAD_DB_ERROR", errno: 1049, sqlState: "42000" }]) {
    for (var call of [["query", query], ["transaction", transaction]]) {
      var refused = refusal;
      startWith({ connect: async function () { throw Object.assign(new Error("connect refused"), refused); } });
      await times(5, call[1]);
      check(call[0] + ": a connection refused with " + refusal.code + " opens the breaker", state() === "open", state());
    }
  }

  startWith({ query: function (_client, sql) {
    return /widgets/.test(sql) ? new Promise(function () {}) : Promise.resolve({ rows: [], rowCount: 0 });
  } });
  await times(5, function () {
    return b.externalDb.transaction(function (tx) {
      return b.safeAsync.withTimeout(tx.query("SELECT * FROM widgets", []), 20);
    });
  });
  check("transaction: a statement that never answers counts when the application gives up", state() === "open", state());

  startWith({ query: async function (_client, sql) {
    if (/^ROLLBACK/i.test(sql)) throw Object.assign(new Error("reset"), { code: "ECONNRESET" });
    return { rows: [], rowCount: 0 };
  } });
  thrown = await times(5, function () {
    return b.externalDb.transaction(async function () { throw new Error("order is already paid"); });
  });
  check("transaction: a rollback that loses the connection counts", state() === "open", state());
  b.externalDb._resetForTest();
}

async function run() {
  await testNotInitialized();
  await testBreakerCountsOnlyAnUnavailableDatabase();
  testInitValidation();
  testInitIdempotent();
  await testPickBackend();
  await testDefaultBackendValidation();
  await testQueryPaths();
  await testTransactionValidation();
  await testTransactionExec();
  await testHealthCheck();
  await testShutdown();
  testConfigurePool();
  await testConfigurePoolAdmitsCallersAlreadyQueued();
  await testAFailedConnectStillRelievesTheQueue();
  await testASynchronousConnectFailureAdmitsWithoutRecursing();
  await testAStandalonePoolIsNotDrainedByModuleCleanup();
  await testARefusedInitLeavesNoPoolReaping();
  await testConnectAs();
  await testRunAs();
  await testAssertRoleHardening();
  testStatementHelpers();
  await testResidencyAdvisory();
  await testResidencyGate();
  await testReplicas();
  await testPoolInternals();
  await testARefusedInitDrainsThePoolsItBuilt();
  await testPoolMinFloor();
  await testMoreConfigAndPaths();

  // Leave the registry + compliance state clean for parallel smoke files.
  b.externalDb._resetForTest();
  b.compliance.clear();
}

if (require.main === module) {
  run().then(
    function () { process.stdout.write("OK — external-db: " + helpers.getChecks() + " checks passed\n"); process.exit(0); },
    function (err) { console.error(err && err.stack); process.exit(1); }
  );
}

module.exports = { run: run };
