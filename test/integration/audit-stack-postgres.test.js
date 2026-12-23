// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Live PostgreSQL coverage for the migrated b.sql data layer that today
 * is only exercised against single-node SQLite host smoke:
 *
 *   lib/audit.js        — record() → chain-writer, checkpoint(),
 *                         _upsertAuditTip() fencing-token guard, verify(),
 *                         verifyCheckpoints()
 *   lib/audit-tools.js  — exportSlice / archive / verifyBundle / purge
 *   lib/chain-writer.js — _insertRow / counter primer / tip read on a real
 *                         backend
 *   lib/break-glass.js  — policy.set/get/list + grant + unsealRow consume,
 *                         all routed through clusterStorage to live Postgres,
 *                         including the concurrent double-claim refusal on a
 *                         1-row grant (affected-row-count claim under real
 *                         row locking on two parallel sessions)
 *   lib/crypto-field.js — a K_row (vault.row:) sealed cell stored as TEXT in
 *                         Postgres and read back, proving the typed codec
 *                         (Buffer/object) survives a real round-trip
 *
 * The driver is a docker-exec psql shim that replicates a real
 * node-postgres driver's coercions: BIGINT (int8) → JS STRING, BYTEA →
 * Node Buffer, and unquoted identifiers folded to lowercase. The
 * framework's own clusterStorage.coerceRows (frameworkSchema.COLUMN_TYPES)
 * then normalizes those back to numbers / Buffers — this test asserts that
 * normalization end-to-end against the live server, NOT a hand-coerced
 * fake.
 *
 * Flow: setupTestDb (vault + local SQLite + cryptoField schema
 * registration for the framework tables) → frameworkSchema.ensureSchema on
 * Postgres → cluster.init (leader) flips the framework into cluster mode so
 * every audit / break-glass / consent write dispatches to the external
 * Postgres backend through the SAME b.sql + clusterStorage path operators
 * run in production.
 *
 * Tables are namespaced under the default _blamejs_ prefix; setup drops and
 * recreates them so a re-run is clean and concurrent integration tests in
 * other databases don't collide (this test owns blamejs_test).
 */

var spawn        = require("node:child_process").spawn;
var execFileSync = require("node:child_process").execFileSync;
var fs   = require("node:fs");
var os   = require("node:os");
var path = require("node:path");

var helpers  = require("../helpers");
var check    = helpers.check;
var services = require("../helpers/services");
var setupTestDb    = require("../helpers/db").setupTestDb;
var teardownTestDb = require("../helpers/db").teardownTestDb;
var b = require("../../");

var CONTAINER = "blamejs-test-postgres";
var NULL_SENTINEL = "__BJNULL__";
var PSQL_ARGS = "psql -U blamejs -d blamejs_test -A " +
                "-v ON_ERROR_STOP=0 -P null=__BJNULL__ 2>&1";

// ---- one-shot psql (setup / teardown / out-of-band assertions) ----
function _psql(sql) {
  var prelude = "\\pset fieldsep '\\t'\n";
  var out = execFileSync(
    "docker",
    ["exec", "-i", CONTAINER, "sh", "-c",
     "psql -U blamejs -d blamejs_test -qtA -P null=__BJNULL__ 2>&1"],
    { input: prelude + sql + "\n", stdio: ["pipe", "pipe", "pipe"] }
  ).toString("utf8");
  if (/^ERROR:/m.test(out)) {
    throw new Error("psql setup failed for [" + sql + "]:\n" + out);
  }
  return out;
}

// The audit chain is not this test's private table. The framework emits its own
// events through the batching audit handler, and one buffered while the stack
// boots lands whenever that handler next flushes, which is somewhere inside the
// phases below. So every row count and counter here is read from the live chain
// at the instant it is asserted, and the assertions state the arithmetic the
// primitive guarantees rather than the counters a sole writer would have seen.
function _psqlNumber(sql) {
  var out = _psql(sql);
  var lines = out.split("\n").map(function (l) { return l.trim(); })
                 .filter(function (l) { return l.length > 0; });
  var n = Number(lines[lines.length - 1]);
  if (!isFinite(n)) {
    throw new Error("expected one number from [" + sql + "], got:\n" + out);
  }
  return n;
}
function _auditRows() {
  return _psqlNumber("SELECT count(*) AS n FROM _blamejs_audit_log;");
}
function _auditMax() {
  return _psqlNumber(
    'SELECT COALESCE(MAX("monotonicCounter"), 0) AS n FROM _blamejs_audit_log;');
}
// counter -> action for every row above a baseline, so an assertion can name the
// row it expected and a failure can name the rows that are actually there.
function _auditRowsAbove(counter) {
  var out = _psql('SELECT "monotonicCounter", "action" FROM _blamejs_audit_log ' +
    'WHERE "monotonicCounter" > ' + Number(counter) +
    ' ORDER BY "monotonicCounter" ASC;');
  var map = {};
  out.split("\n").forEach(function (line) {
    var parts = line.trim().split("\t");
    if (parts.length === 2 && parts[0] !== "") map[Number(parts[0])] = parts[1];
  });
  return map;
}

// ---- persistent-session docker-exec psql driver (faithful to node-postgres) ----
var _seq = 0;
function _makeDockerPgDriver() {
  return {
    connect: function () {
      return new Promise(function (resolve, reject) {
        var child = spawn(
          "docker",
          ["exec", "-i", CONTAINER, "sh", "-c",
           PSQL_ARGS + " ; echo __BLAMEJS_PSQL_EXIT__"],
          { stdio: ["pipe", "pipe", "pipe"] }
        );
        var client = { child: child, buf: "", pending: null, closed: false };
        child.on("error", function (e) {
          if (client.pending) { var p = client.pending; client.pending = null; p.reject(e); }
        });
        child.on("close", function () {
          client.closed = true;
          if (client.pending) {
            var p = client.pending; client.pending = null;
            p.reject(new Error("psql session closed mid-statement"));
          }
        });
        child.stdout.on("data", function (chunk) {
          client.buf += chunk.toString("utf8");
          _drain(client);
        });
        var primeSentinel = "__BJ_PRIME__";
        client.pending = {
          sentinel: primeSentinel,
          resolve:  function () { resolve(client); },
          reject:   reject,
        };
        client.child.stdin.write(
          "\\pset fieldsep '\\t'\n\\pset footer off\n\\set VERBOSITY verbose\n" +
          "SET bytea_output = 'hex';\n" +
          "\\echo " + primeSentinel + "\n");
      });
    },

    query: function (client, sql, params) {
      params = params || [];
      if (process.env.BJ_TRACE_SQL === "1") { try { process.stderr.write("[SQL] " + sql + "\n"); } catch (_e) {} }
      var bound = _bindParams(sql, params);
      var sentinel = "__BJ_EOR_" + (++_seq) + "__";
      return new Promise(function (resolve, reject) {
        if (client.closed) { reject(new Error("psql session is closed")); return; }
        client.pending = { sentinel: sentinel, resolve: resolve, reject: reject };
        client.child.stdin.write(bound + "\n;\n\\echo " + sentinel + "\n");
      });
    },

    close: function (client) {
      return new Promise(function (resolve) {
        if (client.closed) { resolve(); return; }
        try { client.child.stdin.end("\\q\n"); } catch (_e) { /* best effort */ }
        var done = false;
        client.child.on("close", function () { if (!done) { done = true; resolve(); } });
        setTimeout(function () {
          if (done) return;
          done = true;
          try { client.child.kill("SIGKILL"); } catch (_e) {}
          resolve();
        }, 2000);
      });
    },

    dialect: "postgres",
  };
}

function _drain(client) {
  if (!client.pending) return;
  var sentinel = client.pending.sentinel;
  var marker = "\n" + sentinel + "\n";
  var idx = client.buf.indexOf(marker);
  var startAtZero = client.buf.indexOf(sentinel + "\n") === 0;
  var block;
  if (idx !== -1) {
    block = client.buf.slice(0, idx);
    client.buf = client.buf.slice(idx + marker.length);
  } else if (startAtZero) {
    block = "";
    client.buf = client.buf.slice((sentinel + "\n").length);
  } else {
    return;
  }
  var p = client.pending;
  client.pending = null;
  var parsed;
  try { parsed = _parseBlock(block); }
  catch (e) { return p.reject(e); }
  if (parsed.error) return p.reject(parsed.error);
  p.resolve({ rows: parsed.rows, rowCount: parsed.rowCount });
}

// Inline params: Buffers as bytea hex literals (byte-faithful round-trip),
// numbers raw, booleans TRUE/FALSE, everything else single-quote-escaped.
var BYTEA_LITERAL_PREFIX = "'" + "\\" + "x";
function _bindParams(sql, params) {
  return sql.replace(/\$(\d+)/g, function (_m, n) {
    var i = Number(n) - 1;
    if (i < 0 || i >= params.length) {
      throw new Error("placeholder $" + n + " has no matching param");
    }
    var v = params[i];
    if (v === null || v === undefined) return "NULL";
    if (Buffer.isBuffer(v)) return BYTEA_LITERAL_PREFIX + v.toString("hex") + "'::bytea";
    if (typeof v === "number") return String(v);
    if (typeof v === "boolean") return v ? "TRUE" : "FALSE";
    return "'" + String(v).replace(/'/g, "''") + "'";
  });
}

var _CMD_TAG_RE = /^(INSERT|UPDATE|DELETE|MERGE|SELECT|COPY|MOVE)\b(?:\s+\d+)*\s*$/;
var _CTRL_TAG_RE = /^(BEGIN|COMMIT|ROLLBACK|SET|RESET|SAVEPOINT|RELEASE|START|CREATE|DROP|ALTER|GRANT|REVOKE|TRUNCATE|COMMENT|DO|CALL|VACUUM|ANALYZE|EXPLAIN|TABLE|SHOW|DISCARD)\b/;

// Columns the framework's audit / break-glass tables store as BYTEA — a real
// pg driver returns these as Buffers. clusterStorage.coerceRows then keeps
// them Buffers (idempotent), so the driver MUST hand Buffers up to match.
var _BYTEA_COLUMNS = { nonce: true, signature: true };

function _parseBlock(block) {
  var lines = block.split(/\r?\n/);
  while (lines.length && lines[lines.length - 1] === "") lines.pop();

  for (var i = 0; i < lines.length; i++) {
    var em = /^ERROR:\s+([0-9A-Za-z]{5}):\s*(.*)$/.exec(lines[i]);
    if (em) {
      var err = new Error("Postgres " + em[1] + ": " + em[2]);
      err.code = em[1];
      return { error: err };
    }
  }

  var affected = null;
  var dataLines = [];
  for (var j = 0; j < lines.length; j++) {
    var ln = lines[j];
    if (/^(NOTICE|WARNING|DETAIL|HINT|LINE|LOCATION|CONTEXT|STATEMENT):/.test(ln)) continue;
    var tm = _CMD_TAG_RE.exec(ln);
    if (tm) {
      var nums = ln.trim().split(/\s+/).slice(1).map(Number);
      if (nums.length) affected = nums[nums.length - 1];
      continue;
    }
    if (_CTRL_TAG_RE.test(ln) && ln.indexOf("\t") === -1) continue;
    dataLines.push(ln);
  }

  var rows = [];
  if (dataLines.length >= 1) {
    // Header row keyed AS POSTGRES REPORTS IT — lowercase for unquoted
    // identifiers, case-preserving for the double-quoted camelCase columns
    // the framework's DDL created. Kept verbatim, exactly as node-postgres
    // would key the row object.
    var headers = dataLines[0].split("\t");
    for (var k = 1; k < dataLines.length; k++) {
      var cells = dataLines[k].split("\t");
      var row = {};
      for (var c = 0; c < headers.length; c++) {
        var cell = cells[c];
        var hdr = headers[c];
        if (cell === NULL_SENTINEL || cell === undefined) { row[hdr] = null; continue; }
        if (_BYTEA_COLUMNS[hdr] === true) {
          var hex = cell.charAt(0) === "\\" && cell.charAt(1) === "x"
            ? cell.slice(2) : cell;
          row[hdr] = Buffer.from(hex, "hex");
        } else {
          // STRING — including BIGINT columns (node-postgres int8 default).
          row[hdr] = cell;
        }
      }
      rows.push(row);
    }
  }
  var rowCount = (affected !== null) ? affected : rows.length;
  return { rows: rows, rowCount: rowCount, error: null };
}

// Drop every framework table this test touches so a re-run is clean.
var FRAMEWORK_TABLES = [
  "_blamejs_audit_log", "_blamejs_consent_log", "_blamejs_audit_checkpoints",
  "_blamejs_audit_tip", "_blamejs_consent_tip", "_blamejs_audit_purge_anchor",
  "_blamejs_scheduler_ticks", "_blamejs_rate_limit_counters",
  "_blamejs_pubsub_messages", "_blamejs_api_encrypt_nonces", "_blamejs_api_keys",
  "_blamejs_sessions", "_blamejs_session_valid_from", "_blamejs_jobs",
  "_blamejs_cache", "_blamejs_cache_tags",
  "_blamejs_seeders", "_blamejs_seeders_lock", "_blamejs_break_glass_policies",
  "_blamejs_break_glass_grants", "_blamejs_leader", "_blamejs_cluster_state",
  // app-side table for break-glass + K_row storage round-trips
  "patients",
];

function _dropFrameworkTables() {
  _psql(FRAMEWORK_TABLES.map(function (t) {
    return "DROP TABLE IF EXISTS " + t + " CASCADE;";
  }).join("\n"));
}

async function run() {
  var pg = await services.requireService("postgres");
  if (!pg.ok) throw new Error("postgres unreachable: " + pg.reason);

  var tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-audit-pg-"));
  var driver = _makeDockerPgDriver();
  var driverClient = null;

  try {
    _dropFrameworkTables();

    // ---- Boot the framework: vault + local SQLite + cryptoField schema
    //      registration for the framework tables (audit_log /
    //      break_glass_* sealed-column declarations come from db.init's
    //      FRAMEWORK_SCHEMA). The "patients" app table is glass-locked +
    //      sealed for the break-glass + crypto-field portions. ----
    await setupTestDb(tmpDir, [
      {
        name: "patients",
        columns: {
          _id:        "TEXT PRIMARY KEY",
          mrn:        "TEXT",
          ssn:        "TEXT",
          residency:  "TEXT",
          notes:      "TEXT",
        },
        sealedFields: ["ssn", "notes"],
      },
    ]);

    // External backend + cluster mode. cluster.init flips
    // cluster.isClusterMode() true so clusterStorage routes the audit /
    // break-glass / consent SQL to the external Postgres backend.
    b.externalDb.init({
      backends: {
        ops: {
          connect: driver.connect, query: driver.query, close: driver.close,
          dialect: "postgres",
        },
      },
    });
    await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "postgres" });
    check("ensureSchema created _blamejs_audit_log + break-glass tables on real Postgres",
          /\b1\b/.test(_psql(
            "SELECT count(*) AS n FROM information_schema.tables " +
            "WHERE table_name = '_blamejs_break_glass_grants';").trim()));

    // Rows flushed before cluster.init go to the local database. Flushing here makes
    // that happen on every run; the chain on Postgres still starts at 1.
    await b.audit.flush();

    // Every out-of-band readback here goes through execFileSync("docker", …),
    // which blocks the event loop, so the lease heartbeat cannot fire while one is
    // in flight. At the default 30s lease the blocking windows add up past the TTL
    // under a full integration run and the node loses leadership mid-test, after
    // which every append correctly refuses with cluster/not-leader. The lease is
    // sized for a harness that blocks rather than for production.
    await b.cluster.init({
      nodeId:            "audit-stack-node",
      role:              "leader",
      externalDbBackend: "ops",
      dialect:           "postgres",
      leaseTtl:          b.constants.TIME.minutes(10),
      heartbeatInterval: b.constants.TIME.minutes(1),
    });
    check("cluster.init acquired leadership on real Postgres (gates every chain append)",
          b.cluster.isLeader() === true);
    check("framework is in cluster mode → framework SQL routes to external Postgres",
          b.clusterStorage.tableName("audit_log") === "_blamejs_audit_log");

    // A dedicated driver session for out-of-band readback assertions
    // keyed exactly as node-postgres keys rows.
    driverClient = await driver.connect();
    async function liveQueryAll(sql, params) {
      var r = await driver.query(driverClient, sql, params || []);
      return r.rows;
    }

    var chainTip = await _testAuditRecordAndChain(liveQueryAll);
    var anchoredCounter = await _testCheckpointAndFence(liveQueryAll, chainTip);
    // The instant the checkpoint anchored the chain. `archive` requires a
    // signed checkpoint covering the LAST row of the slice it bundles, so the
    // slice has to end where that checkpoint does -- see the boundary's use
    // below.
    var anchoredAt = Date.now();
    await _testCoercionFidelity(liveQueryAll);
    await _testAuditToolsBundleAndPurge(tmpDir, anchoredAt, anchoredCounter);
    await _testBreakGlass();
    await _testBreakGlassConcurrentDoubleClaim(driver);
    await _testCryptoFieldKRowRoundTrip(liveQueryAll);
    await _testTamperDetection();
    await _testClusterPurgeDeletionAgainstWormTriggers(liveQueryAll);

  } finally {
    try { if (driverClient) await driver.close(driverClient); } catch (_e) {}
    try { await b.cluster.shutdown(); } catch (_e) {}
    try { await b.externalDb.shutdown(); } catch (_e) {}
    try { await teardownTestDb(tmpDir); } catch (_e) {}
    try { _dropFrameworkTables(); } catch (_e) {}
  }
}

// ====================================================================
// 1. audit.record() → chain-writer._insertRow on real Postgres. Drives
//    the FULL primitive: counter primer (MAX(monotonicCounter)), tip read,
//    cryptoField seal, null-fill, computeRowHash, INSERT with prevHash /
//    rowHash / nonce / fencingToken, then verify() (the reader b.audit
//    ships). A correct framework verifies ok:true — the CORE proof.
// ====================================================================
async function _testAuditRecordAndChain(liveQueryAll) {
  var events = [
    { action: "system.boot",        outcome: "success" },
    { action: "auth.login.success", outcome: "success",
      actor: { userId: "u-1", ip: "10.0.0.7" } },
    { action: "consent.granted",    outcome: "success",
      actor: { userId: "u-2" },
      resource: { kind: "purpose", id: "marketing" },
      metadata: { region: "eu" } },
    { action: "system.shutdown",    outcome: "success" },
  ];
  // This test does not own the chain. Booting the stack audits the external-DB
  // queries that create the schema and take leadership, so the chain already
  // holds rows, and those are buffered until the batching handler flushes.
  // Draining first fixes a baseline the appends are then gapless from, and the
  // rows they report writing are checked against the table by action. Naming the
  // literal counters 1 to 4 instead went red twice in a full 50-file run and
  // passed every targeted re-run, because a row that arrives between two
  // assertions moves every number after it.
  await b.audit.flush();
  var rowsHeld = _auditRows();
  var base = _auditMax();
  check("the chain on Postgres is numbered from 1 after rows were flushed locally",
        rowsHeld > 0 && base === rowsHeld, "rows=" + rowsHeld + " max=" + base);
  var appended = [];
  for (var i = 0; i < events.length; i++) {
    appended.push(await b.audit.record(events[i]));
  }
  var counters = appended.map(function (a) { return a && a.monotonicCounter; });
  var gapless = counters.every(function (c, idx) {
    if (typeof c !== "number") return false;
    return idx === 0 ? c === base + 1 : c === counters[idx - 1] + 1;
  });
  var placed = _auditRowsAbove(base);
  check("audit.record returned a gapless monotonic counter per row, continuing " +
        "from what the chain already held",
        gapless, "counters=" + JSON.stringify(counters) + " base=" + base +
        " rowsAboveBase=" + JSON.stringify(placed));

  var eachPlaced = counters.every(function (c, idx) {
    return placed[c] === events[idx].action;
  });
  check("every row audit.record reported is in _blamejs_audit_log under its own " +
        "action on real Postgres",
        eachPlaced, "counters=" + JSON.stringify(counters) +
        " rowsAboveBase=" + JSON.stringify(placed));

  // The reader b.audit.verify uses, against the live table.
  var v = await b.audit.verify({});
  check("audit.verify walks the live Postgres chain and returns ok:true " +
        "(a valid chain on the operator's external DB must verify)", v.ok === true);
  check("audit.verify counted every stored row",
        v.ok === true && v.rowsVerified >= rowsHeld + 4,
        "rowsVerified=" + v.rowsVerified + " rowsHeld=" + rowsHeld);
  if (!v.ok) {
    check("AUDIT-VERIFY DETAIL: verify reports '" + v.reason + "' at row " +
          v.breakAt + " on an untampered live chain", false);
  }

  // Every row's prevHash must equal the previous row's rowHash: chain linkage
  // actually persisted, not a per-row island. Walking every adjacent pair rather
  // than the first two also covers whatever row the framework added.
  var linked = await liveQueryAll(
    'SELECT "monotonicCounter", "prevHash", "rowHash" FROM _blamejs_audit_log ' +
    'ORDER BY "monotonicCounter" ASC', []);
  var brokenAt = null;
  for (var li = 1; li < linked.length; li++) {
    if (linked[li].prevHash !== linked[li - 1].rowHash) {
      brokenAt = linked[li].monotonicCounter;
      break;
    }
  }
  check("chain links across every adjacent row on Postgres " +
        "(row[n].prevHash === row[n-1].rowHash)",
        linked.length >= rowsHeld + 4 && brokenAt === null,
        "rows=" + linked.length + " rowsHeld=" + rowsHeld + " brokenAt=" + brokenAt);

  // Counter primer correctness: a brand-new chain-writer (fresh in-process
  // state via record after flush) must read MAX(monotonicCounter) from the
  // live table and continue, not restart at 1. Reset the audit module's
  // chain-writer in-process counter and append once more.
  b.audit._resetForTest();
  // _resetForTest tore down cluster wiring's audit ties but cluster mode
  // and externalDb remain; the counter primer re-reads MAX from Postgres. It
  // also shut the batching handler down, so no framework row can land between
  // the MAX read below and the append that follows it.
  var maxBefore = _auditMax();
  var rowsBefore = _auditRows();
  var more = await b.audit.record({ action: "system.boot", outcome: "success" });
  check("counter primer read MAX(monotonicCounter) from live Postgres on a " +
        "fresh chain-writer (continued from the live MAX, did not restart at 1)",
        more.monotonicCounter === maxBefore + 1 && maxBefore >= base + 4,
        "monotonicCounter=" + JSON.stringify(more.monotonicCounter) +
        " maxBefore=" + maxBefore + " base=" + base +
        " rows_in_pg=" + _auditRows());
  check("the primer-continued append is in the table",
        _auditRows() === rowsBefore + 1 && _auditMax() === maxBefore + 1,
        "rowsNow=" + _auditRows() + " rowsBefore=" + rowsBefore + " maxBefore=" + maxBefore);
  return more.monotonicCounter;
}

// ====================================================================
// 2. audit.checkpoint() → _insertCheckpoint + _upsertAuditTip fencing
//    guard on real Postgres. The tip UPSERT's WHERE clause
//    (storedToken <= EXCLUDED.token) is the canonical fencing-token guard;
//    a strictly-lower incoming token must be FENCED_OUT.
// ====================================================================
async function _testCheckpointAndFence(liveQueryAll, chainTip) {
  // The chain tip is whatever the live MAX is when the checkpoint runs, which is
  // at least the counter the previous phase appended.
  var tipNow = _auditMax();
  var ck = await b.audit.checkpoint({});
  check("audit.checkpoint anchored the live chain tip",
        ck && ck.atMonotonicCounter === tipNow && tipNow >= chainTip,
        "atMonotonicCounter=" + (ck && ck.atMonotonicCounter) +
        " liveMax=" + tipNow + " chainTip=" + chainTip);

  var ckCount = _psql("SELECT count(*) AS n FROM _blamejs_audit_checkpoints;");
  check("checkpoint row landed in _blamejs_audit_checkpoints on Postgres",
        /\b1\b/.test(ckCount.trim()));

  var tip = await liveQueryAll(
    'SELECT "scope", "atMonotonicCounter", "fencingToken" FROM _blamejs_audit_tip ' +
    "WHERE scope = 'audit'", []);
  check("_upsertAuditTip wrote the single audit-tip row on Postgres",
        tip.length === 1 && tip[0].scope === "audit");
  check("audit-tip atMonotonicCounter coerced BIGINT→number and matches the chain tip",
        Number(tip[0].atMonotonicCounter) === ck.atMonotonicCounter,
        "tip=" + tip[0].atMonotonicCounter + " checkpoint=" + ck.atMonotonicCounter);

  // verifyCheckpoints walks the live checkpoints + confirms the anchored
  // row still has its rowHash (ML-DSA signature verify + row match).
  var vc = await b.audit.verifyCheckpoints();
  check("audit.verifyCheckpoints returns ok:true against the live Postgres checkpoint",
        vc.ok === true && vc.checkpointsVerified === 1);
  if (!vc.ok) {
    check("VERIFY-CHECKPOINTS DETAIL: '" + vc.reason + "' at " + vc.breakAt, false);
  }

  // Fencing-token guard. The audit-tip currently holds the leader's
  // fencingToken. Directly UPSERT a HIGHER token (accepted) then attempt a
  // LOWER token (must be fenced out → 0 RETURNING rows). We exercise the
  // exact b.sql UPSERT shape the framework emits via a raw psql round-trip
  // so the DB-level guard is what's tested, not application state.
  var curTok = Number(tip[0].fencingToken);
  // Higher token accepted: storedToken <= EXCLUDED.token.
  var higher = _psql(
    'INSERT INTO _blamejs_audit_tip ("scope","atMonotonicCounter","rowHash","signedAt","fencingToken") ' +
    "VALUES ('audit', " + ck.atMonotonicCounter + ", 'h', 's', " + (curTok + 10) + ") " +
    'ON CONFLICT ("scope") DO UPDATE SET "fencingToken" = EXCLUDED."fencingToken" ' +
    'WHERE _blamejs_audit_tip."fencingToken" <= EXCLUDED."fencingToken" ' +
    'RETURNING "fencingToken";');
  check("fencing guard ACCEPTS a higher incoming token (RETURNING produced a row)",
        new RegExp("\\b" + (curTok + 10) + "\\b").test(higher));
  // Lower token rejected: WHERE storedToken(curTok+10) <= EXCLUDED(curTok+1) is false.
  var lower = _psql(
    'INSERT INTO _blamejs_audit_tip ("scope","atMonotonicCounter","rowHash","signedAt","fencingToken") ' +
    "VALUES ('audit', " + ck.atMonotonicCounter + ", 'h2', 's2', " + (curTok + 1) + ") " +
    'ON CONFLICT ("scope") DO UPDATE SET "fencingToken" = EXCLUDED."fencingToken" ' +
    'WHERE _blamejs_audit_tip."fencingToken" <= EXCLUDED."fencingToken" ' +
    'RETURNING "fencingToken";');
  // The DO UPDATE ... WHERE that filters out the row yields no RETURNING
  // output (no data line; only the "INSERT 0 0" tag).
  check("fencing guard REJECTS a strictly-lower incoming token (0 RETURNING rows → FENCED_OUT)",
        lower.indexOf(String(curTok + 1)) === -1);
  var stillHigh = _psql('SELECT "fencingToken" FROM _blamejs_audit_tip WHERE scope=\'audit\';');
  check("stored fencingToken stayed at the higher value (lower token did not overwrite)",
        new RegExp("\\b" + (curTok + 10) + "\\b").test(stillHigh.trim()));
  return ck.atMonotonicCounter;
}

// ====================================================================
// 3. Coercion fidelity on the live readback: the framework reader expects
//    camelCase keys + number counters + Buffer nonces, but Postgres hands
//    BIGINT back as a STRING and BYTEA as a Buffer. clusterStorage.coerceRows
//    must normalize. We read THROUGH clusterStorage (the framework path) and
//    assert the normalized JS shape — not the raw driver shape.
// ====================================================================
async function _testCoercionFidelity() {
  // Compose via b.sql so the camelCase column is double-quoted (Postgres
  // folds an unquoted identifier to lowercase). Bare logical table name —
  // clusterStorage rewrites audit_log → _blamejs_audit_log + coerces the row.
  var built = require("../../lib/sql").select("audit_log", { dialect: "sqlite" })
    .orderBy("monotonicCounter", "asc")
    .limit(1)
    .toSql();
  var rows = await b.clusterStorage.executeAll(built.sql, built.params);
  check("clusterStorage.executeAll read an audit row back from live Postgres",
        rows.length === 1);
  var row = rows[0];
  check("coercion: monotonicCounter is a JS number after clusterStorage.coerceRows " +
        "(node-postgres handed it back as a BIGINT string)",
        typeof row.monotonicCounter === "number" && row.monotonicCounter ===
          _psqlNumber('SELECT MIN("monotonicCounter") AS n FROM _blamejs_audit_log;'));
  check("coercion: recordedAt BIGINT coerced to a JS number",
        typeof row.recordedAt === "number");
  check("coercion: nonce BYTEA coerced to a Node Buffer",
        Buffer.isBuffer(row.nonce));
  check("coercion: rowHash stays a string under the camelCase key the reader uses",
        typeof row.rowHash === "string" && row.rowHash.length > 0);
}

// ====================================================================
// 4. audit-tools exportSlice → verifyBundle round-trip reading from the
//    live Postgres audit_log via the DEFAULT clusterStorage readers, then
//    archive (needs a covering checkpoint) → verifyBundle, then the purge
//    monotonic gate + the live anchor UPSERT through clusterStorage.
// ====================================================================
async function _testAuditToolsBundleAndPurge(tmpDir, anchoredAt, anchoredCounter) {
  var pass = Buffer.from("audit-bundle-passphrase-not-secret-1234567890", "utf8");

  // exportSlice reads rows from the live Postgres audit_log (default
  // _defaultReadRows → clusterStorage.executeAll) and writes an encrypted
  // bundle to disk. audit-tools refuses an existing out dir — pass a fresh
  // (non-existent) path under tmpDir.
  var exDir = path.join(tmpDir, "export-bundle");
  // exportSlice is unbounded, so it covers the chain as it stands here.
  var rowsBeforeExport = _auditRows();
  var ex = await b.auditTools.exportSlice({ out: exDir, passphrase: pass });
  check("audit-tools.exportSlice read the live Postgres chain + wrote a bundle " +
        "covering every row", ex.rowCount === rowsBeforeExport,
        "rowCount=" + ex.rowCount + " rowsInChain=" + rowsBeforeExport);

  var exVerify = await b.auditTools.verifyBundle({ in: exDir, passphrase: pass });
  check("audit-tools.verifyBundle round-trips the exported live-Postgres slice " +
        "(ok:true, walks the prevHash→rowHash chain)",
        exVerify.ok === true && exVerify.rowsVerified === ex.rowCount,
        "rowsVerified=" + exVerify.rowsVerified + " exported=" + ex.rowCount);
  if (!exVerify.ok) {
    check("EXPORT-VERIFY DETAIL: '" + exVerify.reason + "'", false);
  }

  // `archive` requires a signed checkpoint covering the LAST row of the slice
  // it bundles, and the checkpoint this run took anchors the tip the chain had
  // reached then. So the slice ends where that checkpoint does: `before` is the
  // instant the checkpoint was taken, not "now plus an hour".
  //
  // A `before` of now+1h bundles every row the chain has reached by the time
  // this phase runs, and the phases between the checkpoint and here emit rows
  // of their own -- so the tip moves past the anchor and the anchor no longer
  // covers it. That failed as "no signed checkpoint covers counter=15" in a
  // full run and passed standalone, and it moved to counter=16 the moment this
  // release added an audit emission anywhere upstream: a boundary defined by
  // wall-clock rather than by the anchor is a boundary that whatever runs in
  // between gets to move.
  //
  // Taking a FRESH checkpoint here instead does not work and is not the fix:
  // the fencing phase above deliberately UPSERTs a higher fencingToken to
  // prove a lower one is refused, so any later checkpoint is fenced out by
  // design.
  var arDir = path.join(tmpDir, "archive-bundle");
  var ar = await b.auditTools.archive({
    out:        arDir,
    before:     anchoredAt,
    passphrase: pass,
  });
  check("audit-tools.archive bundled every live-Postgres row under a covering " +
        "checkpoint (the slice ends at the anchored counter)",
        ar.rowCount === anchoredCounter,
        "rowCount=" + ar.rowCount + " anchoredCounter=" + anchoredCounter);

  var arVerify = await b.auditTools.verifyBundle({ in: arDir, passphrase: pass });
  check("audit-tools.verifyBundle confirms the archive chain + checkpoint signature " +
        "over live-Postgres rows (ok:true)", arVerify.ok === true);
  check("archive bundle is kind 'archive' (carries the off-chain checkpoint anchor)",
        arVerify.kind === "archive");

  // purge monotonic gate. Drive the real purge() flow but inject a no-op
  // apply so we exercise the verifyBundle + monotonic-anchor logic against
  // the live archive WITHOUT physically deleting the chain mid-test (the
  // local purgeAuditChain path is single-node-only). Then separately
  // exercise the LIVE anchor UPSERT through clusterStorage so the
  // _blamejs_audit_purge_anchor table's b.sql UPSERT is proven on Postgres.
  var applied = null;
  var purgeRes = await b.auditTools.purge({
    confirm:    true,
    archive:    arDir,
    passphrase: pass,
    readAnchor: function () { return Promise.resolve(null); },   // origin: first purge
    apply: function (args) {
      applied = args;
      return Promise.resolve({
        rowsDeleted: ar.rowCount, checkpointsDeleted: 0,
        archiveBundleId: args.archiveBundleId,
      });
    },
  });
  check("audit-tools.purge verified the archive + passed the monotonic gate " +
        "(firstCounter===1 from origin) and reported rowsDeleted",
        purgeRes.purged === true && purgeRes.rowsDeleted === ar.rowCount &&
        applied && Number(applied.lastPurgedCounter) === anchoredCounter,
        "rowsDeleted=" + purgeRes.rowsDeleted + " bundled=" + ar.rowCount +
        " lastPurgedCounter=" + (applied && applied.lastPurgedCounter) +
        " anchoredCounter=" + anchoredCounter);

  // Now prove the live anchor UPSERT (the only piece of purge's default
  // apply that targets the external DB via clusterStorage) actually runs on
  // Postgres: run _defaultApplyPurge's anchor write shape directly.
  await b.clusterStorage.execute(
    'INSERT INTO _blamejs_audit_purge_anchor ' +
    '("scope","lastPurgedCounter","lastPurgedRowHash","archiveBundleId","purgedAt") ' +
    "VALUES ('audit', ?, ?, ?, ?) " +
    'ON CONFLICT ("scope") DO UPDATE SET ' +
    '"lastPurgedCounter" = EXCLUDED."lastPurgedCounter", ' +
    '"lastPurgedRowHash" = EXCLUDED."lastPurgedRowHash", ' +
    '"archiveBundleId" = EXCLUDED."archiveBundleId", ' +
    '"purgedAt" = EXCLUDED."purgedAt"',
    [5, "anchor-hash", "bundle-1", Date.now()]);
  var anchorReadBack = await b.clusterStorage.executeOne(
    'SELECT "lastPurgedCounter", "lastPurgedRowHash" FROM _blamejs_audit_purge_anchor WHERE "scope" = ?',
    ["audit"]);
  check("purge anchor UPSERT through b.sql + clusterStorage landed on Postgres + " +
        "coerced lastPurgedCounter BIGINT→number",
        anchorReadBack && anchorReadBack.lastPurgedCounter === 5 &&
        anchorReadBack.lastPurgedRowHash === "anchor-hash");

}

// The REAL cluster deletion, with no injected apply. Runs LAST, because it
// removes rows.
//
// Every purge assertion above uses a no-op apply so the chain survives for
// the sections in between — which means the actual DELETE, and the
// append-only BEFORE-DELETE trigger ensureSchema installs on these tables,
// were never executed against this backend. That is the configuration in
// which the bug cannot appear: the cluster branch deleted straight through a
// trigger it did not know about, so a cluster purge failed AFTER the signed
// boundary had been recorded, leaving rows present that verification skips.
//
// The counter has to match real rows. A DELETE that matches none never fires
// a per-row trigger, so it passes whether or not the guard is suspended.
async function _testClusterPurgeDeletionAgainstWormTriggers(liveQueryAll) {
  // The tamper-detection section above drops both guards so it can edit a
  // row, so put them back — this test is about what a purge does when the
  // guard IS installed, and without that it would pass for the wrong reason.
  await b.frameworkSchema.ensureSchema({ externalDbBackend: "ops", dialect: "postgres" });

  var before = await liveQueryAll(
    'SELECT "monotonicCounter" FROM _blamejs_audit_log ORDER BY "monotonicCounter" ASC');
  check("there are rows for the purge deletion to act on", before.length > 0,
        "rows=" + before.length);
  var through = Number(before[0].monotonicCounter);

  // Prove the guard is live before relying on it. What it refuses is a row no
  // anchor accounts for — which, before this purge runs, is every row. A test
  // that skipped this would pass whether the trigger existed or not.
  //
  // It deliberately targets a row ABOVE the boundary this purge is about to
  // claim: after the purge, rows at or below that boundary ARE licensed to be
  // missing, and refusing to delete rows the signed anchor already says may be
  // absent would protect nothing. The guard's job is the rows nothing accounts
  // for.
  var guardLive = null;
  try {
    await b.clusterStorage.execute(
      'DELETE FROM audit_log WHERE "monotonicCounter" >= ?', [through]);
  } catch (e) { guardLive = e; }
  check("the append-only guard refuses an ordinary DELETE of unaccounted rows",
        guardLive !== null && /append-only/i.test(guardLive.message || ""),
        String(guardLive && guardLive.message).slice(0, 160));
  // Asserted on the rows themselves, not a row count: the refusal is audited,
  // so the table legitimately GAINS a query-failure row while losing none.
  var survived = await liveQueryAll(
    'SELECT "monotonicCounter" FROM _blamejs_audit_log WHERE "monotonicCounter" >= $1',
    [through]);
  check("and the rows it tried to remove are all still there",
        survived.length >= 1, "surviving=" + survived.length);

  var refused = null;
  try {
    await b.db.purgeAuditChain({ lastPurgedCounter: through });
  } catch (e) { refused = e; }
  check("purgeAuditChain's cluster DELETE passes the live append-only trigger",
        refused === null, String(refused && refused.message).slice(0, 200));

  var after = await liveQueryAll(
    'SELECT "monotonicCounter" FROM _blamejs_audit_log WHERE "monotonicCounter" <= $1',
    [through]);
  check("and the row it covered is actually gone", after.length === 0,
        "remaining=" + after.length);

  // The guard is never taken off, and it is not switched off either. It stays
  // installed and decides per row against the boundary the purge anchor
  // records — so a purge opens no window in which another connection may
  // delete audit rows, and no session can grant itself the permission.
  check("postgres bounds the guard by the anchor rather than a session flag",
        b.frameworkSchema.wormGuardIsAnchorBounded("postgres") === true);

  // The flag the guard used to read is gone. Setting it now buys nothing —
  // which is the point: `SET LOCAL blamejs.audit_purge = 'on'` is available to
  // any session holding the framework's own role, so a guard that honoured it
  // could be self-granted by exactly the caller it exists to stop. Measured on
  // this server with a non-owner role: the flag turned a refused DELETE into
  // an accepted one, while DROP TRIGGER stayed refused.
  // Target a row that is known to be there. `through + 50` named a counter
  // nothing had to occupy, and on a table whose rows do not reach it the
  // DELETE matched none, fired no per-row trigger, raised nothing, and read
  // as a guard that had been switched off. That is the trap this file's own
  // header describes, applied to the check above it but not to this one.
  var unaccounted = await liveQueryAll(
    'SELECT "monotonicCounter" FROM _blamejs_audit_log WHERE "monotonicCounter" > $1' +
    ' ORDER BY "monotonicCounter" DESC LIMIT 1', [through]);
  check("there is a row above the purge boundary for the flag to be tried against",
        unaccounted.length === 1, "rows=" + unaccounted.length);
  var target = Number(unaccounted[0].monotonicCounter);

  var flagged = null;
  try {
    await b.clusterStorage.transaction(async function (tx) {
      await tx.execute("SET LOCAL blamejs.audit_purge = 'on'", []);
      await tx.execute(
        'DELETE FROM audit_log WHERE "monotonicCounter" >= ?', [target]);
    });
  } catch (e) { flagged = e; }
  check("a session that sets the old flag still cannot delete beyond the boundary",
        flagged !== null && /append-only/i.test(flagged.message || ""),
        String(flagged && flagged.message).slice(0, 160));

  // A row read INSIDE a transaction has to come back in the same JS types as
  // the identical read outside one. node-postgres returns BIGINT as a decimal
  // string, so without the same coercion `execute` applies, a counter is a
  // number on one path and a string on the other — arithmetic and strict
  // comparison then diverge depending on whether a caller happened to be in a
  // transaction. SQLite cannot show this: both are already numbers there.
  var txTypedRow = null;
  var plainTypedRow = await b.clusterStorage.executeOne(
    'SELECT "monotonicCounter", "rowHash", nonce FROM audit_log ORDER BY "monotonicCounter" ASC LIMIT 1');
  await b.clusterStorage.transaction(async function (tx) {
    txTypedRow = await tx.executeOne(
      'SELECT "monotonicCounter", "rowHash", nonce FROM audit_log ORDER BY "monotonicCounter" ASC LIMIT 1');
  });
  check("a transaction read returns the same counter type as a plain read",
        txTypedRow !== null && plainTypedRow !== null &&
        typeof txTypedRow.monotonicCounter === typeof plainTypedRow.monotonicCounter &&
        typeof txTypedRow.monotonicCounter === "number",
        "tx=" + typeof (txTypedRow && txTypedRow.monotonicCounter) +
        " plain=" + typeof (plainTypedRow && plainTypedRow.monotonicCounter));
  check("and the same counter value",
        txTypedRow && plainTypedRow &&
        Number(txTypedRow.monotonicCounter) === Number(plainTypedRow.monotonicCounter));

  // A row the anchor does not cover is refused on any connection, including
  // the one the purge itself used. The boundary is the whole permission.
  var liveRows = await liveQueryAll(
    'SELECT "monotonicCounter" FROM _blamejs_audit_log ' +
    'WHERE "monotonicCounter" > (SELECT "lastPurgedCounter" FROM _blamejs_audit_purge_anchor WHERE scope = $1) ' +
    'ORDER BY "monotonicCounter" DESC LIMIT 1', ["audit"]);
  check("there is a row above the boundary for the guard to refuse",
        liveRows.length === 1, "candidates=" + liveRows.length);
  var beyond = null;
  try {
    await b.clusterStorage.execute(
      'DELETE FROM audit_log WHERE "monotonicCounter" = ?',
      [Number(liveRows[0].monotonicCounter)]);
  } catch (e) { beyond = e; }
  check("a row above the anchored boundary is refused",
        beyond !== null && /append-only/i.test(beyond.message || ""),
        String(beyond && beyond.message).slice(0, 160));

  // And a checkpoint above it too — the same rule, read from the column that
  // table records its position in. Targeted at a checkpoint that EXISTS above
  // the boundary: a DELETE matching no rows never fires a per-row trigger, so
  // it would "succeed" and prove nothing.
  // Read the boundary rather than assuming it is still `through` — earlier
  // sections in this file purge too, and the anchor records the latest one.
  var anchorRows = await liveQueryAll(
    'SELECT "lastPurgedCounter" FROM _blamejs_audit_purge_anchor WHERE scope = $1',
    ["audit"]);
  check("the anchor records a boundary for the guard to read",
        anchorRows.length === 1, "anchors=" + anchorRows.length);
  check("the anchor's boundary is a real counter", Number.isFinite(
    Number(anchorRows[0].lastPurgedCounter)), String(anchorRows[0].lastPurgedCounter));

  // `audit_checkpoints` is bounded by the column IT records its position in,
  // which is not the one `audit_log` uses. Asserted on the installed function
  // body rather than by deleting a checkpoint: at this point in the file the
  // leader has been fenced by an earlier section, so no new checkpoint can be
  // written to delete, and a DELETE matching nothing never fires a per-row
  // trigger — it would pass on an empty set and prove nothing. A wrong column
  // baked into that SQL is exactly what this catches.
  var ckptFn = _psql(
    "SELECT pg_get_functiondef(p.oid) AS d FROM pg_proc p " +
    "WHERE p.proname = '_blamejs_audit_checkpoints_worm_block';");
  check("the checkpoint guard bounds on atMonotonicCounter",
        /atMonotonicCounter/.test(ckptFn) && /lastPurgedCounter/.test(ckptFn),
        String(ckptFn).slice(0, 200));
  var logFn = _psql(
    "SELECT pg_get_functiondef(p.oid) AS d FROM pg_proc p " +
    "WHERE p.proname = '_blamejs_audit_log_worm_block';");
  check("and the audit-log guard bounds on monotonicCounter",
        /monotonicCounter/.test(logFn) && !/atMonotonicCounter/.test(logFn),
        String(logFn).slice(0, 200));
  var consentFn = _psql(
    "SELECT pg_get_functiondef(p.oid) AS d FROM pg_proc p " +
    "WHERE p.proname = '_blamejs_consent_log_worm_block';");
  check("and consent_log permits no deletion at all, having no purge path",
        /FALSE/i.test(consentFn) && !/lastPurgedCounter/.test(consentFn),
        String(consentFn).slice(0, 200));

}

// ====================================================================
// 5. break-glass policy + grant + unsealRow consume — the WHOLE flow
//    routed through clusterStorage to live Postgres: policy UPSERT (sealed),
//    policy.get/list (unseal + decode), grant (TOTP factor verify → sealed
//    grant row INSERT, with the issuedToActorHash derived hash NOT NULL
//    populated), then unsealRow (grant fetch + atomic rowsConsumed++ +
//    glass-locked column unseal of a real app row stored on Postgres).
// ====================================================================
async function _testBreakGlass() {
  b.breakGlass.init({ trustProxy: false });

  // The glass-locked app table is an OPERATOR table — the framework does
  // not own its DDL. In cluster mode break-glass reads it from the external
  // Postgres, so create it there with the same column shape db.init
  // registered for cryptoField sealing.
  _psql('CREATE TABLE IF NOT EXISTS patients (' +
        '"_id" TEXT PRIMARY KEY, "mrn" TEXT, "ssn" TEXT, ' +
        '"residency" TEXT, "notes" TEXT);');

  // Seed a glass-locked app row in Postgres via the framework's own write
  // path (clusterStorage) so the SSN column is cryptoField-sealed on disk.
  var patient = b.cryptoField.sealRow("patients", {
    _id: "patient-001", mrn: "MRN-1", ssn: "123-45-6789",
    residency: "eu", notes: "high blood pressure",
  });
  await b.clusterStorage.execute(
    'INSERT INTO patients ("_id","mrn","ssn","residency","notes") VALUES (?,?,?,?,?)',
    [patient._id, patient.mrn, patient.ssn, patient.residency, patient.notes]);
  var sealedOnDisk = _psql("SELECT ssn FROM patients WHERE _id = 'patient-001';");
  check("break-glass: glass-locked ssn is stored SEALED (vault:-prefixed) on Postgres",
        /vault[:.]/.test(sealedOnDisk.trim()));

  // policy.set → UPSERT into _blamejs_break_glass_policies (sealed columns).
  var setRes = await b.breakGlass.policy.set("patients", {
    columns:         ["ssn", "notes"],
    factors:         ["totp"],
    grantTtl:        b.constants.TIME.minutes(15),
    maxRowsPerGrant: 1,
    reasonMinLength: 12,
    pinIp:           false,
    sessionPin:      false,
  });
  check("break-glass: policy.set UPSERT landed on Postgres", setRes.applied === true);
  var polCount = _psql("SELECT count(*) AS n FROM _blamejs_break_glass_policies;");
  check("break-glass: one policy row physically present on Postgres",
        /\b1\b/.test(polCount.trim()));

  // policy.get round-trips the sealed/encoded policy from Postgres.
  var got = await b.breakGlass.policy.get("patients");
  check("break-glass: policy.get reads + unseals the Postgres policy row",
        got && got.table === "patients" &&
        got.columns.length === 2 && got.columns.indexOf("ssn") !== -1);
  check("break-glass: policy numeric fields coerced (grantTtl is a number)",
        typeof got.grantTtl === "number" && got.grantTtl > 0);

  var listed = await b.breakGlass.policy.list();
  check("break-glass: policy.list enumerates the glass-locked table from Postgres",
        listed.length === 1 && listed[0].table === "patients");

  // grant — mint a TOTP-backed grant. Generate a real TOTP secret + a code
  // valid at a fixed clock the verifier is threaded with.
  var totpSecret = b.auth.totp.generateSecret();
  var nowMs = Date.now();
  var code = b.auth.totp.generate(totpSecret, { now: nowMs });
  var req = {
    user:    { id: "dr-house", scopes: [] },
    socket:  { remoteAddress: "127.0.0.1" },
    headers: { "user-agent": "test-agent" },
    method:  "POST",
    url:     "/admin/break-glass",
  };
  var handle = await b.breakGlass.grant({
    req:     req,
    table:   "patients",
    columns: ["ssn"],
    reason:  "ER admit verifying identity for patient-001",
    factor:  { type: "totp", secret: totpSecret, code: code, now: nowMs },
  });
  check("break-glass: grant minted after live TOTP verify (handle has an id)",
        handle && typeof handle.id === "string" && handle.id.indexOf("bg-") === 0);

  var grantCount = _psql("SELECT count(*) AS n FROM _blamejs_break_glass_grants;");
  check("break-glass: grant row physically landed on Postgres", /\b1\b/.test(grantCount.trim()));
  // The grants DDL declares issuedToActorHash TEXT NOT NULL; the cryptoField
  // derived hash must have populated it, or the INSERT would have failed the
  // NOT NULL constraint on Postgres (strict) — assert it's non-null.
  var hashCell = _psql('SELECT "issuedToActorHash" FROM _blamejs_break_glass_grants LIMIT 1;');
  check("break-glass: issuedToActorHash NOT-NULL derived column populated on Postgres",
        hashCell.trim().length > 0 && !/__BJNULL__/.test(hashCell));

  // unsealRow consume — fetch grant from Postgres, atomic rowsConsumed++,
  // unseal the glass-locked ssn of the real Postgres-stored row.
  var unsealed = await b.breakGlass.unsealRow(handle, "patients", "patient-001");
  check("break-glass: unsealRow returned the decrypted glass-locked ssn",
        unsealed && unsealed.ssn === "123-45-6789");

  var consumed = _psql('SELECT "rowsConsumed" FROM _blamejs_break_glass_grants LIMIT 1;');
  check("break-glass: atomic rowsConsumed++ persisted on Postgres (now 1)",
        /\b1\b/.test(consumed.trim()));

  // Second consume on a maxRowsPerGrant:1 grant must be refused (exhausted).
  var exhaustedErr = null;
  try { await b.breakGlass.unsealRow(handle, "patients", "patient-001"); }
  catch (e) { exhaustedErr = e; }
  check("break-glass: second unseal refused — grant exhausted (row-by-row auth on Postgres)",
        exhaustedErr && /exhausted/i.test((exhaustedErr.code || "") + (exhaustedErr.message || "")));
}

// ====================================================================
// 5b. break-glass concurrent double-claim — TWO in-flight unsealRow calls
//     redeeming the SAME 1-row grant against DIFFERENT rows must admit
//     exactly ONE. The claim is the atomic UPDATE ... SET rowsConsumed =
//     rowsConsumed + 1 WHERE rowsConsumed < maxRowsPerGrant, and the
//     AFFECTED-ROW COUNT is the per-caller win/lose signal — under real
//     Postgres row locking, on two SEPARATE pooled psql sessions
//     (concurrency the single-connection node:sqlite layer-0 run cannot
//     produce). A dedicated holder session takes FOR UPDATE on the grant
//     row so BOTH claim UPDATEs park behind it while both callers'
//     pre-flight reads (MVCC snapshot reads — not blocked) observe
//     rowsConsumed = 0; releasing the lock lets Postgres serialize the
//     two UPDATEs — the loser re-evaluates its WHERE against the winner's
//     committed increment and changes 0 rows. Inferring the claim from a
//     re-read of rowsConsumed instead admits BOTH callers (the winner's
//     increment is visible to the loser's re-read), unsealing two
//     regulated records under a maxRowsPerGrant:1 grant.
// ====================================================================
async function _testBreakGlassConcurrentDoubleClaim(driver) {
  // A second glass-locked row so the two redemptions target DIFFERENT
  // rows — a same-row retry can't mask a double-spend.
  var patient2 = b.cryptoField.sealRow("patients", {
    _id: "patient-002", mrn: "MRN-2", ssn: "987-65-4321",
    residency: "eu", notes: "type 2 diabetes",
  });
  await b.clusterStorage.execute(
    'INSERT INTO patients ("_id","mrn","ssn","residency","notes") VALUES (?,?,?,?,?)',
    [patient2._id, patient2.mrn, patient2.ssn, patient2.residency, patient2.notes]);

  // Fresh 1-row grant — the policy from the previous section already pins
  // maxRowsPerGrant: 1 (row-by-row auth).
  var totpSecret = b.auth.totp.generateSecret();
  var nowMs = Date.now();
  var code = b.auth.totp.generate(totpSecret, { now: nowMs });
  var req = {
    user:    { id: "dr-house", scopes: [] },
    socket:  { remoteAddress: "127.0.0.1" },
    headers: { "user-agent": "test-agent" },
    method:  "POST",
    url:     "/admin/break-glass",
  };
  var handle = await b.breakGlass.grant({
    req:     req,
    table:   "patients",
    columns: ["ssn"],
    reason:  "ER admit disambiguating two candidate records",
    factor:  { type: "totp", secret: totpSecret, code: code, now: nowMs },
  });
  check("break-glass double-claim: fresh 1-row grant minted (rowsRemaining 1)",
        handle && handle.rowsRemaining === 1);

  // Hold the grant row's lock from a dedicated raw session so BOTH claim
  // UPDATEs park behind it — removing every timing assumption: neither
  // caller can win the slot before both have reached the atomic claim.
  var holder = await driver.connect();
  var race = null;
  try {
    await driver.query(holder, "BEGIN", []);
    var locked = await driver.query(holder,
      'SELECT "_id" FROM _blamejs_break_glass_grants ' +
      "WHERE \"_id\" = '" + handle.id + "' FOR UPDATE", []);
    check("break-glass double-claim: holder session locked the grant row",
          locked.rows.length === 1);

    race = Promise.allSettled([
      b.breakGlass.unsealRow(handle, "patients", "patient-001"),
      b.breakGlass.unsealRow(handle, "patients", "patient-002"),
    ]);

    // Both claim UPDATEs must be observed BLOCKED on the held row lock —
    // the proof that both callers passed the pre-flight counter check and
    // committed to the atomic claim before either could win.
    await helpers.waitUntil(function () {
      var n = _psql(
        "SELECT count(*) AS n FROM pg_stat_activity " +
        "WHERE wait_event_type = 'Lock' " +
        "AND query LIKE 'UPDATE%_blamejs_break_glass_grants%';").trim();
      return Number(n) >= 2;
    }, {
      timeoutMs: 15000,
      label:     "break-glass double-claim: both claim UPDATEs blocked on the held grant-row lock",
    });
  } finally {
    try { await driver.query(holder, "COMMIT", []); } catch (_e) { /* best effort */ }
    try { await driver.close(holder); } catch (_e) { /* best effort */ }
  }

  var results = await race;
  var ok  = results.filter(function (r) { return r.status === "fulfilled"; });
  var bad = results.filter(function (r) { return r.status === "rejected"; });
  check("break-glass double-claim: exactly ONE of two concurrent unseals " +
        "succeeded under the 1-row grant on live Postgres",
        ok.length === 1 && bad.length === 1);
  check("break-glass double-claim: the winner decrypted its glass-locked ssn",
        ok.length === 1 &&
        (ok[0].value.ssn === "123-45-6789" || ok[0].value.ssn === "987-65-4321"));
  var loser = bad.length === 1 ? bad[0].reason : null;
  check("break-glass double-claim: the loser is refused as grant-exhausted",
        loser !== null &&
        /breakglass\/grant-exhausted/.test(String((loser && loser.code) || "")));
  // The loser must lose AT THE ATOMIC CLAIM ("exhausted by a concurrent
  // read" — 0 affected rows), NOT at the pre-flight counter check ("has
  // consumed all ... allowed rows") — the pre-flight path never raced. A
  // re-read-based claim admits both callers and neither message appears.
  check("break-glass double-claim: the loser was refused by the affected-" +
        "row-count claim, not the pre-flight check [loser: " +
        String(loser && loser.message) + "]",
        loser !== null &&
        /exhausted by a concurrent read/.test(String((loser && loser.message) || "")));

  var spent = _psql('SELECT "rowsConsumed" FROM _blamejs_break_glass_grants ' +
                    "WHERE \"_id\" = '" + handle.id + "';");
  check("break-glass double-claim: rowsConsumed on Postgres is exactly 1 — " +
        "the 1-row grant was spent once, not twice",
        spent.trim() === "1");
}

// ====================================================================
// 6. crypto-field K_row (vault.row:) sealed cell stored on Postgres + read
//    back, proving the typed codec (Buffer / object / string) survives a
//    real TEXT round-trip + clusterStorage coercion. The wrapped row-secret
//    lives in the LOCAL per-row-keys registry (its by-design home); the
//    sealed CELL is what lands on Postgres.
// ====================================================================
async function _testCryptoFieldKRowRoundTrip(liveQueryAll) {
  b.cryptoField.declarePerRowKey("krow_demo", { keySize: 32 });
  b.cryptoField.registerTable("krow_demo", { sealedFields: ["secret", "blobCol", "objCol"] });

  // b.db itself is the local-db handle (exposes .prepare()); the per-row-key
  // registry (_blamejs_per_row_keys) is a LOCAL-only table by design — the
  // wrapped row-secret never leaves the framework's own db, while the sealed
  // CELL is what lands on Postgres.
  var dbHandle = b.db;
  check("crypto-field: local db handle (b.db) exposes .prepare() for the per-row-key registry",
        typeof dbHandle.prepare === "function");

  var rowId = "krow-row-1";
  var kRow = b.cryptoField.materializePerRowKey("krow_demo", rowId, dbHandle);
  check("crypto-field: materializePerRowKey produced a 32-byte K_row",
        Buffer.isBuffer(kRow) && kRow.length === 32);

  var origBuf = Buffer.from([0, 1, 2, 250, 251, 255]);
  var origObj = { kind: "phi", level: 9 };
  var sealed = b.cryptoField.sealRow("krow_demo",
    { _id: rowId, secret: "top-secret-string", blobCol: origBuf, objCol: origObj },
    { kRow: kRow, rowId: rowId });
  check("crypto-field: sealRow under K_row emitted vault.row: cells",
        b.cryptoField.isRowSealed(sealed.secret) &&
        b.cryptoField.isRowSealed(sealed.blobCol) &&
        b.cryptoField.isRowSealed(sealed.objCol));

  // Store the sealed cells on Postgres as TEXT, then read back.
  _psql('CREATE TABLE IF NOT EXISTS krow_demo (' +
        '"_id" TEXT PRIMARY KEY, "secret" TEXT, "blobCol" TEXT, "objCol" TEXT);');
  await b.clusterStorage.execute(
    'INSERT INTO krow_demo ("_id","secret","blobCol","objCol") VALUES (?,?,?,?)',
    [rowId, sealed.secret, sealed.blobCol, sealed.objCol]);

  var stored = (await liveQueryAll(
    'SELECT "_id","secret","blobCol","objCol" FROM krow_demo WHERE "_id" = $1', [rowId]))[0];
  check("crypto-field: vault.row: cells survived the Postgres TEXT round-trip intact",
        stored.secret === sealed.secret && stored.blobCol === sealed.blobCol &&
        stored.objCol === sealed.objCol);

  // Unseal the read-back row under K_row — the typed codec must restore the
  // ORIGINAL types (string / Buffer / object), proving no String() mangling
  // across the real backend round-trip.
  var unsealed = b.cryptoField.sealRow ? _unsealKRow("krow_demo", stored, kRow, rowId) : null;
  check("crypto-field: K_row unseal restored the string value byte-for-byte",
        unsealed.secret === "top-secret-string");
  check("crypto-field: K_row unseal restored the Buffer value byte-for-byte " +
        "(typed codec, NOT String()-mangled)",
        Buffer.isBuffer(unsealed.blobCol) && unsealed.blobCol.equals(origBuf));
  check("crypto-field: K_row unseal restored the object value (typed codec)",
        unsealed.objCol && unsealed.objCol.kind === "phi" && unsealed.objCol.level === 9);

  _psql("DROP TABLE IF EXISTS krow_demo;");
}

// Unseal vault.row: cells under a known K_row without going through the
// dbHandle fetch path (we already hold kRow). Mirrors the framework's
// K_row decrypt: decryptPacked under the (table,rowId,column,schemaVersion)
// AAD + the typed-codec decode. Uses only exported framework crypto so the
// AAD bytes match the seal side.
function _unsealKRow(table, row, kRow, rowId) {
  var vaultAad = require("../../lib/vault-aad");
  var crypto = require("../../lib/crypto");
  var ROW_PREFIX = require("../../lib/constants").ROW_PREFIX;
  var out = Object.assign({}, row);
  var cols = ["secret", "blobCol", "objCol"];
  for (var i = 0; i < cols.length; i++) {
    var col = cols[i];
    var v = row[col];
    if (typeof v !== "string" || v.indexOf(ROW_PREFIX) !== 0) continue;
    var aad = vaultAad.canonicalizeAad(vaultAad.buildColumnAad({
      table: table, rowId: rowId, column: col, schemaVersion: "1",
    }));
    var packed = Buffer.from(v.slice(ROW_PREFIX.length), "base64");
    var plain = crypto.decryptPacked(packed, kRow, aad).toString("utf8");
    out[col] = _decodeTyped(plain);
  }
  return out;
}

// Mirror of crypto-field's _decodeTyped for the test-side K_row unseal.
var TYPED_SENTINEL = String.fromCharCode(0) + "bjsv1:";
function _decodeTyped(str) {
  if (typeof str !== "string" || str.indexOf(TYPED_SENTINEL) !== 0) return str;
  var body = str.slice(TYPED_SENTINEL.length);
  var tag = body.slice(0, 2);
  var payload = body.slice(2);
  if (tag === "B:") return Buffer.from(payload, "base64");
  if (tag === "J:") return JSON.parse(payload);
  if (tag === "S:") return payload;
  return str;
}

// ====================================================================
// 7. Tamper detection on the live chain — drop the WORM triggers (privileged
//    DB-write attacker), mutate a hashed column, confirm verify reports
//    ok:false. Meaningful only because the clean chain verified ok:true.
// ====================================================================
async function _testTamperDetection() {
  _psql([
    "DROP TRIGGER IF EXISTS no_update__blamejs_audit_log ON _blamejs_audit_log;",
    "DROP TRIGGER IF EXISTS no_delete__blamejs_audit_log ON _blamejs_audit_log;",
  ].join("\n"));
  _psql("UPDATE _blamejs_audit_log SET action = 'auth.login.tampered' " +
        'WHERE "monotonicCounter" = 2;');
  var v = await b.audit.verify({});
  check("audit.verify returns ok:false after a hashed column is tampered on Postgres",
        v.ok === false);
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); process.exit(0); },
    function (e) { console.error("FAIL:", e.stack || e); process.exit(1); }
  );
}
