// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var helpers = require("../helpers");
var b      = helpers.b;
var check  = helpers.check;

var asn1 = require("../../lib/asn1-der");

// Inject resolvers so the posture tests aren't sensitive to whatever
// framework state happens to be initialized in the fork.
function _resolvers(vaultMode, dbAtRest, auditMode) {
  return {
    vault:          function () { return vaultMode; },
    dbAtRest:       function () { return dbAtRest; },
    auditSigning:   function () { return auditMode; },
    nodeVersion:    function () { return "26.15.1"; },
    opensslVersion: function () { return "3.5.10"; },
  };
}

// A fully production-clean opts base. Each targeted branch test layers a
// single failing condition on top so the resulting `failures` set stays
// deterministic:
//   - clean resolvers (vault/db/audit all pass)
//   - ntpStrict off  (no BLAMEJS_NTP_STRICT env dependence)
//   - forbidNodeEnv off (no NODE_ENV env dependence)
//   - allowDpiTrust on  (skip the global trust-store read)
function _cleanBase(overrides) {
  var base = {
    resolvers:     _resolvers("wrapped", "encrypted", "wrapped"),
    ntpStrict:     false,
    forbidNodeEnv: false,
    allowDpiTrust: true,
  };
  if (overrides) {
    Object.keys(overrides).forEach(function (k) { base[k] = overrides[k]; });
  }
  return base;
}

function _hasCode(err, code) {
  return !!(err && Array.isArray(err.failures) &&
    err.failures.some(function (f) { return f.code === code; }));
}

// Minimal structurally-valid self-signed X.509 for exercising the
// DPI-trust-installed assertion. Not a mock of a shared helper — the
// framework ships no cert-synth fixture; this builds one DER cert so
// b.network.tls.addCa populates the real trust store.
function _synthCaPem(cn) {
  var algId    = asn1.writeSequence([asn1.writeOid("1.2.840.113549.1.1.1"), asn1.writeNull()]);
  var cnrdn    = asn1.writeSequence([asn1.writeOid("2.5.4.3"), asn1.writeNode(0x0c, Buffer.from(cn, "ascii"))]);
  var name     = asn1.writeSequence([asn1.writeNode(0x31, cnrdn)]);
  var validity = asn1.writeSequence([
    asn1.writeNode(0x17, Buffer.from("260101000000Z", "ascii")),
    asn1.writeNode(0x17, Buffer.from("270101000000Z", "ascii")),
  ]);
  var spki     = asn1.writeSequence([algId,
    asn1.writeNode(0x03, Buffer.concat([Buffer.from([0]), Buffer.from("k-bytes-aaaaaaaaaaaaaaaaaaaaaaaa")]))]);
  var version  = asn1.writeContextExplicit(0, asn1.writeInteger(Buffer.from([2])));
  var tbs      = asn1.writeSequence([version, asn1.writeInteger(Buffer.from([0x12, 0x34])),
    algId, name, validity, name, spki]);
  var der      = asn1.writeSequence([tbs, algId, asn1.writeNode(0x03, Buffer.from([0, 0, 0, 0]))]);
  return "-----BEGIN CERTIFICATE-----\n" +
    der.toString("base64").match(/.{1,64}/g).join("\n") +
    "\n-----END CERTIFICATE-----\n";
}

// ---- Core verdicts: clean pass, single/aggregate fail, opt-out ----
async function _testCoreVerdicts() {
  check("security namespace present",        typeof b.security === "object");
  check("security.assertProduction is fn",   typeof b.security.assertProduction === "function");
  check("b.security.SecurityAssertError is a class",  typeof b.security.SecurityAssertError === "function");
  check("b.security.DEFAULT_RESOLVERS is frozen obj",
        b.security.DEFAULT_RESOLVERS && Object.isFrozen(b.security.DEFAULT_RESOLVERS));

  var prevNtp = process.env.BLAMEJS_NTP_STRICT;
  delete process.env.BLAMEJS_NTP_STRICT;
  try {
    // Production-clean posture passes.
    var passThrew = null;
    try {
      await b.security.assertProduction({ resolvers: _resolvers("wrapped", "encrypted", "wrapped") });
    } catch (e) { passThrew = e; }
    check("clean production posture: no throw", passThrew === null);

    // Dev posture (plaintext vault) fails on the first assertion.
    var devThrew = null;
    try {
      await b.security.assertProduction({ resolvers: _resolvers("plaintext", "encrypted", "wrapped") });
    } catch (e) { devThrew = e; }
    check("plaintext vault: throws SecurityAssertError",
          devThrew && devThrew.isSecurityAssertError === true);
    check("plaintext vault: is instanceof SecurityAssertError",
          devThrew instanceof b.security.SecurityAssertError);
    check("plaintext vault: failures array", Array.isArray(devThrew.failures) && devThrew.failures.length === 1);
    check("plaintext vault: code mentions vault", /vault/.test(devThrew.failures[0].code));
    // The thrown error's operator-facing .message carries the full
    // multi-line diagnostic; .code is the short stable token.
    check("aggregated throw: .code is ASSERT_FAILED", devThrew.code === "security-assert/assert-failed");
    check("aggregated throw: .message carries the diagnostic",
          /production security policy failed/.test(devThrew.message));
    check("aggregated throw: .message lists the failing code",
          /security\/vault-mismatch/.test(devThrew.message));
    check("aggregated throw: permanent flag set", devThrew.permanent === true);

    // Multiple failures aggregate.
    var multiThrew = null;
    try {
      await b.security.assertProduction({ resolvers: _resolvers("plaintext", "plain", "plaintext") });
    } catch (e) { multiThrew = e; }
    check("triple failure: 3 failures aggregated", multiThrew && multiThrew.failures.length === 3);

    // BLAMEJS_NTP_STRICT=0 fails when ntpStrict assertion is on (default).
    process.env.BLAMEJS_NTP_STRICT = "0";
    var ntpThrew = null;
    try {
      await b.security.assertProduction({ resolvers: _resolvers("wrapped", "encrypted", "wrapped") });
    } catch (e) { ntpThrew = e; }
    check("BLAMEJS_NTP_STRICT=0: throws", ntpThrew !== null);
    check("BLAMEJS_NTP_STRICT=0: code references ntp", _hasCode(ntpThrew, "security/ntp-strict-disabled"));

    // BLAMEJS_NTP_STRICT="false" also trips the same assertion.
    process.env.BLAMEJS_NTP_STRICT = "false";
    var ntpFalseThrew = null;
    try {
      await b.security.assertProduction({ resolvers: _resolvers("wrapped", "encrypted", "wrapped") });
    } catch (e) { ntpFalseThrew = e; }
    check("BLAMEJS_NTP_STRICT=false: also trips ntp assertion", _hasCode(ntpFalseThrew, "security/ntp-strict-disabled"));

    // Clear the ntp env before the remaining opt-out checks so it doesn't
    // leak a spurious ntp failure into them.
    delete process.env.BLAMEJS_NTP_STRICT;

    // Operator extra: passes / fails.
    var extraOk = null;
    try {
      await b.security.assertProduction(_cleanBase({ extra: [function () { return { ok: true }; }] }));
    } catch (e) { extraOk = e; }
    check("extra:[ok] does not throw", extraOk === null);

    var extraFail = null;
    try {
      await b.security.assertProduction(_cleanBase({
        extra: [function () { return { ok: false, code: "wiki/x", message: "missing" }; }],
      }));
    } catch (e) { extraFail = e; }
    check("extra:[fail] throws aggregated", extraFail && extraFail.failures.length === 1);
    check("extra:[fail] preserves code", extraFail.failures[0].code === "wiki/x");

    // Operator can opt out of an assertion (vault: false).
    var optOut = null;
    try {
      await b.security.assertProduction({ vault: false, resolvers: _resolvers("plaintext", "encrypted", "wrapped") });
    } catch (e) { optOut = e; }
    check("vault:false opts out of plaintext check", optOut === null);

    // Operator explicitly restates each posture target (exercises the
    // opts-supplied side of every posture-default ternary).
    var explicitTargets = null;
    try {
      await b.security.assertProduction({
        resolvers:    _resolvers("wrapped", "encrypted", "wrapped"),
        vault:        "wrapped",
        dbAtRest:     "encrypted",
        auditSigning: "wrapped",
        ntpStrict:    false, forbidNodeEnv: false, allowDpiTrust: true,
      });
    } catch (e) { explicitTargets = e; }
    check("explicit posture targets matching resolvers: no throw", explicitTargets === null);

    // Operator restates a target the resolver does NOT meet → mismatch.
    var explicitMismatch = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "plain", "wrapped"),
        dbAtRest:  "encrypted",
        ntpStrict: false, forbidNodeEnv: false, allowDpiTrust: true,
      });
    } catch (e) { explicitMismatch = e; }
    check("explicit dbAtRest target vs plain resolver: dbAtRest-mismatch",
          _hasCode(explicitMismatch, "security/dbAtRest-mismatch"));
  } finally {
    if (prevNtp === undefined) delete process.env.BLAMEJS_NTP_STRICT;
    else process.env.BLAMEJS_NTP_STRICT = prevNtp;
  }
}

// ---- DEFAULT_RESOLVERS: exercise the built-in resolver dispatch ----
async function _testDefaultResolvers() {
  var prevNtp = process.env.BLAMEJS_NTP_STRICT;
  delete process.env.BLAMEJS_NTP_STRICT;
  try {
    // No `resolvers` override → the frozen DEFAULT_RESOLVERS fire against
    // the real framework instance (vault().getMode(), db().getAtRestMode(),
    // auditSign().getMode()). We don't assert the outcome — a fresh fork's
    // default posture may be plaintext (→ throws) or wrapped (→ passes) —
    // only that the built-in resolver dispatch runs to completion.
    var threw = null;
    try {
      await b.security.assertProduction({ allowDpiTrust: true });
    } catch (e) { threw = e; }
    check("DEFAULT_RESOLVERS dispatch completes (pass or SecurityAssertError)",
          threw === null || threw instanceof b.security.SecurityAssertError);

    // Called with NO opts at all → opts defaults to {} and the full
    // default posture runs against the live framework. Outcome is
    // environment-dependent; we only assert the call is well-formed.
    var noArgThrew = null;
    try { await b.security.assertProduction(); } catch (e) { noArgThrew = e; }
    check("assertProduction() with no opts: runs to a defined verdict",
          noArgThrew === null || noArgThrew instanceof b.security.SecurityAssertError);

    // Partial override: only vault is injected → dbAtRest + auditSigning
    // still resolve via DEFAULT_RESOLVERS.
    var partialThrew = null;
    try {
      await b.security.assertProduction({
        allowDpiTrust: true,
        ntpStrict:     false,
        vault:         false,
        auditSigning:  false,
        resolvers:     { dbAtRest: function () { return "encrypted"; } },
      });
    } catch (e) { partialThrew = e; }
    check("partial resolver override: dbAtRest default replaced, still runs",
          partialThrew === null || partialThrew instanceof b.security.SecurityAssertError);
  } finally {
    if (prevNtp === undefined) delete process.env.BLAMEJS_NTP_STRICT;
    else process.env.BLAMEJS_NTP_STRICT = prevNtp;
  }
}

// ---- Resolver that throws → resolver-failed verdict (_check catch) ----
async function _testResolverThrows() {
  var threw = null;
  try {
    await b.security.assertProduction(_cleanBase({
      resolvers: {
        vault:        function () { throw new Error("kaboom"); },
        dbAtRest:     function () { return "encrypted"; },
        auditSigning: function () { return "wrapped"; },
      },
    }));
  } catch (e) { threw = e; }
  check("resolver throw: raises SecurityAssertError", threw instanceof b.security.SecurityAssertError);
  check("resolver throw: code is vault-resolver-failed", _hasCode(threw, "security/vault-resolver-failed"));
  check("resolver throw: message carries the thrown text",
        threw && threw.failures.some(function (f) { return /kaboom/.test(f.message); }));

  // A resolver that throws a non-Error (no .message) still produces a
  // clean resolver-failed verdict via String(e).
  var stringThrew = null;
  try {
    await b.security.assertProduction(_cleanBase({
      resolvers: {
        vault:        function () { throw "plain-string-fault"; },  // eslint-disable-line no-throw-literal
        dbAtRest:     function () { return "encrypted"; },
        auditSigning: function () { return "wrapped"; },
      },
    }));
  } catch (e) { stringThrew = e; }
  check("resolver throws non-Error: still resolver-failed", _hasCode(stringThrew, "security/vault-resolver-failed"));
  check("resolver throws non-Error: String(e) captured in message",
        stringThrew && stringThrew.failures.some(function (f) { return /plain-string-fault/.test(f.message); }));
}

// ---- requireTLS opt-in tightening ----
async function _testRequireTls() {
  // No protocol / non-https → fail.
  var noProto = null;
  try { await b.security.assertProduction(_cleanBase({ requireTLS: true })); }
  catch (e) { noProto = e; }
  check("requireTLS + no protocol: fails tls-required", _hasCode(noProto, "security/tls-required"));

  var httpProto = null;
  try { await b.security.assertProduction(_cleanBase({ requireTLS: true, protocol: "http" })); }
  catch (e) { httpProto = e; }
  check("requireTLS + http: fails tls-required", _hasCode(httpProto, "security/tls-required"));

  // protocol https → passes.
  var httpsOk = null;
  try { await b.security.assertProduction(_cleanBase({ requireTLS: true, protocol: "https" })); }
  catch (e) { httpsOk = e; }
  check("requireTLS + https: no throw", httpsOk === null);
}

// ---- require* middleware introspection ----
async function _testRequireMiddleware() {
  // No router but a require* flag set → router-introspection-missing.
  var noRouter = null;
  try { await b.security.assertProduction(_cleanBase({ requireCSRF: true })); }
  catch (e) { noRouter = e; }
  check("requireCSRF + no router: router-introspection-missing",
        _hasCode(noRouter, "security/router-introspection-missing"));

  // Router present but nothing mounted → one middleware-missing per flag.
  var emptyRouter = { _mounted: [] };
  var missing = null;
  try {
    await b.security.assertProduction(_cleanBase({
      requireCSPNonce: true, requireCSRF: true, requireRateLimit: true, router: emptyRouter,
    }));
  } catch (e) { missing = e; }
  check("empty router: three middleware-missing failures",
        missing && missing.failures.filter(function (f) { return f.code === "security/middleware-missing"; }).length === 3);
  check("empty router: message names b.middleware.cspNonce",
        missing && missing.failures.some(function (f) { return /b\.middleware\.cspNonce/.test(f.message); }));

  // Router with all three mounted (case-insensitive match) → passes.
  // A nameless mounted entry is tolerated (name coalesces to "").
  var fullRouter = { _mounted: [{ name: "CSPNonce" }, {}, { name: "csrfProtect" }, { name: "RateLimit" }] };
  var allMounted = null;
  try {
    await b.security.assertProduction(_cleanBase({
      requireCSPNonce: true, requireCSRF: true, requireRateLimit: true, router: fullRouter,
    }));
  } catch (e) { allMounted = e; }
  check("router with all middleware mounted: no throw", allMounted === null);
}

// ---- CORS allow-all detection (independent of require* flags) ----
async function _testCorsAllowAll() {
  var wildcard = { _mounted: [{ name: "cors", opts: { origins: "*" } }] };
  var wildThrew = null;
  try { await b.security.assertProduction(_cleanBase({ router: wildcard })); }
  catch (e) { wildThrew = e; }
  check("cors origins:'*' : fails cors-allow-all", _hasCode(wildThrew, "security/cors-allow-all"));

  // CORS mounted with a concrete origin → no cors failure. A nameless
  // sibling entry must not break the scan (name coalesces to "").
  var scoped = { _mounted: [{}, { name: "cors", opts: { origins: "https://app.example" } }] };
  var scopedThrew = null;
  try { await b.security.assertProduction(_cleanBase({ router: scoped })); }
  catch (e) { scopedThrew = e; }
  check("cors scoped origin: no cors-allow-all", scopedThrew === null);

  // Router without cors mounted → no cors failure.
  var noCors = { _mounted: [{ name: "logger" }] };
  var noCorsThrew = null;
  try { await b.security.assertProduction(_cleanBase({ router: noCors })); }
  catch (e) { noCorsThrew = e; }
  check("router without cors: no cors-allow-all", noCorsThrew === null);
}

// ---- minNodeMajor floor ----
async function _testMinNodeMajor() {
  // Impossibly-high floor → node-version failure.
  var tooLow = null;
  try { await b.security.assertProduction(_cleanBase({ minNodeMajor: 9999 })); }
  catch (e) { tooLow = e; }
  check("minNodeMajor:9999 : fails node-version", _hasCode(tooLow, "security/node-version"));

  // Explicit low floor the running node satisfies → passes.
  var okFloor = null;
  try { await b.security.assertProduction(_cleanBase({ minNodeMajor: 4 })); }
  catch (e) { okFloor = e; }
  check("minNodeMajor:4 : no throw on current node", okFloor === null);

  // Opt out with false → check skipped entirely.
  var optOut = null;
  try { await b.security.assertProduction(_cleanBase({ minNodeMajor: false })); }
  catch (e) { optOut = e; }
  check("minNodeMajor:false : opts out, no throw", optOut === null);

  var zero = await _assertErr(_cleanBase({ minNodeMajor: 0 }));
  check("minNodeMajor:0 : accepted, every major satisfies it", zero === null, zero && zero.message);

  var badValues = [["the string \"24\"", "24"], ["null", null], ["true", true], ["NaN", NaN],
                   ["Infinity", Infinity], ["-1", -1], ["24.5", 24.5], ["an object", { major: 24 }]];
  for (var bi = 0; bi < badValues.length; bi++) {
    var badErr = await _assertErr(_cleanBase({ minNodeMajor: badValues[bi][1] }));
    check("minNodeMajor given " + badValues[bi][0] + " raises security-assert/bad-opt",
          badErr instanceof b.security.SecurityAssertError &&
          badErr.code === "security-assert/bad-opt" && /minNodeMajor/.test(badErr.message),
          badErr && (badErr.code + " " + badErr.message));
  }

  var badRuns = 0;
  var badResolvers = _resolvers("wrapped", "encrypted", "wrapped");
  badResolvers.nodeVersion = function () { badRuns += 1; return "26.15.1"; };
  await _assertErr(_cleanBase({ minNodeMajor: "24", resolvers: badResolvers }));
  check("minNodeMajor given a bad value throws before any runtime version is read",
        badRuns === 0, "nodeVersion resolver ran " + badRuns + " time(s)");

  await _testMinNodeMajorReadsTheResolver();
}

async function _testMinNodeMajorReadsTheResolver() {
  function _nodeOnly(version, overrides) {
    var r = _resolvers("wrapped", "encrypted", "wrapped");
    r.nodeVersion = typeof version === "function" ? version : function () { return version; };
    var o = { resolvers: r, runtimePatchFloor: false };
    if (overrides) Object.keys(overrides).forEach(function (k) { o[k] = overrides[k]; });
    return _cleanBase(o);
  }

  var old = await _assertErr(_nodeOnly("22.0.0"));
  var oldMsg = _failureMessage(old, "security/node-version");
  check("nodeVersion resolver 22.0.0 under the default floor 26: fails security/node-version " +
        "and the message names 22.0.0", oldMsg !== null && /^Node 22\.0\.0 /.test(oldMsg),
        old && old.message);

  var future = await _assertErr(_nodeOnly("30.0.0", { minNodeMajor: 28, runtimePatchFloor: true }));
  check("nodeVersion resolver 30.0.0 with minNodeMajor 28: both Node checks pass",
        future === null, future && future.message);

  var agree = await _assertErr(_withVersions("22.0.0", "3.5.9"));
  check("nodeVersion resolver 22.0.0: minNodeMajor and runtimePatchFloor judge the same version",
        _hasCode(agree, "security/node-version") && _hasCode(agree, "security/node-patch-level") &&
        /^Node 22\.0\.0 /.test(_failureMessage(agree, "security/node-version") || ""),
        agree && agree.message);

  var vPrefix = await _assertErr(_nodeOnly("v26.15.1"));
  check("nodeVersion resolver \"v26.15.1\" parses and passes the default floor",
        vPrefix === null, vPrefix && vPrefix.message);

  var threw = await _assertErr(_nodeOnly(function () { throw new Error("major-boom"); }));
  var threwMsg = _failureMessage(threw, "security/node-version");
  check("a throwing nodeVersion resolver fails security/node-version and carries the error",
        threwMsg !== null && /could not be read/.test(threwMsg) && /major-boom/.test(threwMsg),
        threw && threw.message);

  var nonString = await _assertErr(_nodeOnly(24));
  var nonStringMsg = _failureMessage(nonString, "security/node-version");
  check("a non-string nodeVersion fails security/node-version and names what was returned",
        nonStringMsg !== null && /could not be read/.test(nonStringMsg) && /number/.test(nonStringMsg),
        nonString && nonString.message);

  var garbage = await _assertErr(_nodeOnly("garbage-node"));
  var garbageMsg = _failureMessage(garbage, "security/node-version");
  check("an unparsable nodeVersion fails security/node-version and quotes it",
        garbageMsg !== null && /could not be parsed/.test(garbageMsg) && /"garbage-node"/.test(garbageMsg),
        garbage && garbage.message);

  var skipped = await _assertErr(_nodeOnly("garbage-node", { minNodeMajor: false }));
  check("minNodeMajor:false and runtimePatchFloor:false: an unparsable nodeVersion is not read",
        skipped === null, skipped && skipped.message);
}

// ---- runtime patch floor: Node (CVE-2026-111497) + OpenSSL (CVE-2026-35189) ----
function _withVersions(nodeVersion, opensslVersion, overrides) {
  var r = _resolvers("wrapped", "encrypted", "wrapped");
  r.nodeVersion    = function () { return nodeVersion; };
  r.opensslVersion = function () { return opensslVersion; };
  var o = { resolvers: r };
  if (overrides) Object.keys(overrides).forEach(function (k) { o[k] = overrides[k]; });
  return _cleanBase(o);
}

async function _assertErr(opts) {
  try { await b.security.assertProduction(opts); return null; }
  catch (e) { return e; }
}

function _failureMessage(err, code) {
  if (!err || !Array.isArray(err.failures)) return null;
  var hit = err.failures.filter(function (f) { return f.code === code; })[0];
  return hit ? hit.message : null;
}

async function _testRuntimePatchFloorDiagnostics() {
  var throwing = _resolvers("wrapped", "encrypted", "wrapped");
  throwing.nodeVersion = function () { throw new Error("node-boom"); };
  throwing.opensslVersion = function () { throw new Error("ssl-boom"); };
  var e1 = await _assertErr(_cleanBase({ resolvers: throwing }));
  var nodeMsg = _failureMessage(e1, "security/node-patch-level");
  var sslMsg = _failureMessage(e1, "security/openssl-version");
  check("throwing nodeVersion resolver: the message says the version could not be read " +
        "and carries the resolver error",
        nodeMsg !== null && /could not be read/.test(nodeMsg) && /node-boom/.test(nodeMsg) &&
        !/null/.test(nodeMsg) && !/predates/.test(nodeMsg), nodeMsg);
  check("throwing opensslVersion resolver: the message says the version could not be read " +
        "and carries the resolver error",
        sslMsg !== null && /could not be read/.test(sslMsg) && /ssl-boom/.test(sslMsg) &&
        !/null/.test(sslMsg) && !/predates/.test(sslMsg), sslMsg);

  var e2 = await _assertErr(_withVersions(24, undefined));
  var m2n = _failureMessage(e2, "security/node-patch-level");
  var m2s = _failureMessage(e2, "security/openssl-version");
  check("non-string nodeVersion: the message names what the resolver returned",
        m2n !== null && /could not be read/.test(m2n) && /number/.test(m2n) &&
        !/predates/.test(m2n), m2n);
  check("undefined opensslVersion: the message names what the resolver returned",
        m2s !== null && /could not be read/.test(m2s) && /undefined/.test(m2s) &&
        !/predates/.test(m2s), m2s);

  var e3 = await _assertErr(_withVersions("garbage-node", "garbage-ssl"));
  var m3n = _failureMessage(e3, "security/node-patch-level");
  var m3s = _failureMessage(e3, "security/openssl-version");
  check("unparsable nodeVersion: the message says it could not be parsed and quotes it",
        m3n !== null && /could not be parsed/.test(m3n) && /"garbage-node"/.test(m3n) &&
        !/predates/.test(m3n), m3n);
  check("unparsable opensslVersion: the message says it could not be parsed and quotes it",
        m3s !== null && /could not be parsed/.test(m3s) && /"garbage-ssl"/.test(m3s) &&
        !/predates/.test(m3s), m3s);

  var ok = await _assertErr(_withVersions("26.15.1", "OpenSSL 3.5.9"));
  check("opensslVersion \"OpenSSL 3.5.9\" parses and passes", ok === null, ok && ok.message);
  var e4 = await _assertErr(_withVersions("26.15.1", "OpenSSL 3.5.8"));
  var m4 = _failureMessage(e4, "security/openssl-version");
  check("opensslVersion \"OpenSSL 3.5.8\" fails and the message reads \"OpenSSL 3.5.8\" once",
        m4 !== null && /^OpenSSL 3\.5\.8 predates/.test(m4) && !/OpenSSL OpenSSL/.test(m4), m4);

  var e5 = await _assertErr(_withVersions("26.15.1-pre", "3.5.9-dev"));
  check("prerelease builds at the floor fail both checks",
        _hasCode(e5, "security/node-patch-level") && _hasCode(e5, "security/openssl-version"),
        e5 && e5.message);

  var e6 = await _assertErr(_withVersions("24.21.0", "3.5.9"));
  var m6 = _failureMessage(e6, "security/node-patch-level");
  check("node-patch-level advice names only 26.15.1 as the upgrade target",
        m6 !== null && /upgrade to Node 26\.15\.1 or later/.test(m6) && !/26\.13\.1/.test(m6) && !/26\.15\.0/.test(m6) && !/24\.22\.1/.test(m6) && !/26\.12\.1/.test(m6) &&
        !/22\.23\.4/.test(m6), m6);
  check("node-patch-level message reads \"Node 24.21.0\"", m6 !== null && /^Node 24\.21\.0 /.test(m6), m6);
}

// ---- Node 26.15.1 floor: the November and December 2026 fixes ----
async function _testNode26Floor() {
  var r24 = _resolvers("wrapped", "encrypted", "wrapped");
  r24.nodeVersion = function () { return "24.22.3"; };
  var major = await _assertErr(_cleanBase({ resolvers: r24, runtimePatchFloor: false }));
  var majorMsg = _failureMessage(major, "security/node-version");
  check("Node 24.22.3 under the default floor: fails security/node-version naming major 26",
        majorMsg !== null && /minimum major 26\b/.test(majorMsg), major && major.message);

  var e1 = await _assertErr(_withVersions("26.13.0", "3.5.9"));
  var m1 = _failureMessage(e1, "security/node-patch-level");
  check("Node 26.13.0: fails security/node-patch-level naming the HTTP/2 server fix and 26.15.1",
        m1 !== null && /CVE-2026-123863/.test(m1) && /26\.15\.1/.test(m1), e1 && e1.message);
  check("Node 26.13.0: the message does not claim the Brotli flaw it already has the fix for",
        m1 !== null && !/CVE-2026-111497/.test(m1), m1);

  var e2 = await _assertErr(_withVersions("26.12.0", "3.5.9"));
  var m2 = _failureMessage(e2, "security/node-patch-level");
  check("Node 26.12.0: one security/node-patch-level failure names both missing fixes",
        m2 !== null && /CVE-2026-111497/.test(m2) && /CVE-2026-123863/.test(m2) &&
        e2.failures.filter(function (f) { return f.code === "security/node-patch-level"; }).length === 1,
        e2 && JSON.stringify(e2.failures));

  var e13 = await _assertErr(_withVersions("26.13.1", "3.5.10"));
  var m13 = _failureMessage(e13, "security/node-patch-level");
  check("Node 26.13.1: fails security/node-patch-level naming the December fixes and the JSON.parse fix",
        m13 !== null && ["CVE-2026-143936", "CVE-2026-143942", "CVE-2026-143943", "CVE-2026-143948",
          "CVE-2026-143884", "CVE-2026-144283", "CVE-2026-143945"].every(function (id) {
          return m13.indexOf(id) !== -1;
        }), m13);
  check("Node 26.13.1: the message does not name the November flaws that release fixed",
        m13 !== null && !/CVE-2026-1238/.test(m13), m13);

  var e15 = await _assertErr(_withVersions("26.15.0", "3.5.10"));
  var m15 = _failureMessage(e15, "security/node-patch-level");
  check("Node 26.15.0: fails security/node-patch-level naming CVE-2026-143945 and no other CVE",
        m15 !== null && (m15.match(/CVE-\d{4}-\d+/g) || []).join(",") === "CVE-2026-143945" &&
        /upgrade to Node 26\.15\.1 or later/.test(m15), m15);

  var ok = await _assertErr(_withVersions("26.15.1", "3.5.10"));
  check("Node 26.15.1 / OpenSSL 3.5.10: passes the default floor", ok === null, ok && ok.message);
  var pre = await _assertErr(_withVersions("26.15.1-pre", "3.5.10"));
  check("Node 26.15.1-pre: a prerelease at the fixed release fails security/node-patch-level",
        _hasCode(pre, "security/node-patch-level"), pre && pre.message);

  var line24 = await _assertErr(_withVersions("24.24.0", "3.5.10", { minNodeMajor: 24 }));
  check("Node 24.24.0 with minNodeMajor 24: the patch check accepts the 24-line fixes",
        line24 === null, line24 && line24.message);
  var line24dec = await _assertErr(_withVersions("24.23.0", "3.5.10", { minNodeMajor: 24 }));
  var m24dec = _failureMessage(line24dec, "security/node-patch-level");
  check("Node 24.23.0 with minNodeMajor 24: names the December fixes and not CVE-2026-143945, " +
        "which the 24 line never had",
        m24dec !== null && /CVE-2026-143942/.test(m24dec) && !/CVE-2026-143945/.test(m24dec), m24dec);
  var line24old = await _assertErr(_withVersions("24.22.2", "3.5.9", { minNodeMajor: 24 }));
  check("Node 24.22.2 with minNodeMajor 24: fails security/node-patch-level",
        _hasCode(line24old, "security/node-patch-level"), line24old && line24old.message);
  var line22 = await _assertErr(_withVersions("22.23.5", "3.5.9", { minNodeMajor: 22 }));
  check("Node 22.23.5 with minNodeMajor 22: fails security/node-patch-level, since the 22 line " +
        "lacks several of the HTTP/2 fixes", _hasCode(line22, "security/node-patch-level"),
        line22 && line22.message);
  var odd = await _assertErr(_withVersions("25.9.0", "3.5.9", { minNodeMajor: 22 }));
  check("Node 25.9.0: an odd-numbered line fails security/node-patch-level",
        _hasCode(odd, "security/node-patch-level"), odd && odd.message);
  var next = await _assertErr(_withVersions("27.0.0", "4.0.3"));
  check("Node 27.0.0: passes", next === null, next && next.message);
}

async function _testRuntimePatchFloor() {
  check("DEFAULT_RESOLVERS.nodeVersion reads process.versions.node",
        typeof b.security.DEFAULT_RESOLVERS.nodeVersion === "function" &&
        b.security.DEFAULT_RESOLVERS.nodeVersion() === process.versions.node);
  check("DEFAULT_RESOLVERS.opensslVersion reads process.versions.openssl",
        typeof b.security.DEFAULT_RESOLVERS.opensslVersion === "function" &&
        b.security.DEFAULT_RESOLVERS.opensslVersion() === process.versions.openssl);

  var unfixedNode = ["24.21.0", "24.22.0", "26.12.0", "22.23.3", "25.1.0", "garbage"];
  for (var i = 0; i < unfixedNode.length; i++) {
    var e1 = await _assertErr(_withVersions(unfixedNode[i], "3.5.9"));
    check("Node " + unfixedNode[i] + ": fails security/node-patch-level",
          _hasCode(e1, "security/node-patch-level"), e1 && e1.message);
    check("Node " + unfixedNode[i] + ": the OpenSSL check passes on 3.5.9",
          !_hasCode(e1, "security/openssl-version"));
  }
  var e1m = await _assertErr(_withVersions("24.21.0", "3.5.9"));
  check("node-patch-level message names the CVE and the release to upgrade to",
        e1m && /CVE-2026-111497/.test(e1m.message) && /26\.15\.1/.test(e1m.message));

  var unfixedSsl = ["3.5.8", "3.6.4", "4.0.2", "3.0.15", "garbage"];
  for (var j = 0; j < unfixedSsl.length; j++) {
    var e2 = await _assertErr(_withVersions("26.15.1", unfixedSsl[j]));
    check("OpenSSL " + unfixedSsl[j] + ": fails security/openssl-version",
          _hasCode(e2, "security/openssl-version"), e2 && e2.message);
    check("OpenSSL " + unfixedSsl[j] + ": the Node check passes on 26.15.1",
          !_hasCode(e2, "security/node-patch-level"));
  }
  var e2m = await _assertErr(_withVersions("26.15.1", "3.5.8"));
  check("openssl-version message names the CVE, the fixed release and the Node release to upgrade to",
        e2m && /CVE-2026-35189/.test(e2m.message) && /3\.5\.9/.test(e2m.message) &&
        /Node 26\.15\.1 or later, which bundles OpenSSL 3\.5\.10/.test(e2m.message), e2m && e2m.message);

  var fixedPairs = [["24.24.0", "3.5.9"], ["26.15.1", "3.5.9"], ["26.15.1", "3.6.5"],
    ["27.0.0", "4.0.3"], ["26.15.1", "3.5.9+quic"], ["26.15.1", "3.5.10"]];
  for (var k = 0; k < fixedPairs.length; k++) {
    var e3 = await _assertErr(_withVersions(fixedPairs[k][0], fixedPairs[k][1], { minNodeMajor: 22 }));
    check("Node " + fixedPairs[k][0] + " / OpenSSL " + fixedPairs[k][1] + ": passes",
          e3 === null, e3 && e3.message);
  }

  var both = await _assertErr(_withVersions("24.21.0", "3.5.8"));
  check("both below the floor: both failures are reported in one call",
        _hasCode(both, "security/node-patch-level") && _hasCode(both, "security/openssl-version"));

  var throwing = _resolvers("wrapped", "encrypted", "wrapped");
  throwing.nodeVersion = function () { throw new Error("boom"); };
  throwing.opensslVersion = function () { throw new Error("boom"); };
  var e4 = await _assertErr(_cleanBase({ resolvers: throwing }));
  check("a throwing version resolver fails closed",
        _hasCode(e4, "security/node-patch-level") && _hasCode(e4, "security/openssl-version"));

  await _testRuntimePatchFloorDiagnostics();

  var optOut = await _assertErr(_withVersions("26.12.0", "3.5.8", { runtimePatchFloor: false }));
  check("runtimePatchFloor:false skips both checks", optOut === null, optOut && optOut.message);

  var badOpt = await _assertErr(_withVersions("26.15.1", "3.5.9", { runtimePatchFloor: "no" }));
  check("runtimePatchFloor given a non-boolean raises security-assert/bad-opt",
        badOpt && badOpt.code === "security-assert/bad-opt");

  var liveResolvers = _resolvers("wrapped", "encrypted", "wrapped");
  delete liveResolvers.nodeVersion;
  delete liveResolvers.opensslVersion;
  var live = await _assertErr(_cleanBase({ resolvers: liveResolvers }));
  var liveFixed = b.constants._brotliDecoderPatched(process.versions.node) &&
                  b.constants._nodeHttp2TlsPatched(process.versions.node) &&
                  b.constants._nodeDecemberPatched(process.versions.node) &&
                  b.constants._nodeJsonParsePatched(process.versions.node) &&
                  b.constants._opensslCrldpPatched(process.versions.openssl);
  check("the live runtime (" + process.versions.node + " / OpenSSL " +
        process.versions.openssl + ") is judged by the same tables",
        liveFixed ? live === null
                  : (_hasCode(live, "security/node-patch-level") ||
                     _hasCode(live, "security/openssl-version")),
        live && live.message);
}

// ---- minTlsVersion vocabulary + rank compare ----
async function _testMinTlsVersion() {
  var nodeTls = require("node:tls");

  // Typo'd required version → config-time TypeError (not an aggregated failure).
  var typoErr = null;
  try { await b.security.assertProduction(_cleanBase({ minTlsVersion: "TLSv1.4" })); }
  catch (e) { typoErr = e; }
  check("minTlsVersion typo: throws TypeError", typoErr instanceof TypeError);
  check("minTlsVersion typo: message names the bad value",
        typoErr && /TLSv1\.4/.test(typoErr.message));

  // Require exactly the active floor → passes.
  var got = nodeTls.DEFAULT_MIN_VERSION;
  var atFloor = null;
  try { await b.security.assertProduction(_cleanBase({ minTlsVersion: got })); }
  catch (e) { atFloor = e; }
  check("minTlsVersion == active floor: no throw", atFloor === null);

  // Require a version ABOVE the active floor → tls-min-version failure.
  // The framework boots TLS 1.3-only, so the live floor is already the
  // maximum; temporarily lower the shared floor to a recognized value so
  // the rank compare (active < required) fires deterministically. This is
  // exactly the posture the assertion guards: a runtime whose TLS floor
  // sits below the operator's production requirement.
  var origFloor = nodeTls.DEFAULT_MIN_VERSION;
  try {
    nodeTls.DEFAULT_MIN_VERSION = "TLSv1.2";
    var belowThrew = null;
    try { await b.security.assertProduction(_cleanBase({ minTlsVersion: "TLSv1.3" })); }
    catch (e) { belowThrew = e; }
    check("minTlsVersion above active floor: fails tls-min-version", _hasCode(belowThrew, "security/tls-min-version"));
    check("minTlsVersion above active floor: message names both versions",
          belowThrew && belowThrew.failures.some(function (f) {
            return /is 'TLSv1\.2', required 'TLSv1\.3'/.test(f.message);
          }));
  } finally {
    nodeTls.DEFAULT_MIN_VERSION = origFloor;
  }

  // Defensive branch: Node's DEFAULT_MIN_VERSION drifts outside the known
  // vocabulary (future node / monkeypatched runtime) → surfaced, not
  // silently treated as "below". Temporarily perturb the shared tls object.
  var orig = nodeTls.DEFAULT_MIN_VERSION;
  try {
    nodeTls.DEFAULT_MIN_VERSION = "TLSbogus";
    var driftThrew = null;
    try { await b.security.assertProduction(_cleanBase({ minTlsVersion: "TLSv1.2" })); }
    catch (e) { driftThrew = e; }
    check("unrecognized node tls floor: surfaced as tls-min-version",
          _hasCode(driftThrew, "security/tls-min-version"));
    check("unrecognized node tls floor: message flags the bad value",
          driftThrew && driftThrew.failures.some(function (f) { return /unrecognized value 'TLSbogus'/.test(f.message); }));
  } finally {
    nodeTls.DEFAULT_MIN_VERSION = orig;
  }
}

// ---- requireEnv presence ----
async function _testRequireEnv() {
  var missingKey = "BLAMEJS_ASSERT_TEST_MISSING_XYZ";
  var prev = process.env[missingKey];
  delete process.env[missingKey];
  try {
    var threw = null;
    try {
      // Mix an empty string and a non-string to exercise the skip path,
      // plus the genuinely-missing key that must fail.
      await b.security.assertProduction(_cleanBase({ requireEnv: ["", 123, missingKey] }));
    } catch (e) { threw = e; }
    check("requireEnv missing var: fails env-missing", _hasCode(threw, "security/env-missing"));
    check("requireEnv: exactly one failure (empty + non-string skipped)",
          threw && threw.failures.length === 1);

    // Now set it → passes.
    process.env[missingKey] = "present";
    var okThrew = null;
    try { await b.security.assertProduction(_cleanBase({ requireEnv: [missingKey] })); }
    catch (e) { okThrew = e; }
    check("requireEnv set var: no throw", okThrew === null);
  } finally {
    if (prev === undefined) delete process.env[missingKey];
    else process.env[missingKey] = prev;
  }
}

// ---- forbidEnv (string form + {key,value} form) ----
async function _testForbidEnv() {
  var sKey = "BLAMEJS_ASSERT_TEST_FORBIDDEN";
  var kvKey = "BLAMEJS_ASSERT_TEST_KV";
  var prevS = process.env[sKey];
  var prevKv = process.env[kvKey];
  try {
    // String form: var present at all → forbidden.
    process.env[sKey] = "anything";
    var sThrew = null;
    try { await b.security.assertProduction(_cleanBase({ forbidEnv: [sKey] })); }
    catch (e) { sThrew = e; }
    check("forbidEnv string form: fails env-forbidden", _hasCode(sThrew, "security/env-forbidden"));

    // String form: var absent → passes.
    delete process.env[sKey];
    var sAbsent = null;
    try { await b.security.assertProduction(_cleanBase({ forbidEnv: [sKey] })); }
    catch (e) { sAbsent = e; }
    check("forbidEnv string form, var absent: no throw", sAbsent === null);

    // Object form: forbid only when value matches.
    process.env[kvKey] = "bad";
    var kvMatch = null;
    try { await b.security.assertProduction(_cleanBase({ forbidEnv: [{ key: kvKey, value: "bad" }] })); }
    catch (e) { kvMatch = e; }
    check("forbidEnv {key,value} match: fails env-forbidden-value", _hasCode(kvMatch, "security/env-forbidden-value"));

    // Object form: value does NOT match → passes.
    process.env[kvKey] = "fine";
    var kvNoMatch = null;
    try { await b.security.assertProduction(_cleanBase({ forbidEnv: [{ key: kvKey, value: "bad" }] })); }
    catch (e) { kvNoMatch = e; }
    check("forbidEnv {key,value} non-match: no throw", kvNoMatch === null);
  } finally {
    if (prevS === undefined) delete process.env[sKey]; else process.env[sKey] = prevS;
    if (prevKv === undefined) delete process.env[kvKey]; else process.env[kvKey] = prevKv;
  }
}

// ---- forbidNodeEnv pinning ----
async function _testForbidNodeEnv() {
  var prev = process.env.NODE_ENV;
  try {
    // Default forbidden list ["development","dev","test"].
    process.env.NODE_ENV = "test";
    var defThrew = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, allowDpiTrust: true,
      });
    } catch (e) { defThrew = e; }
    check("NODE_ENV=test with default forbid list: fails node-env-forbidden",
          _hasCode(defThrew, "security/node-env-forbidden"));

    // Custom forbid list — value not in the operator's list → passes.
    process.env.NODE_ENV = "staging";
    var customOk = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, allowDpiTrust: true,
        forbidNodeEnv: ["development", "dev"],
      });
    } catch (e) { customOk = e; }
    check("NODE_ENV=staging with custom list: no throw", customOk === null);

    // Custom list that DOES contain the value → fails.
    var customThrew = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, allowDpiTrust: true,
        forbidNodeEnv: ["staging"],
      });
    } catch (e) { customThrew = e; }
    check("NODE_ENV=staging in custom list: fails node-env-forbidden",
          _hasCode(customThrew, "security/node-env-forbidden"));

    // Opt out entirely with forbidNodeEnv:false → skipped even with a
    // forbidden NODE_ENV present.
    process.env.NODE_ENV = "test";
    var optOut = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, allowDpiTrust: true, forbidNodeEnv: false,
      });
    } catch (e) { optOut = e; }
    check("forbidNodeEnv:false : opts out, no throw", optOut === null);
  } finally {
    if (prev === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prev;
  }
}

// ---- extra validation + async execution ----
async function _testExtraValidation() {
  // Non-array extra → config-time throw.
  var notArray = null;
  try { await b.security.assertProduction(_cleanBase({ extra: "nope" })); }
  catch (e) { notArray = e; }
  check("extra not an array: throws SecurityAssertError", notArray instanceof b.security.SecurityAssertError);
  check("extra not an array: BAD_OPT code", notArray && notArray.code === "security-assert/bad-opt");
  check("extra not an array: message describes the fault",
        notArray && /opts\.extra must be an array/.test(notArray.message));

  // Non-function element → config-time throw.
  var notFn = null;
  try { await b.security.assertProduction(_cleanBase({ extra: [123] })); }
  catch (e) { notFn = e; }
  check("extra[0] not a function: throws SecurityAssertError", notFn instanceof b.security.SecurityAssertError);
  check("extra[0] not a function: BAD_OPT code", notFn && notFn.code === "security-assert/bad-opt");
  check("extra[0] not a function: message names index", notFn && /extra\[0\]/.test(notFn.message));

  // Extra that throws → aggregated as extra-threw (not a hard throw).
  var extraThrew = null;
  try {
    await b.security.assertProduction(_cleanBase({
      extra: [function () { throw new Error("assert-boom"); }],
    }));
  } catch (e) { extraThrew = e; }
  check("extra throws: aggregated as extra-threw", _hasCode(extraThrew, "security/extra-threw"));
  check("extra throws: message carries thrown text",
        extraThrew && extraThrew.failures.some(function (f) { return /assert-boom/.test(f.message); }));

  // Extra that throws a non-Error (no .message) → String(e) fallback.
  var extraThrewStr = null;
  try {
    await b.security.assertProduction(_cleanBase({
      extra: [function () { throw "raw-extra-fault"; }],  // eslint-disable-line no-throw-literal
    }));
  } catch (e) { extraThrewStr = e; }
  check("extra throws non-Error: String(e) captured",
        extraThrewStr && extraThrewStr.failures.some(function (f) { return /raw-extra-fault/.test(f.message); }));

  // Async extra returning not-ok WITHOUT a code → default extra-failed code.
  var noCode = null;
  try {
    await b.security.assertProduction(_cleanBase({
      extra: [async function () { return { ok: false }; }],
    }));
  } catch (e) { noCode = e; }
  check("extra async not-ok without code: default extra-failed", _hasCode(noCode, "security/extra-failed"));

  // Extra returning a non-object falsy verdict → treated as failed.
  var falsy = null;
  try {
    await b.security.assertProduction(_cleanBase({ extra: [function () { return undefined; }] }));
  } catch (e) { falsy = e; }
  check("extra returns undefined: treated as extra-failed", _hasCode(falsy, "security/extra-failed"));
}

// ---- audit emission (pass + fail outcomes, injected + default sink) ----
async function _testAuditEmit() {
  // Injected sink, clean posture → success event, no throw.
  var captured = [];
  var fakeSink = { safeEmit: function (rec) { captured.push(rec); } };
  var okThrew = null;
  try { await b.security.assertProduction(_cleanBase({ audit: fakeSink })); }
  catch (e) { okThrew = e; }
  check("audit sink + clean posture: no throw", okThrew === null);
  check("audit sink: success event emitted",
        captured.length === 1 && captured[0].action === "system.security.assert.success");
  check("audit sink: success outcome", captured.length === 1 && captured[0].outcome === "success");
  check("audit sink: metadata.failureCount is 0",
        captured.length === 1 && captured[0].metadata && captured[0].metadata.failureCount === 0);

  // Injected sink, failing posture → failure event emitted THEN throws.
  var captured2 = [];
  var fakeSink2 = { safeEmit: function (rec) { captured2.push(rec); } };
  var failThrew = null;
  try {
    await b.security.assertProduction(_cleanBase({
      audit: fakeSink2,
      extra: [function () { return { ok: false, code: "wiki/x", message: "m" }; }],
    }));
  } catch (e) { failThrew = e; }
  check("audit sink + failing posture: throws", failThrew instanceof b.security.SecurityAssertError);
  check("audit sink: failure event emitted",
        captured2.length === 1 && captured2[0].action === "system.security.assert.failure");
  check("audit sink: failedCodes lists the failure",
        captured2.length === 1 && captured2[0].metadata.failedCodes.indexOf("wiki/x") !== -1);

  // A sink whose safeEmit throws must not break the assert (best-effort).
  var throwingSink = { safeEmit: function () { throw new Error("sink down"); } };
  var sinkThrewSwallowed = null;
  try { await b.security.assertProduction(_cleanBase({ audit: throwingSink })); }
  catch (e) { sinkThrewSwallowed = e; }
  check("audit sink that throws is swallowed: no throw", sinkThrewSwallowed === null);

  // audit:true → default framework sink (audit()) path (drop-silent).
  var defaultSink = null;
  try { await b.security.assertProduction(_cleanBase({ audit: true })); }
  catch (e) { defaultSink = e; }
  check("audit:true default sink path: no throw", defaultSink === null);

  // audit:false → auditing skipped entirely (auditOn short-circuits).
  var offThrew = null;
  try { await b.security.assertProduction(_cleanBase({ audit: false })); }
  catch (e) { offThrew = e; }
  check("audit:false : auditing skipped, no throw", offThrew === null);

  // audit omitted (undefined) on a failing posture → no emit, still throws.
  var noAuditThrew = null;
  try {
    await b.security.assertProduction(_cleanBase({
      extra: [function () { return { ok: false, code: "x/y", message: "m" }; }],
    }));
  } catch (e) { noAuditThrew = e; }
  check("audit omitted + failing posture: throws without an audit sink",
        noAuditThrew instanceof b.security.SecurityAssertError);
}

// ---- forbidProxy: refuse outbound proxy in production ----
async function _testForbidProxy() {
  var proxy = b.network.proxy;
  proxy._resetForTest();
  try {
    // No proxy configured + forbidProxy:true → passes.
    var noProxyThrew = null;
    try { await b.security.assertProduction(_cleanBase({ forbidProxy: true })); }
    catch (e) { noProxyThrew = e; }
    check("forbidProxy + no proxy set: no throw", noProxyThrew === null);

    // Proxy configured + forbidProxy:true → outbound-proxy-set failure.
    proxy.set({ http: "http://127.0.0.1:8080", https: "http://127.0.0.1:8443" });
    var proxyThrew = null;
    try { await b.security.assertProduction(_cleanBase({ forbidProxy: true })); }
    catch (e) { proxyThrew = e; }
    check("forbidProxy + proxy set: fails outbound-proxy-set", _hasCode(proxyThrew, "security/outbound-proxy-set"));

    // Same proxy state but forbidProxy NOT set → block skipped, no failure.
    var noFlagThrew = null;
    try { await b.security.assertProduction(_cleanBase({})); }
    catch (e) { noFlagThrew = e; }
    check("proxy set but forbidProxy off: no outbound-proxy-set", noFlagThrew === null);
  } finally {
    proxy._resetForTest();
  }
}

// ---- allowDpiTrust: refuse runtime-installed CAs in production ----
async function _testDpiTrust() {
  var tls = b.network.tls;
  tls._resetForTest();
  try {
    // Empty trust store, default (allowDpiTrust off) → no dpi failure.
    var emptyThrew = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, forbidNodeEnv: false,
      });
    } catch (e) { emptyThrew = e; }
    check("empty trust store: no dpi-trust-installed", emptyThrew === null);

    // Install a CA at runtime → the default policy refuses boot.
    tls.addCa(_synthCaPem("Prod Posture Test CA"), { label: "dpi-test" });
    check("precondition: trust store has the installed CA", tls.getTrustStore().length === 1);

    var dpiThrew = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, forbidNodeEnv: false,
      });
    } catch (e) { dpiThrew = e; }
    check("runtime CA + default policy: fails dpi-trust-installed", _hasCode(dpiThrew, "security/dpi-trust-installed"));

    // Same state but allowDpiTrust:true → operator opt-in bypasses the check.
    var allowThrew = null;
    try {
      await b.security.assertProduction({
        resolvers: _resolvers("wrapped", "encrypted", "wrapped"),
        ntpStrict: false, forbidNodeEnv: false, allowDpiTrust: true,
      });
    } catch (e) { allowThrew = e; }
    check("runtime CA + allowDpiTrust:true : no dpi failure", allowThrew === null);
  } finally {
    tls._resetForTest();
  }
}

// ---- dataDir mode check (POSIX-only; win32 skips silently) ----
async function _testDataDir() {
  if (process.platform === "win32") {
    // The dataDir permission block short-circuits on win32 — passing a
    // dataDir here must be a silent no-op, never a stat/permission failure.
    var winThrew = null;
    try { await b.security.assertProduction(_cleanBase({ dataDir: "C:/some/data/dir", maxDataDirMode: 0o750 })); }
    catch (e) { winThrew = e; }
    check("dataDir on win32: skipped silently (no throw)", winThrew === null);
    return;
  }
  // POSIX: a non-existent dataDir cannot be stat'd → datadir-stat-failed.
  var statThrew = null;
  try { await b.security.assertProduction(_cleanBase({ dataDir: "/no/such/blamejs/datadir/xyz" })); }
  catch (e) { statThrew = e; }
  check("dataDir stat failure: fails datadir-stat-failed", _hasCode(statThrew, "security/datadir-stat-failed"));
}

async function run() {
  await _testCoreVerdicts();
  await _testDefaultResolvers();
  await _testResolverThrows();
  await _testRequireTls();
  await _testRequireMiddleware();
  await _testCorsAllowAll();
  await _testMinNodeMajor();
  await _testNode26Floor();
  await _testRuntimePatchFloor();
  await _testMinTlsVersion();
  await _testRequireEnv();
  await _testForbidEnv();
  await _testForbidNodeEnv();
  await _testExtraValidation();
  await _testAuditEmit();
  await _testForbidProxy();
  await _testDpiTrust();
  await _testDataDir();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[security-assert] OK"); },
    function (e) { console.error(e); process.exit(1); }
  );
}
