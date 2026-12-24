// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.network.smtp.policy — coverage for the input-validation, option-default,
 * error-handling, and pure-logic branches that smtp-policy.test.js leaves
 * uncovered.
 *
 * Everything here is in-memory: DNS is driven through the `dnsLookup` opt,
 * HTTPS submission through an operator-supplied `httpClient` fake, and the
 * receive-side `parseReport` runs on Buffers built in-process. No branch
 * needs a live network or DNS backend (those belong to the integration
 * suite). The uncovered surface is: MTA-STS parse rejects (empty / bad-mode /
 * non-string), matchMx defensive returns, mtaSts.fetch precondition + domain
 * guard, dane.tlsa / recordShape guards + every RFC 6698 label, verifyChain
 * PKIX-opt-in + unsupported-usage + SHA-512 + SPKI-no-bytes paths, tlsRpt
 * recordShape type guards + policy defaults, fetchPolicy rua-required +
 * no-record returns, submit scheme dispatch + failure branches, and the
 * entire tlsRpt.parseReport receive-side parser.
 */

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var nodeCrypto = require("crypto");
var zlib       = require("zlib");
var nodeDns    = require("node:dns");
var C          = require("../../lib/constants");
var asn1       = require("../../lib/asn1-der");
var pki        = require("../../lib/vendor/blamejs-pki.cjs");
var httpClientMod = require("../../lib/http-client");
var ck         = require("../helpers/compromised-keys");

// ---- small local helpers -------------------------------------------------

function throwsWithCode(fn, codeRe) {
  var threw = null;
  try { fn(); } catch (e) { threw = e; }
  return threw !== null && codeRe.test(threw.code || "");
}

async function asyncThrowsWithCode(fn, codeRe) {
  var threw = null;
  try { await fn(); } catch (e) { threw = e; }
  return threw !== null && codeRe.test(threw.code || "");
}

// mtaSts.fetch uses the framework httpClient() singleton directly (no
// opts.httpClient seam like tlsRpt.submit has), so the successful-fetch
// path is driven by swapping the singleton's `.request` for a responder
// and restoring it in finally. The layer-0 runner forks one process per
// file, so this patch never leaks across test files. `dnsLookup` still
// drives the _mta-sts TXT precondition lookup as the operator seam.
async function withFakeHttpRequest(responder, fn) {
  var orig = httpClientMod.request;
  httpClientMod.request = responder;
  try { return await fn(); }
  finally { httpClientMod.request = orig; }
}

// dane.tlsa reads node:dns.promises.resolveTlsa (captured once at module
// load as a stable object reference). Swapping the method on that same
// object injects the TLSA answer without a live DNS TYPE-52 query.
async function withFakeResolveTlsa(impl, fn) {
  var orig = nodeDns.promises.resolveTlsa;
  nodeDns.promises.resolveTlsa = impl;
  try { return await fn(); }
  finally { nodeDns.promises.resolveTlsa = orig; }
}

// Minimal-but-parseable X.509 DER for the DANE-TA chain-order checks.
// verifyChain extracts the TA cert's Subject and the child cert's Issuer
// via asn1-der and requires TA.subject === child.issuer (RFC 7672
// §3.1.1). A real peerCertificate chain is always DER; these fixtures let
// the ASN.1 walk succeed so the ordered-match and mismatch branches run.
function _derName(label) {
  return asn1.writeSequence([ asn1.writeNode(asn1.TAG.PRINTABLE_STRING, Buffer.from(label, "ascii")) ]);
}
// Shared SubjectPublicKeyInfo fixture — embedded verbatim in every
// _derCert, so a selector=1 (SPKI) TLSA match can be built against its
// exact bytes (readNode's .raw slices these back out byte-identically).
// It is the ordinary P-256 key of the TLS control leaf, so a DANE-EE match
// on a _derCert has a key the compromised-key check can read.
var _SPKI_DER = Buffer.from(asn1.readCertificateTbsFields(ck.TLS_CONTROL_LEAF_DER).spki.raw);
function _derCert(issuerName, subjectName) {
  var sigAlg = asn1.writeSequence([ asn1.writeOid("1.2.840.113549.1.1.11"), asn1.writeNull() ]);
  var validity = asn1.writeSequence([
    asn1.writeNode(asn1.TAG.UTC_TIME, Buffer.from("260101000000Z")),
    asn1.writeNode(asn1.TAG.UTC_TIME, Buffer.from("270101000000Z")),
  ]);
  var spki = _SPKI_DER;
  var tbs = asn1.writeSequence([
    asn1.writeContextExplicit(0, asn1.writeInteger(Buffer.from([0x02]))),        // [0] version
    asn1.writeInteger(Buffer.from([0x01])),                                       // serialNumber
    sigAlg,                                                                        // signature
    issuerName,                                                                    // issuer
    validity,                                                                      // validity
    subjectName,                                                                   // subject
    spki,                                                                          // subjectPublicKeyInfo
  ]);
  return asn1.writeSequence([ tbs, sigAlg, asn1.writeNode(asn1.TAG.BIT_STRING, Buffer.from([0x00, 0xaa])) ]);
}

// ---- MTA-STS parse (mtaSts.parsePolicy) ----------------------------------

function testParseStsEmptyAndNonString() {
  check("parsePolicy: empty text → mta-sts-empty",
        throwsWithCode(function () { b.network.smtp.mtaSts.parsePolicy(""); }, /mta-sts-empty/));
  check("parsePolicy: non-string → mta-sts-empty",
        throwsWithCode(function () { b.network.smtp.mtaSts.parsePolicy(null); }, /mta-sts-empty/));
  check("parsePolicy: number → mta-sts-empty",
        throwsWithCode(function () { b.network.smtp.mtaSts.parsePolicy(42); }, /mta-sts-empty/));
}

function testParseStsBadMode() {
  check("parsePolicy: unknown mode → mta-sts-bad-mode",
        throwsWithCode(function () {
          b.network.smtp.mtaSts.parsePolicy("version: STSv1\nmode: bogus\n");
        }, /mta-sts-bad-mode/));
  // A version-only policy (no mode line) leaves mode null → bad-mode.
  check("parsePolicy: missing mode → mta-sts-bad-mode",
        throwsWithCode(function () {
          b.network.smtp.mtaSts.parsePolicy("version: STSv1\nmax_age: 100\n");
        }, /mta-sts-bad-mode/));
}

function testParseStsBadVersion() {
  // A syntactically valid policy whose version token is not STSv1 is
  // refused before the mode check (RFC 8461 §3.1 — version MUST be STSv1).
  check("parsePolicy: version STSv2 → mta-sts-bad-version",
        throwsWithCode(function () {
          b.network.smtp.mtaSts.parsePolicy("version: STSv2\nmode: enforce\n");
        }, /mta-sts-bad-version/));
  // Absent version line leaves version null → bad-version (not bad-mode).
  check("parsePolicy: missing version → mta-sts-bad-version",
        throwsWithCode(function () {
          b.network.smtp.mtaSts.parsePolicy("mode: enforce\nmax_age: 100\n");
        }, /mta-sts-bad-version/));
}

function testParseStsModeVariantsAndMaxAge() {
  var testing = b.network.smtp.mtaSts.parsePolicy("version: STSv1\nmode: testing\n");
  check("parsePolicy: testing mode accepted", testing.mode === "testing");

  var none = b.network.smtp.mtaSts.parsePolicy("version: STSv1\nmode: none\n");
  check("parsePolicy: none mode accepted", none.mode === "none");

  // mode is lowercased on parse.
  var upper = b.network.smtp.mtaSts.parsePolicy("version: STSv1\nmode: ENFORCE\n");
  check("parsePolicy: mode is case-normalized to lowercase", upper.mode === "enforce");

  // mx hosts are lowercased and collected in order (repeats preserved).
  var multi = b.network.smtp.mtaSts.parsePolicy(
    "version: STSv1\nmode: enforce\nmx: MX1.Example.COM\nmx: mx2.example.com\n");
  check("parsePolicy: mx hosts lowercased + ordered",
        multi.mx.length === 2 && multi.mx[0] === "mx1.example.com" && multi.mx[1] === "mx2.example.com");

  // With no max_age line the field stays null (falls back to the default TTL
  // inside fetch; parse itself just records absence).
  check("parsePolicy: absent max_age stays null", multi.max_age === null);
}

// ---- MTA-STS MX match (mtaSts.matchMx) — defensive returns ----------------

function testMatchMxDefensiveReturns() {
  check("matchMx: non-string mxHost → false",
        b.network.smtp.mtaSts.matchMx(123, ["mx.example.com"]) === false);
  check("matchMx: non-array mxList → false",
        b.network.smtp.mtaSts.matchMx("mx.example.com", "mx.example.com") === false);
  check("matchMx: null mxList → false",
        b.network.smtp.mtaSts.matchMx("mx.example.com", null) === false);
}

function testMatchMxCaseAndDotEdges() {
  // Case-insensitive exact match.
  check("matchMx: exact match is case-insensitive",
        b.network.smtp.mtaSts.matchMx("MX1.EXAMPLE.COM", ["mx1.example.com"]) === true);
  // A single-label host (no dot) cannot satisfy a wildcard entry.
  check("matchMx: dotless host vs wildcard → false",
        b.network.smtp.mtaSts.matchMx("localhost", ["*.example.com"]) === false);
  // A bare "*." entry is too short to be a wildcard and never matches.
  check("matchMx: bare '*.' entry never matches",
        b.network.smtp.mtaSts.matchMx("a.example.com", ["*."]) === false);
  // A non-matching-suffix wildcard → false.
  check("matchMx: wildcard suffix must match",
        b.network.smtp.mtaSts.matchMx("mx1.other.com", ["*.example.com"]) === false);
  // A single-label wildcard that DOES match the host's suffix → true.
  check("matchMx: single-label wildcard matches a subdomain",
        b.network.smtp.mtaSts.matchMx("mx1.example.com", ["*.example.com"]) === true);
  // A wildcard entry preceding an exact entry: the exact host still matches.
  check("matchMx: exact host matches even when a wildcard precedes it",
        b.network.smtp.mtaSts.matchMx("mail.example.com", ["*.other.com", "mail.example.com"]) === true);
}

// ---- MTA-STS fetch (mtaSts.fetch) — precondition + domain guard -----------

async function testMtaStsFetchDomainGuard() {
  check("mtaSts.fetch: non-string domain → bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.mtaSts.fetch(123); }, /bad-domain/));
  check("mtaSts.fetch: empty domain → bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.mtaSts.fetch(""); }, /bad-domain/));
}

async function testMtaStsFetchNoTxtRecord() {
  // A domain whose _mta-sts TXT does not carry v=STSv1 has no rotation
  // signal → fetch refuses to pull the HTTPS policy (RFC 8461 §3.1) and
  // returns null WITHOUT touching the network.
  var dnsLookup = async function () { return [["some-unrelated-txt-value"]]; };
  var rv = await b.network.smtp.mtaSts.fetch("example.com", { dnsLookup: dnsLookup });
  check("mtaSts.fetch: TXT without v=STSv1 → null", rv === null);
}

async function testMtaStsFetchTxtAbsent() {
  // ENOTFOUND from the resolver → safeResolveTxt returns null → fetch null.
  var dnsLookup = async function () { var e = new Error("nx"); e.code = "ENOTFOUND"; throw e; };
  var rv = await b.network.smtp.mtaSts.fetch("no-such.example.com", { dnsLookup: dnsLookup });
  check("mtaSts.fetch: absent _mta-sts TXT → null", rv === null);
}

async function testMtaStsFetchTxtHardLookupFailure() {
  // A hard resolver failure (not ENOTFOUND/ENODATA) on the _mta-sts TXT
  // lookup surfaces a structured SmtpPolicyError — a spoofable/absent TXT
  // is null, but a genuine resolver fault is an error, not silent success.
  var dnsLookup = async function () { var e = new Error("servfail"); e.code = "ESERVFAIL"; throw e; };
  check("mtaSts.fetch: hard TXT resolver failure → mta-sts-txt-lookup-failed",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.mtaSts.fetch("servfail.example.com", { dnsLookup: dnsLookup });
        }, /mta-sts-txt-lookup-failed/));
}

// ---- DANE tlsa (dane.tlsa) — domain guard ---------------------------------

async function testDaneTlsaDomainGuard() {
  check("dane.tlsa: non-string domain → bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(42); }, /bad-domain/));
  check("dane.tlsa: empty domain → bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(""); }, /bad-domain/));
}

// ---- A domain that is not a DNS name is refused before any lookup ---------
//
// node:dns resolveTlsa() on Node before 24.22.1 passes the name to c-ares as
// a NUL-terminated C string (CVE-2026-105482): "attacker.example\0.trusted
// .example" queried _25._tcp.attacker.example. The DNSSEC assertion check ran
// only after that query.

var _BAD_DOMAINS = [
  "attacker.example\u0000.trusted.example",
  "attacker.example\r\n.trusted.example",
  "attacker example.trusted.example",
  ".",
  "。",
  "192.0.2.1",
  "192.0.2.1.",
  "::1",
  "fe80::1%.attacker.example",
  "[192.0.2.1]",
  "evil%2Eexample.com",
  "blocked.exampl%65",
  "mx%2Eattacker.example",
  "evil％2Eexample.com",
  "bad!char.example",
];

async function testPolicyDomainRefusedBeforeLookup() {
  var systemAsked = [];
  var resolverAsked = [];
  var lookupAsked = [];
  var resolver = { queryTlsa: async function (n) { resolverAsked.push(n); return { rrs: [] }; } };
  var dnsLookup = async function (n) { lookupAsked.push(n); return [["v=STSv1; id=X1"]]; };
  await withFakeResolveTlsa(async function (n) { systemAsked.push(n); return []; }, async function () {
    for (var i = 0; i < _BAD_DOMAINS.length; i += 1) {
      var d = _BAD_DOMAINS[i];
      check("dane.tlsa system path, DNSSEC asserted: " + JSON.stringify(d) + " → smtp/bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(d, 25, { dnssecValidated: true }); }, /^smtp\/bad-domain$/));
      check("dane.tlsa system path, no DNSSEC assertion: " + JSON.stringify(d) + " → smtp/bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(d, 25); }, /^smtp\/bad-domain$/));
      check("dane.tlsa resolver path: " + JSON.stringify(d) + " → smtp/bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(d, 25, { dnssecValidated: true, resolver: resolver }); }, /^smtp\/bad-domain$/));
      check("mtaSts.fetch: " + JSON.stringify(d) + " → smtp/bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.mtaSts.fetch(d, { dnsLookup: dnsLookup }); }, /^smtp\/bad-domain$/));
      check("tlsRpt.fetchPolicy: " + JSON.stringify(d) + " → smtp/tls-rpt-bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.tlsRpt.fetchPolicy(d, { dnsLookup: dnsLookup }); }, /^smtp\/tls-rpt-bad-domain$/));
    }
    var ok = await b.network.smtp.dane.tlsa("Mx1.Example.COM.", 25, { dnssecValidated: true });
    check("dane.tlsa: an ordinary domain is still looked up", Array.isArray(ok) && systemAsked.length === 1);
  });
  check("no system TLSA query for a bad domain (asked " + JSON.stringify(systemAsked) + ")",
    systemAsked.length === 1 && systemAsked[0] === "_25._tcp.mx1.example.com.");
  check("no resolver TLSA query for a bad domain", resolverAsked.length === 0);
  check("no TXT lookup for a bad domain", lookupAsked.length === 0);
}

// The composed-name helper validates the host it is given, so a raw domain
// passed to it is refused exactly as _mailDomainQname refuses it. Without
// that, "evil%2Eexample.com" composed as "_x.evil.example.com".
function testComposedQnameRefusesWhatMailDomainQnameRefuses() {
  var sp = require("../../lib/network-smtp-policy");
  check("_composedQname is exported for the c-ares detector's fixtures",
    typeof sp._composedQname === "function");
  if (typeof sp._composedQname !== "function") return;
  var extra = ["exa%41mple.com", "evil\\.example.com", "a..example", "example.com\u0000", "a.example\\032b"];
  var all = _BAD_DOMAINS.concat(extra);
  for (var i = 0; i < all.length; i += 1) {
    var d = all[i];
    var mail = sp._mailDomainQname(d, "t");
    var composed = sp._composedQname("_x.", d, "t");
    check("_mailDomainQname refuses " + JSON.stringify(d), mail === null);
    check("_composedQname refuses " + JSON.stringify(d) + " (got " + JSON.stringify(composed) + ")",
      composed === null);
  }
  check("_composedQname composes a canonical name",
    sp._composedQname("_25._tcp.", "Mx1.Example.COM.", "t") === "_25._tcp.mx1.example.com.");
  check("_composedQname composes the A-label of a U-label host",
    sp._composedQname("_mta-sts.", "Bücher.example", "t") === "_mta-sts.xn--bcher-kva.example");
  check("_composedQname refuses a non-string host", sp._composedQname("_x.", 42, "t") === null);
}

// ---- DANE recordShape (dane.recordShape) — guard + every label -----------

function testDaneRecordShapeGuard() {
  check("dane.recordShape: non-object → dane-bad-record",
        throwsWithCode(function () { b.network.smtp.dane.recordShape(null); }, /dane-bad-record/));
  check("dane.recordShape: string → dane-bad-record",
        throwsWithCode(function () { b.network.smtp.dane.recordShape("x"); }, /dane-bad-record/));
}

function testDaneRecordShapeAllLabels() {
  var pkixTa = b.network.smtp.dane.recordShape({ usage: 0, selector: 0, mtype: 0, dataHex: "aa" });
  check("recordShape: usage 0 / selector 0 / mtype 0 → PKIX-TA / Cert / Full",
        pkixTa.usageLabel === "PKIX-TA" && pkixTa.selectorLabel === "Cert" && pkixTa.mtypeLabel === "Full");

  var pkixEe = b.network.smtp.dane.recordShape({ usage: 1, selector: 1, mtype: 2, dataHex: "bb" });
  check("recordShape: usage 1 / selector 1 / mtype 2 → PKIX-EE / SPKI / SHA-512",
        pkixEe.usageLabel === "PKIX-EE" && pkixEe.selectorLabel === "SPKI" && pkixEe.mtypeLabel === "SHA-512");

  var daneTa = b.network.smtp.dane.recordShape({ usage: 2, selector: 0, mtype: 1, dataHex: "cc" });
  check("recordShape: usage 2 → DANE-TA", daneTa.usageLabel === "DANE-TA");

  var unknown = b.network.smtp.dane.recordShape({ usage: 9, selector: 5, mtype: 7, dataHex: "dd" });
  check("recordShape: out-of-range codes → unknown labels",
        unknown.usageLabel === "unknown" && unknown.selectorLabel === "unknown" && unknown.mtypeLabel === "unknown");

  // The raw fields pass through unchanged.
  check("recordShape: raw fields pass through",
        daneTa.usage === 2 && daneTa.selector === 0 && daneTa.mtype === 1 && daneTa.dataHex === "cc");

  // usage 3 → DANE-EE (the last labeled arm before "unknown").
  var daneEe = b.network.smtp.dane.recordShape({ usage: 3, selector: 1, mtype: 1, dataHex: "ee" });
  check("recordShape: usage 3 → DANE-EE", daneEe.usageLabel === "DANE-EE");
}

// ---- DANE verifyChain (dane.verifyChain) — uncovered branches ------------

function testVerifyChainPkixOptIn() {
  var leaf = Buffer.from("leaf-der-bytes", "utf8");
  var ca   = Buffer.from("ca-der-bytes", "utf8");

  var realLeaf = ck.TLS_CONTROL_LEAF_DER;
  var realCa = ck.TLS_CONTROL_INTERMEDIATE_DER;

  // PKIX-EE (usage 1) with allowPkixModes → matches leaf, flags pkixPathRequired.
  var eeRec = { usage: 1, selector: 0, mtype: 0, dataHex: realLeaf.toString("hex") };
  var eeRv = b.network.smtp.dane.verifyChain([realLeaf, realCa], [eeRec], { allowPkixModes: true });
  check("verifyChain: PKIX-EE opt-in matches leaf with pkixPathRequired",
        eeRv.ok === true && eeRv.matches[0].usage === "PKIX-EE" &&
        eeRv.matches[0].certIndex === 0 && eeRv.matches[0].pkixPathRequired === true, JSON.stringify(eeRv));

  // PKIX-TA (usage 0) with allowPkixModes → matches a non-leaf cert that
  // issued the leaf, and only over a signature-verified path.
  var taRec = { usage: 0, selector: 0, mtype: 0, dataHex: realCa.toString("hex") };
  var taRv = b.network.smtp.dane.verifyChain([realLeaf, realCa], [taRec], { allowPkixModes: true });
  check("verifyChain: PKIX-TA opt-in matches trust-anchor cert with pkixPathRequired",
        taRv.ok === true && taRv.matches[0].usage === "PKIX-TA" &&
        taRv.matches[0].certIndex === 1 && taRv.matches[0].pkixPathRequired === true, JSON.stringify(taRv));

  var fakeTaRec = { usage: 0, selector: 0, mtype: 0, dataHex: ca.toString("hex") };
  var fakeTaRv = b.network.smtp.dane.verifyChain([leaf, ca], [fakeTaRec], { allowPkixModes: true });
  check("verifyChain: PKIX-TA does not count a match on bytes that are not X.509",
        fakeTaRv.ok === false && fakeTaRv.errors[0].reason === "pkix-ta-unparseable-leaf", JSON.stringify(fakeTaRv));
}

function testVerifyChainUnsupportedUsage() {
  var leaf = Buffer.from("leaf", "utf8");
  var rec = { usage: 7, selector: 0, mtype: 0, dataHex: "00" };                  // out-of-range usage
  var rv = b.network.smtp.dane.verifyChain([leaf], [rec]);
  check("verifyChain: unsupported usage → ok=false + unsupported-usage error",
        rv.ok === false && rv.matches.length === 0 &&
        rv.errors[0] && rv.errors[0].reason === "unsupported-usage" && rv.errors[0].usage === 7);
}

function testVerifyChainDaneEeSha512() {
  var leaf = ck.TLS_CONTROL_LEAF_DER;
  var sha512Hex = nodeCrypto.createHash("sha512").update(leaf).digest("hex");
  var rec = { usage: 3, selector: 0, mtype: 2, dataHex: sha512Hex };
  var rv = b.network.smtp.dane.verifyChain([leaf], [rec]);
  check("verifyChain: DANE-EE / Cert / SHA-512 matches via hash",
        rv.ok === true && rv.matches[0].usage === "DANE-EE" && rv.matches[0].mtype === "SHA-512");
}

function testVerifyChainSpkiSelectorNoBytes() {
  // selector=1 (SPKI) on a non-DER buffer → SPKI extraction returns null →
  // no match (the `if (!bytes) return null` branch in _matchTlsaAgainstCert).
  var fake = Buffer.from("definitely not DER", "utf8");
  var rec = { usage: 3, selector: 1, mtype: 0, dataHex: fake.toString("hex") };
  var rv = b.network.smtp.dane.verifyChain([fake], [rec]);
  check("verifyChain: SPKI selector on non-DER cert → no match",
        rv.ok === false && rv.matches.length === 0);
}

// ---- TLS-RPT recordShape (tlsRpt.recordShape) — type guards + defaults ----

function testRecordShapeTypeGuards() {
  // Called with no opts at all → defaults to {} → the organization guard
  // fires (proving the opts-default path, not a TypeError on undefined).
  check("recordShape: no opts → tls-rpt-bad-organization",
        throwsWithCode(function () { b.network.smtp.tlsRpt.recordShape(); }, /tls-rpt-bad-organization/));
  check("recordShape: non-string organization → tls-rpt-bad-organization",
        throwsWithCode(function () {
          b.network.smtp.tlsRpt.recordShape({ organization: 123, policies: [] });
        }, /tls-rpt-bad-organization/));
  check("recordShape: non-array policies → tls-rpt-bad-policies",
        throwsWithCode(function () {
          b.network.smtp.tlsRpt.recordShape({ organization: "example.com", policies: "nope" });
        }, /tls-rpt-bad-policies/));
}

function testRecordShapePolicyDefaults() {
  var rpt = b.network.smtp.tlsRpt.recordShape({
    organization: "example.com",
    policies:     [{ domain: "example.com" }],                                   // everything else defaulted
  });
  var pol = rpt.policies[0];
  check("recordShape: policy-type defaults to 'sts'", pol.policy["policy-type"] === "sts");
  check("recordShape: policy-string defaults to []",
        Array.isArray(pol.policy["policy-string"]) && pol.policy["policy-string"].length === 0);
  check("recordShape: mx-host defaults to []",
        Array.isArray(pol.policy["mx-host"]) && pol.policy["mx-host"].length === 0);
  check("recordShape: session counts default to 0",
        pol.summary["total-successful-session-count"] === 0 &&
        pol.summary["total-failure-session-count"] === 0);
  check("recordShape: failure-details defaults to []",
        Array.isArray(pol["failure-details"]) && pol["failure-details"].length === 0);
  // A generated report-id + a default date-range are always present.
  check("recordShape: auto report-id present",
        typeof rpt["report-id"] === "string" && rpt["report-id"].length > 0);
  check("recordShape: default date-range present",
        typeof rpt["date-range"]["start-datetime"] === "string" &&
        typeof rpt["date-range"]["end-datetime"] === "string");
  check("recordShape: contact-info defaults to null", rpt["contact-info"] === null);
}

// ---- TLS-RPT fetchPolicy (tlsRpt.fetchPolicy) — guard + no-record returns --

async function testFetchPolicyDomainGuard() {
  check("fetchPolicy: non-string domain → tls-rpt-bad-domain",
        await asyncThrowsWithCode(function () { return b.network.smtp.tlsRpt.fetchPolicy(42); }, /tls-rpt-bad-domain/));
}

async function testFetchPolicyRuaRequired() {
  // A v=TLSRPTv1 record with no rua= is malformed and MUST be ignored.
  var dnsLookup = async function () { return [["v=TLSRPTv1;"]]; };
  var rv = await b.network.smtp.tlsRpt.fetchPolicy("example.com", { dnsLookup: dnsLookup });
  check("fetchPolicy: v=TLSRPTv1 without rua → null", rv === null);
}

async function testFetchPolicyNoMatchingRecord() {
  // No record begins with v=TLSRPTv1 → null.
  var dnsLookup = async function () { return [["v=spf1 -all"]]; };
  var rv = await b.network.smtp.tlsRpt.fetchPolicy("example.com", { dnsLookup: dnsLookup });
  check("fetchPolicy: no v=TLSRPTv1 record → null", rv === null);
}

async function testFetchPolicyHardLookupFailure() {
  // A hard resolver failure on the _smtp._tls TXT lookup surfaces a
  // structured SmtpPolicyError (absence is null; a fault is an error).
  var dnsLookup = async function () { var e = new Error("servfail"); e.code = "ESERVFAIL"; throw e; };
  check("fetchPolicy: hard TXT resolver failure → tls-rpt-lookup-failed",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.tlsRpt.fetchPolicy("servfail.example.com", { dnsLookup: dnsLookup });
        }, /tls-rpt-lookup-failed/));
}

async function testFetchPolicyNoTxtAtAll() {
  // safeResolveTxt returns null on ENODATA → fetchPolicy null.
  var dnsLookup = async function () { var e = new Error("nodata"); e.code = "ENODATA"; throw e; };
  var rv = await b.network.smtp.tlsRpt.fetchPolicy("bare.example.com", { dnsLookup: dnsLookup });
  check("fetchPolicy: no TXT record at all → null", rv === null);
}

async function testFetchPolicyTrimsAndSplitsRua() {
  var dnsLookup = async function () {
    return [["v=TLSRPTv1; rua=https://a.example.com/r , mailto:tls@example.com "]];
  };
  var rv = await b.network.smtp.tlsRpt.fetchPolicy("example.com", { dnsLookup: dnsLookup });
  check("fetchPolicy: comma-split rua entries are trimmed",
        rv && rv.rua.length === 2 &&
        rv.rua[0] === "https://a.example.com/r" && rv.rua[1] === "mailto:tls@example.com");
}

async function testFetchPolicyStringRecordAmongNonMatching() {
  // A plain-string TXT record (not the array-of-chunks shape) is read
  // directly, and a preceding non-TLSRPT record is skipped before the
  // matching one is chosen.
  var dnsLookup = async function () {
    return ["v=spf1 -all", "v=TLSRPTv1; rua=https://reports.example.com/r"];
  };
  var rv = await b.network.smtp.tlsRpt.fetchPolicy("example.com", { dnsLookup: dnsLookup });
  check("fetchPolicy: string record chosen past a non-matching record",
        rv && rv.rua.length === 1 && rv.rua[0] === "https://reports.example.com/r");
}

// ---- TLS-RPT submit (tlsRpt.submit) — dispatch + failure branches ----------

async function testSubmitRejectsNonObjectReport() {
  check("submit: non-object report → tls-rpt-bad-report",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.tlsRpt.submit("not-a-report", { rua: ["https://x.example/r"] });
        }, /tls-rpt-bad-report/));
}

async function testSubmitHttpsNon2xx() {
  // The framework httpClient resolves { statusCode, headers, body } — the
  // fake mirrors that real contract so this branch exercises the shape the
  // production path actually returns.
  var fakeHttp = { request: async function () { return { statusCode: 500, body: Buffer.from("") }; } };
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com", "report-id": "r1" },
    { rua: ["https://reports.example.com/submit"], httpClient: fakeHttp });
  var e = rv.results[0];
  check("submit: https non-2xx → ok=false with HTTP-status error",
        e.kind === "https" && e.ok === false && e.error === "HTTP 500");
}

async function testSubmitHttpsSuccess2xx() {
  // A successful submission MUST be reported ok=true. The framework
  // httpClient resolves { statusCode, headers, body } (see mtaSts.fetch,
  // which reads res.statusCode); a submit path that reads a non-existent
  // `status` field would mark every real 2xx POST as a failure.
  var fakeHttp = { request: async function () { return { statusCode: 200, headers: {}, body: Buffer.from("") }; } };
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com", "report-id": "r1" },
    { rua: ["https://reports.example.com/submit"], httpClient: fakeHttp });
  var e = rv.results[0];
  check("submit: https 2xx → ok=true, status=200, no error",
        e.kind === "https" && e.ok === true && e.status === 200 && e.error === null);
}

async function testSubmitHttpsThrows() {
  var fakeHttp = { request: async function () { throw new Error("connreset"); } };
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com" },
    { rua: ["https://reports.example.com/submit"], httpClient: fakeHttp });
  var e = rv.results[0];
  check("submit: https request throw is caught into entry.error",
        e.ok === false && /connreset/.test(e.error || ""));
}

async function testSubmitHttpsThrowsNonError() {
  // An error with an empty (falsy) message is still captured into
  // entry.error via the String(e) fallback rather than surfacing as
  // "undefined".
  var fakeHttp = { request: async function () { throw new Error(""); } };
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com" },
    { rua: ["https://reports.example.com/submit"], httpClient: fakeHttp });
  var e = rv.results[0];
  check("submit: message-less throw captured via String(e)",
        e.ok === false && e.error === "Error");
}

async function testSubmitInvalidMailtoAddr() {
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com" },
    { rua: ["mailto:not a valid address"] });
  var e = rv.results[0];
  check("submit: invalid mailto addr-spec → refused, not forwarded",
        e.ok === false && /not a valid RFC 5322 addr-spec/.test(e.error || "") && !e.mailto);
}

async function testSubmitUnsupportedScheme() {
  var rv = await b.network.smtp.tlsRpt.submit(
    { "organization-name": "example.com" },
    { rua: ["ftp://reports.example.com/r"] });
  var e = rv.results[0];
  check("submit: unsupported rua scheme → error names the scheme",
        e.ok === false && /unsupported rua URI scheme: ftp/.test(e.error || ""));
}

// The rua address is published by the RECEIVING domain in its own _smtp._tls
// record, not typed by the operator running this sender. A peer spelling its
// hostname absolutely is using the form RFC 1035 §3.1 defines, and a zone file
// writes it that way routinely. Refusing it costs that peer the report it
// asked for under RFC 8460 and costs this sender nothing — the entry simply
// never becomes a report, with no signal that anything was dropped.
async function testSubmitMailtoAcceptsTheDnsAbsoluteForm() {
  var report = b.network.smtp.tlsRpt.recordShape({
    organization: "example.com",
    reportId:     "rpt-abs-1",
    policies:     [{ type: "sts", domain: "example.com" }],
  });
  var rv = await b.network.smtp.tlsRpt.submit(report, { rua: ["mailto:tls@example.net."] });
  var e = rv.results[0];
  check("submit: a rua address in the DNS absolute form is accepted",
        e.kind === "mailto" && e.ok === true,
        JSON.stringify({ kind: e.kind, ok: e.ok, error: e.error }));
  check("submit: and the trailing dot is folded off the address actually used",
        e.ok === true && e.mailto && e.mailto.to === "tls@example.net",
        JSON.stringify(e.mailto && e.mailto.to));
  check("submit: while what the peer published is recorded beside it",
        e.ok === true && e.mailto && e.mailto.published === "tls@example.net.",
        JSON.stringify(e.mailto && e.mailto.published));

  // Control: folding one trailing dot must not turn a genuinely malformed
  // address into an accepted one.
  var rv2 = await b.network.smtp.tlsRpt.submit(report, { rua: ["mailto:tls@example.net.."] });
  check("submit: a doubled trailing dot is still refused",
        rv2.results[0].ok !== true, JSON.stringify(rv2.results[0]));

  // And an address with no dot at all is unchanged in behaviour.
  var rv3 = await b.network.smtp.tlsRpt.submit(report, { rua: ["mailto:tls@example.net"] });
  check("submit: the ordinary relative form still works",
        rv3.results[0].ok === true && rv3.results[0].mailto.to === "tls@example.net");
}

async function testSubmitValidMailtoBody() {
  var report = b.network.smtp.tlsRpt.recordShape({
    organization: "example.com",
    reportId:     "rpt-777",
    policies:     [{ type: "sts", domain: "example.com" }],
  });
  var rv = await b.network.smtp.tlsRpt.submit(report, { rua: ["mailto:tls@example.com"] });
  var e = rv.results[0];
  check("submit: valid mailto → prepared gzip body + subject with Report-ID",
        e.kind === "mailto" && e.ok === true &&
        Buffer.isBuffer(e.mailto.body) && e.mailto.body[0] === 0x1f && e.mailto.body[1] === 0x8b &&
        e.mailto.to === "tls@example.com" &&
        e.mailto.subject.indexOf("rpt-777") !== -1);
}

// ---- TLS-RPT parseReport (tlsRpt.parseReport) — receive-side parser -------

function _validReport() {
  return {
    "organization-name": "reporter.example",
    "date-range": { "start-datetime": "2026-01-01T00:00:00Z", "end-datetime": "2026-01-02T00:00:00Z" },
    "report-id":  "report-abc-123",
    "contact-info": "tls-reports@reporter.example",
    "policies": [
      { summary: { "total-successful-session-count": 10, "total-failure-session-count": 3 } },
      { summary: { "total-successful-session-count": 5,  "total-failure-session-count": 1 } },
    ],
  };
}

function testParseReportBadInput() {
  check("parseReport: null body → tls-rpt-bad-input",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(null); }, /tls-rpt-bad-input/));
  check("parseReport: undefined body → tls-rpt-bad-input",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(undefined); }, /tls-rpt-bad-input/));
  check("parseReport: number body → tls-rpt-bad-input",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(12345); }, /tls-rpt-bad-input/));
}

function testParseReportBadJsonAndShape() {
  check("parseReport: malformed JSON → tls-rpt-bad-json",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport("{not json"); }, /tls-rpt-bad-json/));
  check("parseReport: scalar JSON (number) → tls-rpt-bad-shape",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport("123"); }, /tls-rpt-bad-shape/));
  check("parseReport: JSON null → tls-rpt-bad-shape",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport("null"); }, /tls-rpt-bad-shape/));
}

function testParseReportMissingRequiredField() {
  var r = _validReport();
  delete r["report-id"];
  check("parseReport: missing required field → tls-rpt-missing-field",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(JSON.stringify(r)); }, /tls-rpt-missing-field/));
}

function testParseReportBadDateRange() {
  var r = _validReport();
  r["date-range"] = { "start-datetime": 1234, "end-datetime": "2026-01-02T00:00:00Z" };
  check("parseReport: non-string date-range field → tls-rpt-bad-date-range",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(JSON.stringify(r)); }, /tls-rpt-bad-date-range/));
}

function testParseReportPoliciesNotArray() {
  var r = _validReport();
  r.policies = { "0": {} };
  check("parseReport: policies not an array → tls-rpt-bad-policies",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(JSON.stringify(r)); }, /tls-rpt-bad-policies/));
}

function testParseReportTooManyPolicies() {
  var r = _validReport();
  r.policies = [];
  for (var i = 0; i < 1025; i += 1) r.policies.push({ summary: {} });             // cap is 1024
  check("parseReport: > 1024 policies → tls-rpt-too-many-policies",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(JSON.stringify(r)); }, /tls-rpt-too-many-policies/));
}

function testParseReportTooLarge() {
  // A body larger than the 8 MiB cap is refused before any parse/decompress.
  var big = Buffer.alloc(C.BYTES.mib(8) + 1, 0x20);                              // spaces, not gzip magic
  check("parseReport: over-cap body → tls-rpt-too-large",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(big); }, /tls-rpt-too-large/));
}

function testParseReportHappyPathAggregates() {
  var parsed = b.network.smtp.tlsRpt.parseReport(JSON.stringify(_validReport()));
  check("parseReport: organization surfaced", parsed.organization === "reporter.example");
  check("parseReport: report-id surfaced", parsed.reportId === "report-abc-123");
  check("parseReport: contact surfaced", parsed.contact === "tls-reports@reporter.example");
  check("parseReport: date-range surfaced",
        parsed.dateRange.start === "2026-01-01T00:00:00Z" && parsed.dateRange.end === "2026-01-02T00:00:00Z");
  check("parseReport: success/failure counts aggregated across policies",
        parsed.totals.successful === 15 && parsed.totals.failure === 4);
  check("parseReport: raw report echoed", parsed.raw && parsed.raw["report-id"] === "report-abc-123");
}

function testParseReportContactOptional() {
  var r = _validReport();
  delete r["contact-info"];
  var parsed = b.network.smtp.tlsRpt.parseReport(JSON.stringify(r));
  check("parseReport: absent contact-info → null", parsed.contact === null);
}

function testParseReportNonFiniteCountsSkipped() {
  var r = _validReport();
  r.policies = [
    { summary: { "total-successful-session-count": "not-a-number", "total-failure-session-count": 2 } },
    { summary: { "total-successful-session-count": 4, "total-failure-session-count": null } },
    { /* no summary at all */ },
  ];
  var parsed = b.network.smtp.tlsRpt.parseReport(JSON.stringify(r));
  check("parseReport: non-numeric counts ignored in aggregation",
        parsed.totals.successful === 4 && parsed.totals.failure === 2);
}

function testParseReportGzipMagicSniff() {
  var gz = zlib.gzipSync(Buffer.from(JSON.stringify(_validReport()), "utf8"));
  var parsed = b.network.smtp.tlsRpt.parseReport(gz);                             // no contentType — sniffed by magic
  check("parseReport: gzip body auto-detected by magic bytes",
        parsed.organization === "reporter.example" && parsed.totals.successful === 15);
}

function testParseReportGzipViaContentType() {
  var gz = zlib.gzipSync(Buffer.from(JSON.stringify(_validReport()), "utf8"));
  var parsed = b.network.smtp.tlsRpt.parseReport(gz, { contentType: "application/tlsrpt+gzip" });
  check("parseReport: gzip body decompressed via contentType hint",
        parsed.reportId === "report-abc-123");
}

function testParseReportGunzipFailure() {
  // gzip magic bytes but a truncated/garbage deflate stream → gunzip throws.
  var bad = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
  check("parseReport: corrupt gzip → tls-rpt-gunzip-failed",
        throwsWithCode(function () { b.network.smtp.tlsRpt.parseReport(bad); }, /tls-rpt-gunzip-failed/));
}

// ---- MTA-STS fetch (mtaSts.fetch) — HTTPS-fetch success + cache-TTL clamp -

var _STS_ENFORCE = "version: STSv1\nmode: enforce\nmx: MX1.Example.COM\nmx: mx2.example.com\n";

// Runs fn with Date.now moved offsetMs into the future; the policy cache reads
// Date.now on every lookup.
async function _atClockOffset(offsetMs, fn) {
  var realNow = Date.now;
  Date.now = function () { return realNow() + offsetMs; };
  try { return await fn(); }
  finally { Date.now = realNow; }
}

// Whether a cached policy for domain is still applied offsetMs from now, with
// the _mta-sts TXT record gone so no live policy can be discovered.
async function _stsCachedAt(domain, offsetMs) {
  var rv = await _atClockOffset(offsetMs, function () {
    return b.network.smtp.mtaSts.fetch(domain, { dnsLookup: async function () { return []; } });
  });
  return rv !== null;
}

async function testMtaStsFetchSuccessAndMaxAgeClamp() {
  // A published _mta-sts TXT (v=STSv1 with an id) satisfies the RFC 8461
  // §3.1 precondition, so fetch pulls + parses the HTTPS policy and caches
  // it. max_age within the [1h, ~1y] window is how long the cached policy
  // stays valid.
  var body = _STS_ENFORCE + "max_age: 604800\n";                                 // 7 days, in-window
  var rv = await withFakeHttpRequest(
    async function () { return { statusCode: 200, headers: {}, body: Buffer.from(body, "utf8") }; },
    function () {
      return b.network.smtp.mtaSts.fetch("within.example", {
        dnsLookup: async function () { return [["v=STSv1; id=WITHIN01"]]; },
      });
    });
  check("mtaSts.fetch: enforce policy fetched + parsed",
        rv && rv.mode === "enforce" && rv.version === "STSv1");
  check("mtaSts.fetch: mx hosts lowercased from HTTPS body",
        rv.mx.length === 2 && rv.mx[0] === "mx1.example.com");
  check("mtaSts.fetch: policy id carried from the _mta-sts TXT", rv.id === "WITHIN01");
  check("mtaSts.fetch: fetchedAt stamped", typeof rv.fetchedAt === "number" && rv.fetchedAt > 0);
  check("mtaSts.fetch: in-window max_age keeps the cached policy until it elapses",
        await _stsCachedAt("within.example", C.TIME.days(7) - C.TIME.minutes(1)) === true &&
        await _stsCachedAt("within.example", C.TIME.days(7) + C.TIME.minutes(1)) === false);
}

async function testMtaStsFetchMaxAgeCeilingClamp() {
  // max_age above the RFC 8461 §3.2 ceiling (~1 year) clamps to the ceiling.
  var body = _STS_ENFORCE + "max_age: 999999999\n";
  await withFakeHttpRequest(
    async function () { return { statusCode: 200, headers: {}, body: Buffer.from(body, "utf8") }; },
    function () {
      return b.network.smtp.mtaSts.fetch("ceil.example", {
        dnsLookup: async function () { return [["v=STSv1; id=CEIL01"]]; },
      });
    });
  check("mtaSts.fetch: over-ceiling max_age clamps to ~1y",
        await _stsCachedAt("ceil.example", C.TIME.weeks(52) - C.TIME.minutes(1)) === true &&
        await _stsCachedAt("ceil.example", C.TIME.weeks(52) + C.TIME.minutes(1)) === false);
}

async function testMtaStsFetchMaxAgeAbsentUsesDefault() {
  // No max_age line → parsed.max_age null → default framework TTL (60 min).
  await withFakeHttpRequest(
    async function () { return { statusCode: 200, headers: {}, body: Buffer.from(_STS_ENFORCE, "utf8") }; },
    function () {
      return b.network.smtp.mtaSts.fetch("noage.example", {
        dnsLookup: async function () { return [["v=STSv1; id=NOAGE01"]]; },
      });
    });
  check("mtaSts.fetch: absent max_age → default cache TTL",
        await _stsCachedAt("noage.example", C.TIME.minutes(59)) === true &&
        await _stsCachedAt("noage.example", C.TIME.minutes(61)) === false);
}

// A cached policy is valid for its own max_age (RFC 8461 §3.3). The one-hour
// floor on how long the cache keeps an entry does not extend that: a policy
// published with max_age 60 is not applied two minutes later, whether the
// TXT record is gone or still names the same id.
async function testMtaStsShortMaxAgeExpires() {
  var fetches = 0;
  var body = _STS_ENFORCE + "max_age: 60\n";
  async function fetchWithTxt(domain, offsetMs, records) {
    return _atClockOffset(offsetMs, function () {
      return withFakeHttpRequest(
        async function () { fetches += 1; return { statusCode: 200, headers: {}, body: Buffer.from(body, "utf8") }; },
        function () {
          return b.network.smtp.mtaSts.fetch(domain, {
            dnsLookup: async function () { return records.map(function (r) { return [r]; }); },
          });
        });
    });
  }
  await fetchWithTxt("short-age.example", 0, ["v=STSv1; id=SHORT01"]);
  var within = await _stsCachedAt("short-age.example", C.TIME.seconds(30));
  var after = await _stsCachedAt("short-age.example", C.TIME.minutes(2));
  check("mtaSts.fetch: a cached policy with max_age 60 is applied within 60 s and not after",
        within === true && after === false, JSON.stringify({ within: within, after: after }));

  await fetchWithTxt("short-same-id.example", 0, ["v=STSv1; id=SAME01"]);
  var before = fetches;
  await fetchWithTxt("short-same-id.example", C.TIME.minutes(2), ["v=STSv1; id=SAME01"]);
  check("mtaSts.fetch: an expired cached policy is fetched again even when the TXT id is unchanged",
        fetches - before === 1, "fetches after expiry: " + (fetches - before));
}

async function testMtaStsFetchTxtRecordShapes() {
  // _fetchStsTxt tolerates a mixed TXT answer: a non-string chunk is
  // skipped, and a plain-string record (not the array-of-chunks shape) is
  // read directly. The id= token is extracted from whichever record
  // carries v=STSv1.
  var rv = await withFakeHttpRequest(
    async function () { return { statusCode: 200, headers: {}, body: Buffer.from(_STS_ENFORCE + "max_age: 86400\n", "utf8") }; },
    function () {
      return b.network.smtp.mtaSts.fetch("mixed.example", {
        dnsLookup: async function () { return [12345, "v=STSv1; id=MIXED42"]; }, // non-string then plain string
      });
    });
  check("mtaSts.fetch: mixed TXT (non-string skipped, string record read) → id extracted",
        rv && rv.id === "MIXED42" && rv.mode === "enforce");
}

// RFC 8461 §3.1: records that do not begin with "v=STSv1" followed by *WSP ";"
// are discarded; if the number left is not one, or the record lacks the
// required id=1*32(ALPHA / DIGIT), there is no policy and the HTTPS policy is
// not fetched.
async function testMtaStsTxtRecordSelection() {
  var CASES = [
    { records: ["v=STSv1; id=GOOD01"],                         want: true },
    { records: ["v=STSv1 ; id=GOOD02"],                        want: true },
    { records: ["v=STSv1; id=GOOD03", "v=STSv10; id=OTHER"],   want: true },
    { records: ["x v=STSv1; id=BAD01"],                        want: false },
    { records: ["v=STSv10; id=BAD02"],                         want: false },
    { records: ["V=STSV1; id=BAD03"],                          want: false },
    { records: ["v=STSv1"],                                    want: false },
    { records: ["v=STSv1; id=TWO01", "v=STSv1; id=TWO02"],     want: false },
    { records: ["v=STSv1; mode=x"],                            want: false },
    { records: ["v=STSv1; id=" + "A".repeat(33)],              want: false },
  ];
  var wrong = [];
  for (var i = 0; i < CASES.length; i += 1) {
    var fetched = 0;
    var records = CASES[i].records;
    var rv = await withFakeHttpRequest(
      async function () {
        fetched += 1;
        return { statusCode: 200, headers: {}, body: Buffer.from(_STS_ENFORCE + "max_age: 86400\n", "utf8") };
      },
      function () {
        return b.network.smtp.mtaSts.fetch("select" + i + ".example", {
          dnsLookup: async function () { return records.map(function (r) { return [r]; }); },
        });
      });
    var got = rv !== null && fetched === 1;
    if (got !== CASES[i].want) wrong.push(JSON.stringify(records) + " -> " + (got ? "policy" : "none"));
  }
  check("mtaSts.fetch selects exactly one v=STSv1 record carrying a valid id" +
        (wrong.length ? " (" + wrong.join("; ") + ")" : ""), wrong.length === 0);
}

// RFC 8461 §3.3: when no live policy can be discovered through DNS or fetched
// over HTTPS and a valid cached policy exists, the sender MUST apply the cached
// policy. Removing or breaking the _mta-sts TXT answer, or blocking the policy
// host, must not turn off a policy fetched earlier.
async function testMtaStsAppliesCachedPolicyWithoutLivePolicy() {
  var fetches = 0;
  function serve(statusCode, body) {
    return async function () {
      fetches += 1;
      return { statusCode: statusCode, headers: {}, body: Buffer.from(body, "utf8") };
    };
  }
  function unreachable() {
    return async function () { fetches += 1; throw new Error("connect ECONNREFUSED"); };
  }
  function txt(records) {
    return async function () { return records.map(function (r) { return [r]; }); };
  }
  async function dnsDown() {
    var e = new Error("query timed out");
    e.code = "ETIMEOUT";
    throw e;
  }
  async function outcome(domain, dnsLookup, responder) {
    try {
      var rv = await withFakeHttpRequest(responder, function () {
        return b.network.smtp.mtaSts.fetch(domain, { dnsLookup: dnsLookup });
      });
      return rv === null ? "none" : rv.mode + "/" + rv.id;
    } catch (e) {
      return "threw " + e.code;
    }
  }
  var ENFORCE = _STS_ENFORCE + "max_age: 86400\n";
  var TESTING = "version: STSv1\nmode: testing\nmx: mx1.example.com\nmax_age: 86400\n";
  var wrong = [];
  function expect(label, got, want) {
    if (got !== want) wrong.push(label + " -> " + got + " (want " + want + ")");
  }

  var d = "cached.example";
  expect("first fetch", await outcome(d, txt(["v=STSv1; id=A1"]), serve(200, ENFORCE)), "enforce/A1");
  expect("TXT record removed", await outcome(d, txt([]), serve(200, TESTING)), "enforce/A1");
  expect("TXT lookup fails", await outcome(d, dnsDown, serve(200, TESTING)), "enforce/A1");
  expect("two TXT records", await outcome(d, txt(["v=STSv1; id=X1", "v=STSv1; id=X2"]), serve(200, TESTING)), "enforce/A1");
  expect("new id, policy host unreachable", await outcome(d, txt(["v=STSv1; id=A2"]), unreachable()), "enforce/A1");
  var afterMiss = fetches;
  expect("same new id again after the failed fetch", await outcome(d, txt(["v=STSv1; id=A2"]), unreachable()), "enforce/A1");
  expect("a failed fetch is not retried for the same id", String(fetches - afterMiss), "0");
  expect("new id, policy 404", await outcome(d, txt(["v=STSv1; id=A3"]), serve(404, "")), "enforce/A1");
  expect("new id, policy 500", await outcome(d, txt(["v=STSv1; id=A4"]), serve(500, "")), "enforce/A1");
  expect("new id, unparseable policy",
    await outcome(d, txt(["v=STSv1; id=A5"]), serve(200, "version: STSv9\nmode: enforce\n")), "enforce/A1");
  var before = fetches;
  expect("same id while cached", await outcome(d, txt(["v=STSv1; id=A1"]), serve(200, TESTING)), "enforce/A1");
  expect("same id while cached fetches nothing", String(fetches - before), "0");
  expect("new id, new policy", await outcome(d, txt(["v=STSv1; id=A6"]), serve(200, TESTING)), "testing/A6");
  expect("TXT record removed after the update", await outcome(d, txt([]), serve(200, ENFORCE)), "testing/A6");

  var n = "never-cached.example";
  expect("no cache, TXT record removed", await outcome(n, txt([]), serve(200, ENFORCE)), "none");
  expect("no cache, policy host unreachable", await outcome(n, txt(["v=STSv1; id=N1"]), unreachable()), "none");
  expect("no cache, policy 500", await outcome(n, txt(["v=STSv1; id=N2"]), serve(500, "")), "threw smtp/mta-sts-fetch-failed");

  check("mtaSts.fetch applies a valid cached policy when no live policy is available" +
        (wrong.length ? " (" + wrong.join("; ") + ")" : ""), wrong.length === 0);
}

// RFC 8460 §3: tlsrpt-version = %s"v=TLSRPTv1" followed by *WSP ";"; records
// that do not begin that way are discarded, and if the number left is not one
// the domain does not implement TLSRPT.
async function testTlsRptRecordSelection() {
  var RUA = "rua=mailto:tlsrpt@example.com";
  var CASES = [
    { records: ["v=TLSRPTv1; " + RUA],                               want: true },
    { records: ["v=TLSRPTv1 ;" + RUA],                               want: true },
    { records: ["v=TLSRPTv1; " + RUA, "v=TLSRPTv10; " + RUA],        want: true },
    { records: ["V=TLSRPTV1; " + RUA],                               want: false },
    { records: ["v=TLSRPTv10; " + RUA],                              want: false },
    { records: ["v=TLSRPTv1-x; " + RUA],                             want: false },
    { records: ["v=TLSRPTv1; " + RUA, "v=TLSRPTv1; " + RUA],         want: false },
  ];
  var wrong = [];
  for (var i = 0; i < CASES.length; i += 1) {
    var records = CASES[i].records;
    var rv = await b.network.smtp.tlsRpt.fetchPolicy("example.com", {
      dnsLookup: async function () { return records.map(function (r) { return [r]; }); },
    });
    var got = rv !== null;
    if (got !== CASES[i].want) wrong.push(JSON.stringify(records) + " -> " + (got ? "policy" : "none"));
  }
  check("tlsRpt.fetchPolicy selects exactly one v=TLSRPTv1 record" +
        (wrong.length ? " (" + wrong.join("; ") + ")" : ""), wrong.length === 0);
}

async function testMtaStsFetch404ReturnsNull() {
  // A 404 at the well-known path means "no policy published" → null,
  // NOT an error (RFC 8461 opportunistic behavior).
  var rv = await withFakeHttpRequest(
    async function () { return { statusCode: 404, headers: {}, body: Buffer.from("") }; },
    function () {
      return b.network.smtp.mtaSts.fetch("gone.example", {
        dnsLookup: async function () { return [["v=STSv1; id=GONE01"]]; },
      });
    });
  check("mtaSts.fetch: HTTPS 404 → null (no policy)", rv === null);
}

async function testMtaStsFetchNon2xxThrows() {
  // A non-404 non-2xx (e.g. 500) is a hard fetch failure and surfaces a
  // structured SmtpPolicyError.
  var threw = await asyncThrowsWithCode(function () {
    return withFakeHttpRequest(
      async function () { return { statusCode: 500, headers: {}, body: Buffer.from("") }; },
      function () {
        return b.network.smtp.mtaSts.fetch("err5.example", {
          dnsLookup: async function () { return [["v=STSv1; id=ERR501"]]; },
        });
      });
  }, /mta-sts-fetch-failed/);
  check("mtaSts.fetch: 5xx → mta-sts-fetch-failed", threw);
}

async function testMtaStsFetchHttpThrowIsOpportunisticNull() {
  // A network / TLS error from the httpClient on an un-cached first fetch
  // yields "no enforceable policy" → null (documented TOFU fallback).
  var rv = await withFakeHttpRequest(
    async function () { throw new Error("ECONNRESET at policy endpoint"); },
    function () {
      return b.network.smtp.mtaSts.fetch("reset.example", {
        dnsLookup: async function () { return [["v=STSv1; id=RESET01"]]; },
      });
    });
  check("mtaSts.fetch: httpClient throw → opportunistic null", rv === null);
}

// RFC 8461 §3.3: a failed policy request is repeated after five minutes or more.
async function testMtaStsFailedFetchIsRepeatedAfterFiveMinutes() {
  var requests = 0;
  function _fetch() {
    return b.network.smtp.mtaSts.fetch("recovers.example", {
      dnsLookup:  async function () { return [["v=STSv1; id=REC01"]]; },
      httpClient: { request: async function () {
        requests += 1;
        if (requests === 1) throw new Error("HTTP 500");
        return { statusCode: 200, headers: {}, body: Buffer.from(_STS_ENFORCE) };
      } },
    });
  }
  var first = await _fetch();
  var soon = await _atClockOffset(C.TIME.minutes(4), _fetch);
  var requestsSoon = requests;
  var later = await _atClockOffset(C.TIME.minutes(6), _fetch);
  check("mtaSts.fetch: a failed policy request is not repeated within five minutes",
    first === null && soon === null && requestsSoon === 1, requestsSoon);
  check("mtaSts.fetch: a failed policy request is repeated after five minutes",
    later !== null && later.mode === "enforce" && requests === 2, requests);
}

// ---- DANE tlsa (dane.tlsa) — resolveTlsa dispatch + DNSSEC gate -----------

function _tlsaRec(usage, selector, match, data) {
  return { certUsage: usage, selector: selector, match: match, data: data };
}

async function testDaneTlsaMapsRecordsWhenDnssecAsserted() {
  // With opts.dnssecValidated:true the raw node:dns TLSA rows are
  // normalized to { usage, selector, mtype, dataHex }. Buffer data is
  // hex-encoded; a non-Buffer data field is stringified.
  var rv = await withFakeResolveTlsa(
    async function () {
      return [
        _tlsaRec(3, 1, 1, Buffer.from([0xab, 0xcd])),
        _tlsaRec(2, 0, 1, "deadbeef"),
      ];
    },
    function () { return b.network.smtp.dane.tlsa("example.com", 25, { dnssecValidated: true }); });
  check("dane.tlsa: DNSSEC-asserted → records normalized",
        rv.length === 2 && rv[0].usage === 3 && rv[0].selector === 1 && rv[0].mtype === 1);
  check("dane.tlsa: Buffer data hex-encoded", rv[0].dataHex === "abcd");
  check("dane.tlsa: non-Buffer data stringified", rv[1].dataHex === "deadbeef");
}

async function testDaneTlsaDefaultPortWhenOmitted() {
  // Port omitted → defaults to 25 (the qname is _25._tcp.<domain>); the
  // lookup still succeeds through the same DNSSEC-asserted path.
  var seenQname = null;
  var rv = await withFakeResolveTlsa(
    async function (qname) { seenQname = qname; return [_tlsaRec(3, 0, 1, Buffer.from([0x01]))]; },
    function () { return b.network.smtp.dane.tlsa("mail.example.com", undefined, { dnssecValidated: true }); });
  check("dane.tlsa: omitted port defaults to 25 in the qname",
        seenQname === "_25._tcp.mail.example.com" && rv.length === 1);
}

async function testDaneTlsaRefusesWithoutDnssec() {
  // The default (no opts.dnssecValidated) REFUSES to use TLSA records —
  // RFC 7672 §1.3 fail-closed: unvalidated records MUST NOT be used.
  var threw = await asyncThrowsWithCode(function () {
    return withFakeResolveTlsa(
      async function () { return [_tlsaRec(3, 0, 1, Buffer.from([0x01]))]; },
      function () { return b.network.smtp.dane.tlsa("example.com", 25); });
  }, /dane-no-dnssec/);
  check("dane.tlsa: no dnssecValidated → dane-no-dnssec (fail-closed)", threw);
}

async function testDaneTlsaChecksDnssecBeforeAnyQuery() {
  var systemAsked = [];
  var resolverAsked = [];
  var resolver = { queryTlsa: async function (n) { resolverAsked.push(n); return { rrs: [] }; } };
  await withFakeResolveTlsa(async function (n) {
    systemAsked.push(n);
    var e = new Error("nx"); e.code = "ENOTFOUND"; throw e;
  }, async function () {
    check("dane.tlsa system path, no opts: dane-no-dnssec",
      await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", 25); }, /^smtp\/dane-no-dnssec$/));
    check("dane.tlsa system path, dnssecValidated false: dane-no-dnssec even when the name has no TLSA",
      await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", 25, { dnssecValidated: false }); }, /^smtp\/dane-no-dnssec$/));
    check("dane.tlsa resolver path, no dnssecValidated: dane-no-dnssec",
      await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", 25, { resolver: resolver }); }, /^smtp\/dane-no-dnssec$/));
    check("dane.tlsa resolver without queryTlsa, no dnssecValidated: dane-no-dnssec",
      await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", 25, { resolver: {} }); }, /^smtp\/dane-no-dnssec$/));
  });
  check("dane.tlsa: no system TLSA query without dnssecValidated (asked " + JSON.stringify(systemAsked) + ")",
    systemAsked.length === 0);
  check("dane.tlsa: no resolver TLSA query without dnssecValidated", resolverAsked.length === 0);
}

async function testDaneTlsaRefusesBadPort() {
  var asked = [];
  var resolverAsked = [];
  var resolver = { queryTlsa: async function (n) { resolverAsked.push(n); return { rrs: [] }; } };
  var bad = [NaN, Infinity, -Infinity, -1, 0, 65536, 70000, 1.5, "25", true, null, {}];
  await withFakeResolveTlsa(async function (n) { asked.push(n); return []; }, async function () {
    for (var i = 0; i < bad.length; i += 1) {
      var p = bad[i];
      var label = typeof p === "number" ? String(p) : JSON.stringify(p);
      check("dane.tlsa: port " + label + " → smtp/bad-port",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", p, { dnssecValidated: true }); }, /^smtp\/bad-port$/));
      check("dane.tlsa resolver path: port " + label + " → smtp/bad-port",
        await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa("mx.example", p, { dnssecValidated: true, resolver: resolver }); }, /^smtp\/bad-port$/));
    }
    var lo = await b.network.smtp.dane.tlsa("mx.example", 1, { dnssecValidated: true });
    var hi = await b.network.smtp.dane.tlsa("mx.example", 65535, { dnssecValidated: true });
    check("dane.tlsa: ports 1 and 65535 are looked up", Array.isArray(lo) && Array.isArray(hi));
  });
  check("dane.tlsa: a bad port makes no TLSA query (asked " + JSON.stringify(asked) + ")",
    asked.length === 2 && asked[0] === "_1._tcp.mx.example" && asked[1] === "_65535._tcp.mx.example");
  check("dane.tlsa: a bad port makes no resolver query", resolverAsked.length === 0);
}

// ---- A policy name that cannot exist means the domain has no policy -------
//
// A legal domain of up to 253 octets can still produce a TXT or TLSA name
// longer than a DNS name may be once the _smtp._tls., _mta-sts. or _25._tcp.
// labels are prepended. No record can be published at such a name, so each
// primitive returns its "no policy" value without making a query.

function _domainOfLength(n) {
  var l63 = "a".repeat(63);
  return [l63, l63, l63, "a".repeat(n - 3 * 64)].join(".");
}

async function _resultOf(fn) {
  try { return { value: await fn() }; }
  catch (e) { return { code: (e && e.code) || String(e) }; }
}

async function testComposedPolicyNameThatCannotExistIsNoPolicy() {
  var d253 = _domainOfLength(253);
  var d245 = _domainOfLength(245);
  var d244 = _domainOfLength(244);
  var d242 = _domainOfLength(242);
  var asked = [];
  var resolver = {
    queryTxt:  async function (n) { asked.push("R-TXT:" + n); return { rrs: [] }; },
    queryTlsa: async function (n) { asked.push("R-TLSA:" + n); return { rrs: [] }; },
  };
  var dnsLookup = async function (n) { asked.push("L-TXT:" + n); return [["unrelated"]]; };
  var tooLongForRpt = [d253, d245, d244, d253 + "."];
  var tooLongForSts = [d253, d245, d253 + "."];
  var httpCalls = 0;
  await withFakeHttpRequest(async function () { httpCalls += 1; return { statusCode: 404, body: Buffer.alloc(0) }; }, async function () {
    await withFakeResolveTlsa(async function (n) { asked.push("S-TLSA:" + n); return []; }, async function () {
      for (var i = 0; i < tooLongForRpt.length; i += 1) {
        var d = tooLongForRpt[i];
        var label = d.length + "-character domain";
        var r1 = await _resultOf(function () { return b.network.smtp.tlsRpt.fetchPolicy(d, { resolver: resolver }); });
        check("tlsRpt.fetchPolicy resolver path: " + label + " has no policy (got " + JSON.stringify(r1) + ")",
          r1.value === null);
        var r2 = await _resultOf(function () { return b.network.smtp.tlsRpt.fetchPolicy(d, { dnsLookup: dnsLookup }); });
        check("tlsRpt.fetchPolicy dnsLookup path: " + label + " has no policy (got " + JSON.stringify(r2) + ")",
          r2.value === null);
        var r3 = await _resultOf(function () { return b.network.smtp.policy.tlsRpt.fetchPolicy(d); });
        check("tlsRpt.fetchPolicy shared resolver: " + label + " has no policy (got " + JSON.stringify(r3) + ")",
          r3.value === null);
      }
      for (var j = 0; j < tooLongForSts.length; j += 1) {
        var s = tooLongForSts[j];
        var sl = s.length + "-character domain";
        var s1 = await _resultOf(function () { return b.network.smtp.mtaSts.fetch(s, { resolver: resolver }); });
        check("mtaSts.fetch resolver path: " + sl + " has no policy (got " + JSON.stringify(s1) + ")",
          s1.value === null);
        var s2 = await _resultOf(function () { return b.network.smtp.mtaSts.fetch(s, { dnsLookup: dnsLookup }); });
        check("mtaSts.fetch dnsLookup path: " + sl + " has no policy (got " + JSON.stringify(s2) + ")",
          s2.value === null);
        var s3 = await _resultOf(function () { return b.network.smtp.policy.mtaSts.fetch(s); });
        check("mtaSts.fetch shared resolver: " + sl + " has no policy (got " + JSON.stringify(s3) + ")",
          s3.value === null);
        var t1 = await _resultOf(function () { return b.network.smtp.dane.tlsa(s, 25, { dnssecValidated: true, resolver: resolver }); });
        check("dane.tlsa resolver path: " + sl + " has no TLSA records (got " + JSON.stringify(t1) + ")",
          Array.isArray(t1.value) && t1.value.length === 0);
        var t2 = await _resultOf(function () { return b.network.smtp.dane.tlsa(s, 25, { dnssecValidated: true }); });
        check("dane.tlsa system path: " + sl + " has no TLSA records (got " + JSON.stringify(t2) + ")",
          Array.isArray(t2.value) && t2.value.length === 0);
        check("dane.tlsa: " + sl + " still requires the DNSSEC assertion",
          await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(s, 25); }, /^smtp\/dane-no-dnssec$/));
        check("dane.tlsa: " + sl + " still requires queryTlsa on opts.resolver",
          await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(s, 25, { dnssecValidated: true, resolver: {} }); }, /^smtp\/dane-resolver-no-tlsa$/));
      }
    });
    check("no TXT, TLSA or HTTPS request for a policy name that cannot exist (asked " + JSON.stringify(asked) + ")",
      asked.length === 0 && httpCalls === 0);

    var d254 = _domainOfLength(254);
    check("mtaSts.fetch: a 254-character relative domain is still refused",
      await asyncThrowsWithCode(function () { return b.network.smtp.mtaSts.fetch(d254, { resolver: resolver }); }, /^smtp\/bad-domain$/));
    check("tlsRpt.fetchPolicy: a 254-character relative domain is still refused",
      await asyncThrowsWithCode(function () { return b.network.smtp.tlsRpt.fetchPolicy(d254, { resolver: resolver }); }, /^smtp\/tls-rpt-bad-domain$/));
    check("dane.tlsa: a 254-character relative domain is still refused",
      await asyncThrowsWithCode(function () { return b.network.smtp.dane.tlsa(d254, 25, { dnssecValidated: true, resolver: resolver }); }, /^smtp\/bad-domain$/));
    var pct = d245.slice(0, -1) + "%";
    check("mtaSts.fetch: a 245-character domain containing % is still refused",
      await asyncThrowsWithCode(function () { return b.network.smtp.mtaSts.fetch(pct, { resolver: resolver }); }, /^smtp\/bad-domain$/));
    check("tlsRpt.fetchPolicy: a 245-character domain containing % is still refused",
      await asyncThrowsWithCode(function () { return b.network.smtp.tlsRpt.fetchPolicy(pct, { resolver: resolver }); }, /^smtp\/tls-rpt-bad-domain$/));
    check("no lookup for a refused domain", asked.length === 0);

    var rptOk = await b.network.smtp.tlsRpt.fetchPolicy(d242, { resolver: resolver });
    var stsOk = await b.network.smtp.mtaSts.fetch(d244, { resolver: resolver });
    var stsDot = await b.network.smtp.mtaSts.fetch(d242 + ".", { dnsLookup: dnsLookup });
    check("tlsRpt.fetchPolicy: a 242-character domain is looked up", rptOk === null);
    check("mtaSts.fetch: a 244-character domain is looked up", stsOk === null);
    check("mtaSts.fetch: a 242-character absolute domain is looked up", stsDot === null);
  });
  check("the boundary domains are queried at their composed names",
    asked.length === 3 &&
    asked[0] === "R-TXT:_smtp._tls." + d242 &&
    asked[1] === "R-TXT:_mta-sts." + d244 &&
    asked[2] === "L-TXT:_mta-sts." + d242 + ".");
}

async function testDaneTlsaEmptyOnNxAndNoData() {
  // ENOTFOUND / ENODATA are "domain publishes no TLSA" → empty array, not
  // an error (and the DNSSEC gate is never reached because there are no
  // records to use).
  var nx = await withFakeResolveTlsa(
    async function () { var e = new Error("nx"); e.code = "ENOTFOUND"; throw e; },
    function () { return b.network.smtp.dane.tlsa("nx.example.com", 25, { dnssecValidated: true }); });
  check("dane.tlsa: ENOTFOUND → []", Array.isArray(nx) && nx.length === 0);

  var nd = await withFakeResolveTlsa(
    async function () { var e = new Error("nodata"); e.code = "ENODATA"; throw e; },
    function () { return b.network.smtp.dane.tlsa("nd.example.com", 25, { dnssecValidated: true }); });
  check("dane.tlsa: ENODATA → []", Array.isArray(nd) && nd.length === 0);
}

async function testDaneTlsaLookupFailure() {
  // A non-NX resolver error (SERVFAIL, timeout) is surfaced as a
  // structured lookup failure.
  var threw = await asyncThrowsWithCode(function () {
    return withFakeResolveTlsa(
      async function () { var e = new Error("SERVFAIL"); e.code = "ESERVFAIL"; throw e; },
      function () { return b.network.smtp.dane.tlsa("srvfail.example.com", 25, { dnssecValidated: true }); });
  }, /dane-lookup-failed/);
  check("dane.tlsa: resolver SERVFAIL → dane-lookup-failed", threw);

  // A resolver error with an empty (falsy) message still yields a
  // structured failure — the detail falls back to String(e).
  var threwNoMsg = await asyncThrowsWithCode(function () {
    return withFakeResolveTlsa(
      async function () { var e = new Error(""); e.code = "EWEIRD"; throw e; },   // falsy .message
      function () { return b.network.smtp.dane.tlsa("weird.example.com", 25, { dnssecValidated: true }); });
  }, /dane-lookup-failed/);
  check("dane.tlsa: message-less resolver error → dane-lookup-failed", threwNoMsg);
}

async function testDaneTlsaNullRecordsYieldEmpty() {
  // A resolver that resolves null (rather than an array) still produces a
  // safe empty result after the DNSSEC gate.
  var rv = await withFakeResolveTlsa(
    async function () { return null; },
    function () { return b.network.smtp.dane.tlsa("nullrecs.example.com", 25, { dnssecValidated: true }); });
  check("dane.tlsa: null resolver result → []", Array.isArray(rv) && rv.length === 0);
}

async function testDaneTlsaUnavailableRuntime() {
  // On a runtime without node:dns.resolveTlsa the primitive refuses
  // rather than silently degrading.
  var threw = await asyncThrowsWithCode(function () {
    return withFakeResolveTlsa(undefined, function () {
      return b.network.smtp.dane.tlsa("example.com", 25, { dnssecValidated: true });
    });
  }, /dane-unavailable/);
  check("dane.tlsa: resolveTlsa missing → dane-unavailable", threw);
}

// ---- DANE verifyChain (dane.verifyChain) — input guards + DANE-TA chain ---

function testVerifyChainInputGuards() {
  check("verifyChain: empty chain → dane-bad-chain",
        throwsWithCode(function () { b.network.smtp.dane.verifyChain([], []); }, /dane-bad-chain/));
  check("verifyChain: non-array chain → dane-bad-chain",
        throwsWithCode(function () { b.network.smtp.dane.verifyChain("nope", []); }, /dane-bad-chain/));
  check("verifyChain: non-Buffer chain entry → dane-bad-chain",
        throwsWithCode(function () { b.network.smtp.dane.verifyChain(["not-a-buffer"], []); }, /dane-bad-chain/));
  check("verifyChain: non-array tlsaRecords → dane-bad-tlsa",
        throwsWithCode(function () { b.network.smtp.dane.verifyChain([Buffer.from("x")], "nope"); }, /dane-bad-tlsa/));
}

function testVerifyChainDaneEeSha256() {
  // DANE-EE / Cert / SHA-256 — the mtype=1 hash branch against the leaf.
  var leaf = ck.TLS_CONTROL_LEAF_DER;
  var sha256Hex = nodeCrypto.createHash("sha256").update(leaf).digest("hex");
  var rv = b.network.smtp.dane.verifyChain([leaf], [{ usage: 3, selector: 0, mtype: 1, dataHex: sha256Hex }]);
  check("verifyChain: DANE-EE / Cert / SHA-256 matches via hash",
        rv.ok === true && rv.matches[0].usage === "DANE-EE" && rv.matches[0].mtype === "SHA-256");
}

function testVerifyChainDaneEeFullNoMatchAndBadDataHex() {
  var leaf = Buffer.from("leaf", "utf8");
  // mtype=0 (Full) with the wrong bytes → no match, ok=false.
  var wrong = b.network.smtp.dane.verifyChain([leaf], [{ usage: 3, selector: 0, mtype: 0, dataHex: "00" }]);
  check("verifyChain: DANE-EE Full wrong bytes → no match", wrong.ok === false && wrong.matches.length === 0);
  // Non-string dataHex is coerced to empty → cannot match.
  var noHex = b.network.smtp.dane.verifyChain([leaf], [{ usage: 3, selector: 0, mtype: 0, dataHex: null }]);
  check("verifyChain: non-string dataHex → no match", noHex.ok === false && noHex.matches.length === 0);
}

function testVerifyChainPkixModesRejectedByDefault() {
  // usage 0/1 WITHOUT opts.allowPkixModes → structured pkix-modes-not-allowed
  // error, ok=false (RFC 7672 §3.1.1 — SMTP DANE honors only DANE-TA/EE).
  var fake = Buffer.from("anything", "utf8");
  var rvEe = b.network.smtp.dane.verifyChain([fake], [{ usage: 1, selector: 0, mtype: 1, dataHex: "abc" }]);
  check("verifyChain: PKIX-EE without opt-in → pkix-modes-not-allowed",
        rvEe.ok === false && rvEe.errors[0] && rvEe.errors[0].reason === "pkix-modes-not-allowed");
  var rvTa = b.network.smtp.dane.verifyChain([fake], [{ usage: 0, selector: 0, mtype: 1, dataHex: "abc" }]);
  check("verifyChain: PKIX-TA without opt-in → pkix-modes-not-allowed",
        rvTa.ok === false && rvTa.errors[0] && rvTa.errors[0].reason === "pkix-modes-not-allowed");
}

// Mints a real ECDSA chain leaf-first: root (self-signed CA) → optional
// intermediate → leaf, each link cryptographically signed by its issuer, so a
// DANE-TA (RFC 7672 §3.1.1) match must validate a signature path, not a name.
// opts.intermediate adds an intermediate CA. opts.forgeLeafIssuer signs the leaf
// with a foreign key while stamping the given issuer NAME onto it (the classic
// DANE-TA fail-open: the issuer DN copies the trust anchor's subject DN but the
// anchor did not sign the leaf).
async function _mintDaneTaChain(opts) {
  opts = opts || {};
  var alg = { name: "ECDSA", namedCurve: "P-256" };
  var now = new Date();
  var notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
  async function spki(pub) { return Buffer.from(await pki.webcrypto.subtle.exportKey("spki", pub)); }

  var rootName = "DANE Test Root CA";
  var rootKeys = await pki.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  var rootSpki = await spki(rootKeys.publicKey);
  var rootPem = await pki.x509.sign({
    subject: rootName, subjectPublicKey: rootSpki,
    serialNumber: "01", notBefore: now, notAfter: notAfter,
    extensions: { basicConstraints: { cA: true, critical: true }, keyUsage: ["keyCertSign", "cRLSign"], keyUsageCritical: true },
  }, { key: rootKeys.privateKey }, { pem: true });

  var issuerName = rootName, issuerSpki = rootSpki, issuerKey = rootKeys.privateKey;
  var interPem = null;
  if (opts.intermediate) {
    var interKeys = await pki.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    var interSpki = await spki(interKeys.publicKey);
    interPem = await pki.x509.sign({
      subject: "DANE Test Intermediate", subjectPublicKey: interSpki,
      serialNumber: "02", notBefore: now, notAfter: notAfter,
      extensions: { basicConstraints: { cA: true, critical: true }, keyUsage: ["keyCertSign"], keyUsageCritical: true },
    }, { name: issuerName, publicKey: issuerSpki, key: issuerKey }, { pem: true });
    issuerName = "DANE Test Intermediate"; issuerSpki = interSpki; issuerKey = interKeys.privateKey;
  }

  var leafSignerSpki = issuerSpki, leafSignerKey = issuerKey, leafIssuerName = issuerName;
  if (opts.forgeLeafIssuer) {
    var foreignKeys = await pki.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    leafSignerSpki = await spki(foreignKeys.publicKey);
    leafSignerKey = foreignKeys.privateKey;
    leafIssuerName = opts.forgeLeafIssuer;
  }
  var leafKeys = await pki.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  var leafSpki = await spki(leafKeys.publicKey);
  var leafPem = await pki.x509.sign({
    subject: "leaf.dane.example", subjectPublicKey: leafSpki,
    serialNumber: "99", notBefore: now, notAfter: notAfter,
    extensions: { basicConstraints: { cA: false, critical: true }, keyUsage: ["digitalSignature"], keyUsageCritical: true },
  }, { name: leafIssuerName, publicKey: leafSignerSpki, key: leafSignerKey }, { pem: true });

  function der(pem) { return new nodeCrypto.X509Certificate(pem).raw; }
  return {
    leafDer:  der(leafPem),
    interDer: interPem ? der(interPem) : null,
    rootDer:  der(rootPem),
    rootName: rootName,
  };
}

function _sha256Hex(buf) { return nodeCrypto.createHash("sha256").update(buf).digest("hex"); }

async function testVerifyChainDaneTaValidatedPath() {
  // Genuine chain: the leaf is cryptographically signed by the DANE-TA the TLSA
  // record pins, so a validated signature path exists → verified DANE-TA match.
  var c = await _mintDaneTaChain();
  var rv = b.network.smtp.dane.verifyChain([c.leafDer, c.rootDer],
    [{ usage: 2, selector: 0, mtype: 1, dataHex: _sha256Hex(c.rootDer) }]);
  check("verifyChain: DANE-TA with a validated signature path → verified match",
        rv.ok === true && rv.matches.length === 1 &&
        rv.matches[0].usage === "DANE-TA" && rv.matches[0].certIndex === 1 &&
        rv.matches[0].chainOrderUnverified === undefined, JSON.stringify(rv));
}

async function testVerifyChainDaneTaForgedIssuerRefused() {
  // The DANE-TA fail-open: the leaf's Issuer DN copies the trust anchor's
  // Subject DN, but the anchor did NOT sign the leaf (a foreign key did). A
  // name-equality check accepts it; a signature-path check (RFC 7672 §3.1.1)
  // must reject it.
  var c = await _mintDaneTaChain({ forgeLeafIssuer: "DANE Test Root CA" });
  var rv = b.network.smtp.dane.verifyChain([c.leafDer, c.rootDer],
    [{ usage: 2, selector: 0, mtype: 1, dataHex: _sha256Hex(c.rootDer) }]);
  check("verifyChain: DANE-TA whose leaf is not signed by the matched anchor → refused",
        rv.ok === false && rv.matches.length === 0 &&
        rv.errors.some(function (e) { return e.reason === "dane-ta-path-not-validated"; }),
        JSON.stringify(rv));
}

async function testVerifyChainDaneTaUnparseableFailsClosed() {
  // A non-DER (unparseable) cert in a usage-2 chain cannot have its path
  // validated, so the match fails closed — never accepted-but-flagged.
  var leaf = Buffer.from("leaf-not-a-cert", "utf8");
  var ca   = Buffer.from("ca-not-a-cert", "utf8");
  var rv = b.network.smtp.dane.verifyChain([leaf, ca],
    [{ usage: 2, selector: 0, mtype: 1, dataHex: _sha256Hex(ca) }]);
  check("verifyChain: DANE-TA on an unparseable chain → fails closed (no chainOrderUnverified accept)",
        rv.ok === false && rv.matches.length === 0 &&
        rv.errors.some(function (e) { return /unparseable/.test(e.reason || ""); }),
        JSON.stringify(rv));
}

async function testVerifyChainDaneTaThreeCertPath() {
  // Three-cert chain leaf → intermediate → root, TLSA pinning the root: the
  // validated path runs through the intermediate to the matched anchor.
  var c = await _mintDaneTaChain({ intermediate: true });
  var rv = b.network.smtp.dane.verifyChain([c.leafDer, c.interDer, c.rootDer],
    [{ usage: 2, selector: 0, mtype: 1, dataHex: _sha256Hex(c.rootDer) }]);
  check("verifyChain: DANE-TA validated path through an intermediate to the anchor",
        rv.ok === true && rv.matches.length === 1 &&
        rv.matches[0].usage === "DANE-TA" && rv.matches[0].certIndex === 2, JSON.stringify(rv));
}

function testVerifyChainSpkiSelectorRealDer() {
  // selector=1 (SPKI) against a REAL DER leaf: the SubjectPublicKeyInfo is
  // extracted from tbsCertificate and matched. Full (mtype 0) compares the
  // SPKI bytes verbatim; the DER embeds _SPKI_DER, so its hex is the
  // association data.
  var leaf = _derCert(_derName("Issuer"), _derName("leaf.example.com"));
  var full = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 1, mtype: 0, dataHex: _SPKI_DER.toString("hex") }]);
  check("verifyChain: DANE-EE / SPKI / Full matches extracted SubjectPublicKeyInfo",
        full.ok === true && full.matches[0].usage === "DANE-EE" && full.matches[0].mtype === "Full");

  // SHA-256 over the same SPKI bytes → hash match.
  var spkiSha = nodeCrypto.createHash("sha256").update(_SPKI_DER).digest("hex");
  var hashed = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 1, mtype: 1, dataHex: spkiSha }]);
  check("verifyChain: DANE-EE / SPKI / SHA-256 matches SPKI digest",
        hashed.ok === true && hashed.matches[0].mtype === "SHA-256");
}

function testVerifyChainSelectorAndMtypeFallthroughs() {
  var leaf = _derCert(_derName("Issuer"), _derName("leaf.example.com"));
  // selector=1 mtype=1 with the WRONG digest → SPKI extracted but no match.
  var wrongSha = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 1, mtype: 1, dataHex: "00".repeat(32) }]);
  check("verifyChain: SPKI SHA-256 wrong digest → no match",
        wrongSha.ok === false && wrongSha.matches.length === 0);
  // selector=1 mtype=2 (SHA-512) wrong digest → no match (exercises the
  // SHA-512 branch's non-match arm).
  var wrong512 = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 1, mtype: 2, dataHex: "00".repeat(64) }]);
  check("verifyChain: SPKI SHA-512 wrong digest → no match",
        wrong512.ok === false && wrong512.matches.length === 0);
  // selector=2 is neither Cert(0) nor SPKI(1) → _selectorBytes returns
  // null → the record cannot match.
  var badSelector = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 2, mtype: 0, dataHex: "aa" }]);
  check("verifyChain: unknown selector → no bytes → no match",
        badSelector.ok === false && badSelector.matches.length === 0);
  // mtype=9 is not a defined matching type → falls through to no match.
  var badMtype = b.network.smtp.dane.verifyChain([leaf],
    [{ usage: 3, selector: 0, mtype: 9, dataHex: "aa" }]);
  check("verifyChain: unknown mtype → no match", badMtype.ok === false && badMtype.matches.length === 0);
}

function testVerifyChainMalformedDerFailsClosed() {
  // A hostile / malformed peer cert must never crash the DANE verifier and
  // must never yield a spuriously-verified match from unparseable ASN.1.
  // These fixtures drive the structural guard arms in the cert-field
  // extractors (non-SEQUENCE top, short TBSCertificate, non-SEQUENCE tbs,
  // wrong-typed SubjectPublicKeyInfo slot) — every one returns null so the
  // verdict stays fail-closed.
  var sigAlg = asn1.writeSequence([ asn1.writeOid("1.2.840.113549.1.1.11"), asn1.writeNull() ]);
  var bit    = asn1.writeNode(asn1.TAG.BIT_STRING, Buffer.from([0x00, 0xaa]));
  var name   = _derName("x");
  var validity = asn1.writeSequence([
    asn1.writeNode(asn1.TAG.UTC_TIME, Buffer.from("260101000000Z")),
    asn1.writeNode(asn1.TAG.UTC_TIME, Buffer.from("270101000000Z")),
  ]);

  // (a) valid DER whose top node is an INTEGER, not a SEQUENCE.
  var intCert = asn1.writeInteger(Buffer.from([0x2a]));
  // (b) SEQUENCE whose tbsCertificate SEQUENCE holds too few fields.
  var shortTbs = asn1.writeSequence([
    asn1.writeSequence([ asn1.writeInteger(Buffer.from([1])), asn1.writeInteger(Buffer.from([2])) ]),
    sigAlg, bit,
  ]);
  // (c) SEQUENCE whose first child (the tbs slot) is an INTEGER.
  var nonSeqTbs = asn1.writeSequence([ asn1.writeInteger(Buffer.from([1])), sigAlg, bit ]);
  // (d) well-formed field layout but the SubjectPublicKeyInfo slot is an
  //     INTEGER instead of a SEQUENCE.
  var wrongSpki = asn1.writeSequence([
    asn1.writeSequence([
      asn1.writeContextExplicit(0, asn1.writeInteger(Buffer.from([2]))),
      asn1.writeInteger(Buffer.from([1])), sigAlg, name, validity, name,
      asn1.writeInteger(Buffer.from([7])),                                        // SPKI slot: INTEGER, not SEQUENCE
    ]),
    sigAlg, bit,
  ]);

  // (e) SEQUENCE with an empty value → zero children.
  var emptySeq = asn1.writeSequence([]);
  // (f) SEQUENCE whose value is a truncated inner tag → readSequence throws.
  var truncatedSeq = asn1.writeNode(asn1.TAG.SEQUENCE | 0x20, Buffer.from([0x30]));
  // (g) SEQUENCE whose tbs child is itself a SEQUENCE with a truncated
  //     value → the inner readSequence(tbs.value) throws.
  var truncatedTbs = asn1.writeSequence([
    asn1.writeNode(asn1.TAG.SEQUENCE | 0x20, Buffer.from([0x30])), sigAlg, bit,
  ]);

  var mangled = [intCert, shortTbs, nonSeqTbs, wrongSpki, emptySeq, truncatedSeq, truncatedTbs];
  for (var i = 0; i < mangled.length; i += 1) {
    var cert = mangled[i];
    var sha = nodeCrypto.createHash("sha256").update(cert).digest("hex");
    var noThrowTa = true, taRv = null;
    try { taRv = b.network.smtp.dane.verifyChain([cert, cert], [{ usage: 2, selector: 0, mtype: 1, dataHex: sha }]); }
    catch (_e) { noThrowTa = false; }
    check("verifyChain: malformed cert #" + i + " DANE-TA does not throw", noThrowTa && taRv !== null);

    var noThrowEe = true, eeRv = null;
    try { eeRv = b.network.smtp.dane.verifyChain([cert], [{ usage: 3, selector: 1, mtype: 0, dataHex: "aa" }]); }
    catch (_e) { noThrowEe = false; }
    check("verifyChain: malformed cert #" + i + " SPKI selector fails closed (no match, no throw)",
          noThrowEe && eeRv !== null && eeRv.ok === false && eeRv.matches.length === 0);
  }
}

// ---- TLS-RPT submit (tlsRpt.submit) — rua guard ---------------------------

async function testSubmitRuaGuard() {
  check("submit: empty rua array → tls-rpt-bad-rua",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.tlsRpt.submit({ "organization-name": "example.com" }, { rua: [] });
        }, /tls-rpt-bad-rua/));
  check("submit: missing rua (non-array) → tls-rpt-bad-rua",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.tlsRpt.submit({ "organization-name": "example.com" }, {});
        }, /tls-rpt-bad-rua/));
  // Called with no opts at all → defaults to {} → the same rua guard fires.
  check("submit: no opts → tls-rpt-bad-rua",
        await asyncThrowsWithCode(function () {
          return b.network.smtp.tlsRpt.submit({ "organization-name": "example.com" });
        }, /tls-rpt-bad-rua/));
}

async function testSubmitMailtoSubjectFallbacks() {
  // A mailto submission for a report missing organization-name / report-id
  // still produces a subject; the missing fields fall back to empty
  // strings rather than "undefined".
  var rv = await b.network.smtp.tlsRpt.submit({}, { rua: ["mailto:tls@example.com"] });
  var e = rv.results[0];
  check("submit: mailto with bare report → prepared body, empty-string subject fields",
        e.kind === "mailto" && e.ok === true && Buffer.isBuffer(e.mailto.body) &&
        e.mailto.subject.indexOf("undefined") === -1 &&
        e.mailto.subject.indexOf("Report-ID: <>") !== -1);
}

// ---- runner --------------------------------------------------------------

async function run() {
  testParseStsEmptyAndNonString();
  testParseStsBadMode();
  testParseStsBadVersion();
  testParseStsModeVariantsAndMaxAge();

  testMatchMxDefensiveReturns();
  testMatchMxCaseAndDotEdges();

  await testMtaStsFetchDomainGuard();
  await testMtaStsFetchNoTxtRecord();
  await testMtaStsFetchTxtAbsent();
  await testMtaStsFetchSuccessAndMaxAgeClamp();
  await testMtaStsFetchMaxAgeCeilingClamp();
  await testMtaStsFetchMaxAgeAbsentUsesDefault();
  await testMtaStsFetchTxtRecordShapes();
  await testMtaStsTxtRecordSelection();
  await testMtaStsAppliesCachedPolicyWithoutLivePolicy();
  await testMtaStsShortMaxAgeExpires();
  await testTlsRptRecordSelection();
  await testMtaStsFetch404ReturnsNull();
  await testMtaStsFetchNon2xxThrows();
  await testMtaStsFetchHttpThrowIsOpportunisticNull();
  await testMtaStsFailedFetchIsRepeatedAfterFiveMinutes();
  await testMtaStsFetchTxtHardLookupFailure();

  await testDaneTlsaDomainGuard();
  await testPolicyDomainRefusedBeforeLookup();
  await testDaneTlsaMapsRecordsWhenDnssecAsserted();
  await testDaneTlsaDefaultPortWhenOmitted();
  await testDaneTlsaRefusesWithoutDnssec();
  await testDaneTlsaChecksDnssecBeforeAnyQuery();
  await testDaneTlsaRefusesBadPort();
  testComposedQnameRefusesWhatMailDomainQnameRefuses();
  await testComposedPolicyNameThatCannotExistIsNoPolicy();
  await testDaneTlsaEmptyOnNxAndNoData();
  await testDaneTlsaLookupFailure();
  await testDaneTlsaNullRecordsYieldEmpty();
  await testDaneTlsaUnavailableRuntime();

  testDaneRecordShapeGuard();
  testDaneRecordShapeAllLabels();

  testVerifyChainInputGuards();
  testVerifyChainPkixOptIn();
  testVerifyChainPkixModesRejectedByDefault();
  testVerifyChainUnsupportedUsage();
  testVerifyChainDaneEeSha256();
  testVerifyChainDaneEeSha512();
  testVerifyChainDaneEeFullNoMatchAndBadDataHex();
  testVerifyChainSpkiSelectorNoBytes();
  await testVerifyChainDaneTaValidatedPath();
  await testVerifyChainDaneTaForgedIssuerRefused();
  await testVerifyChainDaneTaUnparseableFailsClosed();
  await testVerifyChainDaneTaThreeCertPath();
  testVerifyChainSpkiSelectorRealDer();
  testVerifyChainSelectorAndMtypeFallthroughs();
  testVerifyChainMalformedDerFailsClosed();

  testRecordShapeTypeGuards();
  testRecordShapePolicyDefaults();

  await testFetchPolicyDomainGuard();
  await testFetchPolicyRuaRequired();
  await testFetchPolicyNoMatchingRecord();
  await testFetchPolicyHardLookupFailure();
  await testFetchPolicyNoTxtAtAll();
  await testFetchPolicyTrimsAndSplitsRua();
  await testFetchPolicyStringRecordAmongNonMatching();

  await testSubmitRejectsNonObjectReport();
  await testSubmitHttpsNon2xx();
  await testSubmitHttpsSuccess2xx();
  await testSubmitHttpsThrows();
  await testSubmitHttpsThrowsNonError();
  await testSubmitInvalidMailtoAddr();
  await testSubmitUnsupportedScheme();
  await testSubmitMailtoAcceptsTheDnsAbsoluteForm();
  await testSubmitValidMailtoBody();
  await testSubmitRuaGuard();
  await testSubmitMailtoSubjectFallbacks();

  testParseReportBadInput();
  testParseReportBadJsonAndShape();
  testParseReportMissingRequiredField();
  testParseReportBadDateRange();
  testParseReportPoliciesNotArray();
  testParseReportTooManyPolicies();
  testParseReportTooLarge();
  testParseReportHappyPathAggregates();
  testParseReportContactOptional();
  testParseReportNonFiniteCountsSkipped();
  testParseReportGzipMagicSniff();
  testParseReportGzipViaContentType();
  testParseReportGunzipFailure();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { console.log("OK"); })
       .catch(function (e) { console.error(e.stack || e); process.exit(1); });
}
