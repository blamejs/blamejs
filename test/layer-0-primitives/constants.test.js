// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.constants runtime patch-level predicates and the certificate
 * compression list built from them.
 *
 * Covers: the Brotli decoder fix table (CVE-2026-111497), the OpenSSL
 * relative CRLDP fix table (CVE-2026-35189), fail-closed parsing of
 * unknown and malformed version strings, and the TLS_CERT_COMPRESSION
 * list dropping "brotli" on a runtime whose decoder is not fixed.
 *
 * Run standalone: `node test/layer-0-primitives/constants.test.js`
 * Or via smoke:   `node test/smoke.js`
 */

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var nodeTls = require("node:tls");
var C       = b.constants;

function testBrotliDecoderTable() {
  check("C._brotliDecoderPatched is a function",
        typeof C._brotliDecoderPatched === "function");
  if (typeof C._brotliDecoderPatched !== "function") return;
  var unpatched = ["24.21.0", "24.22.0", "26.12.0", "26.0.0", "22.23.3",
    "22.0.0", "25.9.0", "23.11.1", "20.19.5", "garbage", "", "24", "24.22",
    "v24.21.0", "-24.22.1", "24.x.1"];
  unpatched.forEach(function (v) {
    check("brotli decoder: " + JSON.stringify(v) + " is not fixed",
          C._brotliDecoderPatched(v) === false);
  });
  [undefined, null, 24, {}].forEach(function (v) {
    check("brotli decoder: non-string " + String(v) + " is not fixed",
          C._brotliDecoderPatched(v) === false);
  });
  var patched = ["24.22.1", "24.22.2", "24.23.0", "26.12.1", "26.13.0",
    "22.23.4", "22.24.0", "27.0.0", "28.1.0", "v24.22.1", "24.22.1+build.7"];
  patched.forEach(function (v) {
    check("brotli decoder: " + JSON.stringify(v) + " is fixed",
          C._brotliDecoderPatched(v) === true);
  });
}

// The November 2026 Node releases (24.22.3, 26.13.1) fix HTTP/2 and TLS
// server flaws. 22.23.5 carries only part of that set, so no 22.x release
// counts as fixed.
function testNodeHttp2TlsTable() {
  check("C._nodeHttp2TlsPatched is a function", typeof C._nodeHttp2TlsPatched === "function");
  if (typeof C._nodeHttp2TlsPatched !== "function") return;
  ["26.13.0", "26.12.1", "26.0.0", "24.22.2", "24.22.1", "22.23.5", "22.99.0", "25.9.0",
   "23.11.1", "26.13.1-pre", "v26.13.0", "garbage", "", "26.13"].forEach(function (v) {
    check("node http2/tls: " + JSON.stringify(v) + " is not fixed", C._nodeHttp2TlsPatched(v) === false);
  });
  [undefined, null, 26, {}].forEach(function (v) {
    check("node http2/tls: non-string " + String(v) + " is not fixed", C._nodeHttp2TlsPatched(v) === false);
  });
  ["26.13.1", "26.13.2", "26.14.0", "24.22.3", "24.23.0", "27.0.0", "28.1.0", "v26.13.1",
   "26.13.1+build.7", "26.13.2-pre"].forEach(function (v) {
    check("node http2/tls: " + JSON.stringify(v) + " is fixed", C._nodeHttp2TlsPatched(v) === true);
  });
  check("C._nodeFloorRemedy names 26.15.1", C._nodeFloorRemedy === "upgrade to Node 26.15.1 or later");
}

// The December 2026 Node security releases are 24.24.0 and 26.15.0.
function testNodeDecemberTable() {
  check("C._nodeDecemberPatched is a function", typeof C._nodeDecemberPatched === "function");
  if (typeof C._nodeDecemberPatched !== "function") return;
  ["26.14.0", "26.13.1", "26.0.0", "24.23.0", "24.22.3", "22.99.0", "25.9.0", "23.11.1",
   "26.15.0-pre", "24.24.0-rc.1", "27.0.0-alpha.0.4.0", "garbage", "", "26.15"].forEach(function (v) {
    check("node december: " + JSON.stringify(v) + " is not fixed", C._nodeDecemberPatched(v) === false);
  });
  [undefined, null, 26, {}].forEach(function (v) {
    check("node december: non-string " + String(v) + " is not fixed", C._nodeDecemberPatched(v) === false);
  });
  ["26.15.0", "26.15.1", "26.16.0", "24.24.0", "24.24.1", "27.0.0", "28.1.0", "v26.15.0",
   "26.15.0+build.7", "26.15.1-pre"].forEach(function (v) {
    check("node december: " + JSON.stringify(v) + " is fixed", C._nodeDecemberPatched(v) === true);
  });
}

// CVE-2026-143945 is in the V8 of the 26 line only, and 26.15.1 is the first
// release with the fix. The 22 and 24 lines never had it.
function testNodeJsonParseTable() {
  check("C._nodeJsonParsePatched is a function", typeof C._nodeJsonParsePatched === "function");
  if (typeof C._nodeJsonParsePatched !== "function") return;
  ["26.15.0", "v26.15.0", "26.13.1", "26.0.0", "26.15.1-pre", "25.9.0", "23.11.1", "20.19.5",
   "27.0.0-alpha.0.3.0", "garbage", "", "26.15"].forEach(function (v) {
    check("node JSON.parse: " + JSON.stringify(v) + " is not fixed", C._nodeJsonParsePatched(v) === false);
  });
  [undefined, null, 26, {}].forEach(function (v) {
    check("node JSON.parse: non-string " + String(v) + " is not fixed", C._nodeJsonParsePatched(v) === false);
  });
  ["26.15.1", "26.15.2", "26.16.0", "27.0.0", "v26.15.1", "26.15.1+build.7", "26.15.2-pre",
   "24.0.0", "24.21.0", "24.24.0", "22.0.0", "22.23.5"].forEach(function (v) {
    check("node JSON.parse: " + JSON.stringify(v) + " is fixed or never affected",
          C._nodeJsonParsePatched(v) === true);
  });
}

// A prerelease build carries the version it is heading toward, so a build
// reporting 24.22.1-pre can predate the fix that 24.22.1 ships. At or below
// a floor any "-" suffix is unfixed; above the floor the release it leads up
// to already carries the fix.
function testPrereleaseAtTheFloorIsUnfixed() {
  if (typeof C._brotliDecoderPatched !== "function") return;
  ["24.22.1-pre", "26.12.1-rc.1", "22.23.4-pre", "27.0.0-pre",
   "27.0.0-nightly20260101abc", "v24.22.1-pre", "24.22.0-pre", "24.22.1-"]
    .forEach(function (v) {
      check("brotli decoder: prerelease " + JSON.stringify(v) + " is not fixed",
            C._brotliDecoderPatched(v) === false);
    });
  ["24.22.2-pre", "26.12.2-rc.1", "27.0.1-pre", "28.0.0-nightly2026"]
    .forEach(function (v) {
      check("brotli decoder: prerelease " + JSON.stringify(v) + " above the floor is fixed",
            C._brotliDecoderPatched(v) === true);
    });
  ["3.5.9-dev", "3.6.5-alpha1", "4.0.3-beta2", "4.1.0-dev", "3.4.8-"]
    .forEach(function (v) {
      check("openssl crldp: prerelease " + JSON.stringify(v) + " is not fixed",
            C._opensslCrldpPatched(v) === false);
    });
  ["3.5.10-dev", "4.1.1-dev"].forEach(function (v) {
    check("openssl crldp: prerelease " + JSON.stringify(v) + " above the floor is fixed",
          C._opensslCrldpPatched(v) === true);
  });
  check("cert compression: brotli is dropped on 24.22.1-pre",
        C._certCompressionFor(["zlib", "brotli"], "24.22.1-pre").join(",") === "zlib");
}

function testOpensslPrefixedVersion() {
  if (typeof C._opensslCrldpPatched !== "function") return;
  check("openssl crldp: \"OpenSSL 3.5.9\" is fixed",
        C._opensslCrldpPatched("OpenSSL 3.5.9") === true);
  check("openssl crldp: \"OpenSSL 3.5.9 1 Jul 2026\" is fixed",
        C._opensslCrldpPatched("OpenSSL 3.5.9 1 Jul 2026") === true);
  check("openssl crldp: \"OpenSSL 3.5.8\" is not fixed",
        C._opensslCrldpPatched("OpenSSL 3.5.8") === false);
  check("openssl crldp: \"OpenSSL 3.5.9-dev\" is not fixed",
        C._opensslCrldpPatched("OpenSSL 3.5.9-dev") === false);
  check("openssl crldp: \"OpenSSL\" alone is not fixed",
        C._opensslCrldpPatched("OpenSSL") === false);
  check("brotli decoder: an OpenSSL prefix does not parse as a Node version",
        C._brotliDecoderPatched("OpenSSL 24.22.1") === false);
}

function testVersionParsers() {
  check("C._parseNodeVersion and C._parseOpensslVersion are functions",
        typeof C._parseNodeVersion === "function" &&
        typeof C._parseOpensslVersion === "function");
  if (typeof C._parseNodeVersion !== "function" ||
      typeof C._parseOpensslVersion !== "function") return;
  var n = C._parseNodeVersion("v24.22.1-pre");
  check("node parse: v24.22.1-pre reads as 24.22.1, prerelease",
        n !== null && n.major === 24 && n.minor === 22 && n.patch === 1 &&
        n.prerelease === true && n.text === "v24.22.1-pre");
  check("node parse: garbage is null", C._parseNodeVersion("garbage") === null);
  check("node parse: a non-string is null", C._parseNodeVersion(24) === null);
  var s = C._parseOpensslVersion("OpenSSL 3.5.8");
  check("openssl parse: \"OpenSSL 3.5.8\" reads as 3.5.8 with text 3.5.8",
        s !== null && s.major === 3 && s.minor === 5 && s.patch === 8 &&
        s.prerelease === false && s.text === "3.5.8");
  check("openssl parse: \"3.5.9+quic\" is a release",
        C._parseOpensslVersion("3.5.9+quic").prerelease === false);
  check("openssl parse: garbage is null", C._parseOpensslVersion("OpenSSL x") === null);
}

function testOpensslCrldpTable() {
  check("C._opensslCrldpPatched is a function",
        typeof C._opensslCrldpPatched === "function");
  if (typeof C._opensslCrldpPatched !== "function") return;
  ["3.5.8", "3.5.0", "3.6.4", "3.4.7", "4.0.2", "3.0.15", "3.3.9",
   "1.1.1w", "garbage", ""].forEach(function (v) {
    check("openssl crldp: " + JSON.stringify(v) + " is not fixed",
          C._opensslCrldpPatched(v) === false);
  });
  ["3.5.9", "3.5.10", "3.6.5", "3.4.8", "4.0.3", "4.1.0", "5.0.0",
   "3.5.9+quic"].forEach(function (v) {
    check("openssl crldp: " + JSON.stringify(v) + " is fixed",
          C._opensslCrldpPatched(v) === true);
  });
}

function testCertCompressionFor() {
  check("C._certCompressionFor is a function",
        typeof C._certCompressionFor === "function");
  if (typeof C._certCompressionFor !== "function") return;
  var all = ["zlib", "brotli", "zstd"];
  var old = C._certCompressionFor(all, "24.21.0");
  check("unfixed runtime: brotli is dropped from the offer",
        old.join(",") === "zlib,zstd");
  check("unfixed runtime: the result is frozen", Object.isFrozen(old));
  check("unparsable version: brotli is dropped from the offer",
        C._certCompressionFor(all, "garbage").join(",") === "zlib,zstd");
  check("fixed runtime: the reported list is kept",
        C._certCompressionFor(all, "24.22.1").join(",") === "zlib,brotli,zstd");
  check("the input list is not mutated", all.join(",") === "zlib,brotli,zstd");
}

// A Node built with --shared-brotli decodes with the system library, which
// the Node release fix does not touch, and process.versions.brotli reports
// that library's version. Node's bundled copy reports 1.2.0 after the fix, so
// the library version is read only on a shared build.
function testSharedBrotliLibrary() {
  if (typeof C._brotliDecoderPatched !== "function") return;
  function shared(v) { return { sharedBrotli: true, brotliVersion: v }; }
  [["24.22.1", "1.2.0"], ["26.12.1", "1.1.0"], ["27.0.0", "1.0.9"], ["24.22.1", "garbage"],
   ["24.22.1", ""], ["24.22.1", undefined], ["24.22.1", "1.2.1-rc1"]].forEach(function (c) {
    check("shared brotli " + JSON.stringify(c[1]) + " on Node " + c[0] + " is not fixed",
          C._brotliDecoderPatched(c[0], shared(c[1])) === false);
  });
  [["24.22.1", "1.2.1"], ["26.12.1", "1.3.0"], ["22.23.4", "2.0.0"]].forEach(function (c) {
    check("shared brotli " + c[1] + " on Node " + c[0] + " is fixed",
          C._brotliDecoderPatched(c[0], shared(c[1])) === true);
  });
  check("shared brotli 1.2.1 on an unfixed Node release is not fixed",
        C._brotliDecoderPatched("24.21.0", shared("1.2.1")) === false);
  check("the bundled decoder is judged by the Node release, not the 1.2.0 it reports",
        C._brotliDecoderPatched("24.22.1", { sharedBrotli: false, brotliVersion: "1.2.0" }) === true);
  check("cert compression: brotli is dropped on a shared brotli 1.2.0 build of Node 24.22.1",
        C._certCompressionFor(["zlib", "brotli", "zstd"], "24.22.1", shared("1.2.0")).join(",") === "zlib,zstd");
  check("cert compression: brotli is kept on a shared brotli 1.2.1 build of Node 24.22.1",
        C._certCompressionFor(["zlib", "brotli", "zstd"], "24.22.1", shared("1.2.1")).join(",") ===
          "zlib,brotli,zstd");
  var live = {
    sharedBrotli:  !!(process.config && process.config.variables && process.config.variables.node_shared_brotli),
    brotliVersion: process.versions.brotli,
  };
  check("with no build argument the live runtime's build is judged",
        C._brotliDecoderPatched(process.versions.node) === C._brotliDecoderPatched(process.versions.node, live));
}

// Reports `node` as the Node release and `build` as the Brotli build for the
// duration of fn. Both refusals read the runtime at call time, and each
// refuses before any byte reaches a decoder.
function _asBrotliRuntime(node, build, fn) {
  var saved = {
    node:    Object.getOwnPropertyDescriptor(process.versions, "node"),
    brotli:  Object.getOwnPropertyDescriptor(process.versions, "brotli"),
    config:  Object.getOwnPropertyDescriptor(process, "config"),
  };
  var variables = Object.assign({}, process.config && process.config.variables,
    { node_shared_brotli: build.sharedBrotli });
  Object.defineProperty(process.versions, "node",
    { value: node, configurable: true, enumerable: true, writable: false });
  Object.defineProperty(process.versions, "brotli",
    { value: build.brotliVersion, configurable: true, enumerable: true, writable: false });
  Object.defineProperty(process, "config",
    { value: Object.freeze({ variables: Object.freeze(variables) }), configurable: true, enumerable: true,
      writable: false });
  try { return fn(); }
  finally {
    Object.defineProperty(process.versions, "node", saved.node);
    if (saved.brotli) Object.defineProperty(process.versions, "brotli", saved.brotli);
    else delete process.versions.brotli;
    Object.defineProperty(process, "config", saved.config);
  }
}

function _refusals() {
  var zlib = require("node:zlib");
  var br = zlib.brotliCompressSync(Buffer.from("hello world ".repeat(50), "utf8"));
  var out = {};
  try {
    b.safeDecompress(br, { algorithm: "brotli", maxOutputBytes: C.BYTES.kib(64),
      audit: { safeEmit: function () {} } });
    out.decompress = null;
  } catch (e) { out.decompress = e; }
  try {
    b.network.tls.applyToContext({ base: { certificateCompression: ["brotli"] }, role: "client" });
    out.tls = null;
  } catch (e) { out.tls = e; }
  return out;
}

// The safeDecompress and certificate-compression refusals describe the same
// decoder and the same remedy. On a Node built against a shared Brotli
// library, a fixed Node release is not the problem, so the advice names the
// library. Otherwise the advice names only the supported Node releases.
function testBrotliRefusalWording() {
  var cases = [
    { node: "24.22.1", build: { sharedBrotli: true, brotliVersion: "1.1.1" },
      must: ["shared Brotli library 1.1.1", "Node 24.22.1", "Brotli library to 1.2.1 or later", "CVE-2026-111497"],
      mustNot: ["upgrade to Node", "22.23.4"] },
    { node: "26.12.1", build: { sharedBrotli: true, brotliVersion: "garbage" },
      must: ["shared Brotli library", "Brotli library to 1.2.1 or later"],
      mustNot: ["upgrade to Node", "22.23.4"] },
    { node: "24.21.0", build: { sharedBrotli: true, brotliVersion: "1.1.1" },
      must: ["Node 24.21.0", "shared Brotli library 1.1.1", "upgrade to Node 26.15.1 or later", "Brotli 1.2.1 or later"],
      mustNot: ["22.23.4", "24.22.1", "26.12.1"] },
    { node: "24.21.0", build: { sharedBrotli: false, brotliVersion: "1.1.0" },
      must: ["Node 24.21.0", "upgrade to Node 26.15.1 or later"],
      mustNot: ["22.23.4", "24.22.1", "26.12.1", "shared"] },
    { node: "25.9.0", build: { sharedBrotli: false, brotliVersion: "1.1.0" },
      must: ["Node 25.9.0", "upgrade to Node 26.15.1 or later"],
      mustNot: ["22.23.4", "24.22.1", "26.12.1", "shared"] },
  ];
  cases.forEach(function (c) {
    var tag = "Node " + c.node + (c.build.sharedBrotli ? " on shared Brotli " + c.build.brotliVersion : " bundled");
    var r = _asBrotliRuntime(c.node, c.build, _refusals);
    check(tag + ": safeDecompress refuses brotli with safe-decompress/unsafe-runtime",
          r.decompress && r.decompress.code === "safe-decompress/unsafe-runtime",
          r.decompress && r.decompress.message);
    check(tag + ": applyToContext refuses brotli with tls/unsafe-cert-compression",
          r.tls && r.tls.code === "tls/unsafe-cert-compression", r.tls && r.tls.message);
    [["safeDecompress", r.decompress], ["applyToContext", r.tls]].forEach(function (pair) {
      var msg = pair[1] ? pair[1].message : "";
      c.must.forEach(function (s) {
        check(tag + ": the " + pair[0] + " refusal says " + JSON.stringify(s), msg.indexOf(s) !== -1, msg);
      });
      c.mustNot.forEach(function (s) {
        check(tag + ": the " + pair[0] + " refusal does not say " + JSON.stringify(s), msg.indexOf(s) === -1, msg);
      });
    });
  });
}

function testTlsCertCompressionFollowsRuntime() {
  if (typeof C._certCompressionFor !== "function") {
    check("TLS_CERT_COMPRESSION has a version filter to compare against", false);
    return;
  }
  var reported = typeof nodeTls.getCertificateCompressionAlgorithms === "function"
    ? nodeTls.getCertificateCompressionAlgorithms() : [];
  var expected = C._certCompressionFor(reported, process.versions.node);
  var got = C.TLS_CERT_COMPRESSION();
  check("TLS_CERT_COMPRESSION equals the runtime list filtered for " +
        process.versions.node + " (got " + got.join(",") + ")",
        got.join(",") === expected.join(","));
  if (!C._brotliDecoderPatched(process.versions.node)) {
    check("TLS_CERT_COMPRESSION omits brotli on Node " + process.versions.node,
          got.indexOf("brotli") === -1);
  }
}

// Server -> client handshake bytes for one dial, counted on a relay the test
// owns. The server compresses its certificate with brotli only, so the count
// shows whether the client's offer let the server send a brotli-compressed
// Certificate message.
async function _handshakeBytes(pair, fatCert, clientCompression) {
  var net = require("node:net");
  var open = [];
  var ctx = nodeTls.createSecureContext({
    cert: fatCert, key: pair.key, certificateCompression: ["brotli"],
  });
  var srv = net.createServer(function (sock) {
    open.push(sock);
    var t = new nodeTls.TLSSocket(sock, { isServer: true, secureContext: ctx });
    open.push(t);
    t.on("error", function () { /* the client closes after the handshake */ });
  });
  await new Promise(function (r) { srv.listen(0, "127.0.0.1", r); });
  var seen = 0;
  var relay = net.createServer(function (down) {
    open.push(down);
    var up = net.connect({ host: "127.0.0.1", port: srv.address().port });
    open.push(up);
    up.on("data", function (c) { seen += c.length; down.write(c); });
    down.on("data", function (c) { up.write(c); });
    up.on("error", function () {}); down.on("error", function () {});
  });
  await new Promise(function (r) { relay.listen(0, "127.0.0.1", r); });
  var completed = false;
  var failure = null;
  await new Promise(function (resolve) {
    var o = Object.assign({
      host: "127.0.0.1", port: relay.address().port, servername: "localhost",
      ca: [pair.cert],
    }, b.network.tls.outboundPosture());
    if (clientCompression !== undefined) o.certificateCompression = clientCompression;
    var c = nodeTls.connect(o);
    c.on("secureConnect", function () { completed = true; c.destroy(); resolve(); });
    c.on("error", function (e) { failure = (e && e.message) || String(e); resolve(); });
  });
  await helpers.waitUntil(function () { return seen > 0; },
    { timeoutMs: 5000, label: "constants: handshake bytes observed" });
  relay.close(); srv.close();
  open.forEach(function (s) { try { s.destroy(); } catch (_e) { /* already closed */ } });
  if (!completed) {
    throw new Error("constants: handshake did not complete" +
                    (failure ? " (" + failure + ")" : ""));
  }
  return seen;
}

async function testOutboundPostureBrotliOfferOnTheWire() {
  var reported = typeof nodeTls.getCertificateCompressionAlgorithms === "function"
    ? nodeTls.getCertificateCompressionAlgorithms() : [];
  if (reported.indexOf("brotli") === -1) {
    check("runtime without brotli certificate compression: nothing to measure", true);
    return;
  }
  var pair = helpers.selfSignedPair();
  var fatCert = new Array(24).join(pair.cert) + pair.cert;
  var control = await _handshakeBytes(pair, fatCert, []);
  var posture = await _handshakeBytes(pair, fatCert, undefined);
  check("Node " + process.versions.node + ": outboundPosture() offers no certificate compression, " +
        "so the certificate arrives uncompressed (" + posture + " vs " + control + " bytes)",
        Math.abs(posture - control) < control * 0.05);
  var fixed = C._brotliDecoderPatched(process.versions.node);
  if (fixed) {
    var optIn = await _handshakeBytes(pair, fatCert,
      b.network.tls.buildOptions({ certificateCompression: ["brotli"] }).certificateCompression);
    check("Node " + process.versions.node + ": an explicit [\"brotli\"] negotiates brotli " +
          "certificate compression (" + optIn + " vs " + control + " bytes uncompressed)",
          optIn < control * 0.8);
  } else {
    var refused = null;
    try { b.network.tls.buildOptions({ certificateCompression: ["brotli"] }); }
    catch (e) { refused = e && e.code; }
    check("Node " + process.versions.node + ": an explicit [\"brotli\"] is refused (" + refused + ")",
          refused === "tls/unsafe-cert-compression");
  }
}

function testUnsupportedNodeIsNamedAtLoad() {
  for (var row of [["22.23.5", true], ["24.24.0", true], ["25.9.0", true], ["26.0.0", false], ["26.15.1", false],
    ["28.1.0", false], ["not-a-version", false]]) {
    check("Node " + row[0] + (row[1] ? " is refused" : " is not refused") + " at load",
      (C._unsupportedNode(row[0]) !== null) === row[1]);
  }
  function onNode24(script) {
    return require("node:child_process").spawnSync(process.execPath, ["-e",
      "Object.defineProperty(process.versions, 'node', { value: '24.24.0' });" + script], { encoding: "utf8" });
  }
  function entry(name) { return "require(" + JSON.stringify(require("node:path").join(__dirname, "..", "..", name)) + ");"; }
  var named = /requires Node\.js >=26\.\d+\.\d+; this process runs Node\.js 24\.24\.0\n?$/;
  var out = onNode24("try { " + entry("index.js") + " } catch (e) { process.stdout.write(e.message); }");
  check("requiring blamejs on Node 24 names the required and the running version", named.test(out.stdout), out.stdout + out.stderr);
  var cli = onNode24("process.argv = ['node', 'blamejs', '--version'];" + entry("bin/blamejs.js"));
  check("the blamejs command on Node 24 names the required version and exits 1",
    named.test(cli.stderr) && cli.stdout === "" && cli.status === 1, cli.status + " " + cli.stdout + cli.stderr);
}

async function run() {
  testUnsupportedNodeIsNamedAtLoad();
  testBrotliDecoderTable();
  testNodeHttp2TlsTable();
  testNodeDecemberTable();
  testNodeJsonParseTable();
  testOpensslCrldpTable();
  testPrereleaseAtTheFloorIsUnfixed();
  testOpensslPrefixedVersion();
  testVersionParsers();
  testCertCompressionFor();
  testSharedBrotliLibrary();
  testBrotliRefusalWording();
  testTlsCertCompressionFollowsRuntime();
  await testOutboundPostureBrotliOfferOnTheWire();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { console.log("OK"); })
       .catch(function (e) { console.error(e.stack || e); process.exit(1); });
}
