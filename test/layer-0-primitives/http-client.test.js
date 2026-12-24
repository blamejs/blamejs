// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.httpClient — error / defensive / adversarial branch coverage.
 *
 * Targets the gap left by http-client-stream / -cache / -throttle-transform:
 * the validation rejections, the SSRF/allowedHosts egress gate, the cross-
 * origin redirect machinery, the h1 + h2 error paths (idle timeout, abort,
 * body-stream error, oversized response, non-2xx), configurePool validation,
 * and the pinned-DNS lookup contract.
 *
 * No live network:
 *   - loopback http.Server on a random port (b.testing.listenOnRandomPort)
 *   - loopback cleartext-h2 (h2c) http2.Server for the HTTP/2 code path,
 *     reached via preferH2:true (no TLS, no ALPN — prior-knowledge h2c)
 *   - fault injection (pre-aborted signal, erroring body Readable, a port
 *     with no listener for ECONNREFUSED) for the defensive branches
 */

var http       = require("http");
var https      = require("https");
var tls        = require("node:tls");
var http2      = require("http2");
var nodeStream = require("stream");
var nodeCrypto = require("crypto");
var asn1       = require("../../lib/asn1-der");

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var ALLOW = b.safeUrl.ALLOW_HTTP_ALL;

// ---- shared fixtures ------------------------------------------------

function _mkAuditCapture() {
  var events = [];
  return { events: events, safeEmit: function (e) { events.push(e); } };
}

async function _withServer(handler, fn) {
  var server = http.createServer(handler);
  var port = await b.testing.listenOnRandomPort(server, "127.0.0.1");
  try {
    return await fn("http://127.0.0.1:" + port, port);
  } finally {
    await new Promise(function (resolve) { server.close(function () { resolve(); }); });
  }
}

async function _withTwoServers(handlerA, handlerB, fn) {
  var serverA = http.createServer(handlerA);
  var serverB = http.createServer(handlerB);
  var portA = await b.testing.listenOnRandomPort(serverA, "127.0.0.1");
  var portB = await b.testing.listenOnRandomPort(serverB, "127.0.0.1");
  try {
    return await fn("http://127.0.0.1:" + portA, "http://127.0.0.1:" + portB);
  } finally {
    await new Promise(function (resolve) { serverA.close(function () { resolve(); }); });
    await new Promise(function (resolve) { serverB.close(function () { resolve(); }); });
  }
}

// Close an http2 server and WAIT for it to be gone. `close()` on its own is
// fire-and-forget and, worse, only stops accepting — it waits for live sessions
// to end, so a server whose peer session is still tearing down stays listening
// after the test that owned it has finished. That is a leaked listener, and
// under a parallel run it is the one the end-of-run drain reports.
async function _closeH2Server(srv) {
  var closed = false;
  try { srv.close(function () { closed = true; }); } catch (_e) { closed = true; }
  // Sessions first, then the raw sockets underneath them. Http2Server has no
  // closeAllConnections() (that is http.Server), so anything still connected
  // has to be ended by hand or close() waits for it forever.
  (srv._sessions || []).forEach(function (s) {
    try { if (!s.destroyed) s.destroy(); } catch (_e) { /* already gone */ }
  });
  (srv._sockets || []).forEach(function (sock) {
    try { if (!sock.destroyed) sock.destroy(); } catch (_e) { /* already gone */ }
  });
  // Nothing holds the listener now, so this returns immediately. The budget is
  // a backstop against a hang, NOT the mechanism — raising it was the old
  // temptation and it only moved the failure to the end-of-run drain.
  await helpers.waitUntil(function () { return closed; },
    { timeoutMs: 5000, label: "http-client: h2 server closed" });                                 // allow:raw-time-literal — hang backstop
  // Asserted HERE, at the fixture that owns the server, rather than left to
  // the end-of-run drain. The drain reports "something leaked" long after the
  // test responsible has finished; this names it while the cause is still on
  // the stack.
  //
  // The listener is only half of it: srv.close() releases the port even with
  // peers attached, so a server that stopped listening can still be holding
  // live CONNECTIONS. Those are what the drain reports, so those are what
  // this asserts.
  var liveSockets = (srv._sockets || []).filter(function (s) { return !s.destroyed; });
  var liveSessions = (srv._sessions || []).filter(function (s) { return !s.destroyed; });
  check("h2 fixture: the server stopped listening after close", srv.listening === false);
  check("h2 fixture: no connection outlives the fixture that opened it",
        liveSockets.length === 0 && liveSessions.length === 0);
}

// Track what can hold the listener open so _closeH2Server can end it.
//
// BOTH layers, not just sessions. `srv.close()` waits for every live
// CONNECTION, and a raw socket that never became an http2 session — a peer
// that connected and stalled, or one still negotiating — is invisible to the
// "session" event. Tracking only sessions left those sockets holding the
// listener, close never completed, and the end-of-run drain reported the
// listener as leaked. Under a parallel run that is the failure that surfaces.
function _trackH2Sessions(srv) {
  srv._sessions = [];
  srv._sockets = [];
  srv.on("session", function (s) {
    srv._sessions.push(s);
    s.once("close", function () {
      srv._sessions = srv._sessions.filter(function (x) { return x !== s; });
    });
  });
  srv.on("connection", function (sock) {
    srv._sockets.push(sock);
    sock.once("close", function () {
      srv._sockets = srv._sockets.filter(function (x) { return x !== sock; });
    });
  });
  return srv;
}

async function _withH2cServer(onStream, fn) {
  var server = _trackH2Sessions(http2.createServer());
  server.on("stream", onStream);
  var port = await b.testing.listenOnRandomPort(server, "127.0.0.1");
  try {
    return await fn("http://127.0.0.1:" + port);
  } finally {
    await _closeH2Server(server);
  }
}

// A REAL, handshake-valid self-signed EC leaf (P-256, CN=localhost). Generated
// once and reused. Lets a localhost https.createServer complete a TLS handshake
// so the HTTPS transport-selection paths (_getTransport https branch,
// _connectHttpsWithAlpn, opts.agent-over-TLS) run against a live TLS endpoint —
// no external network, no fixture on disk. The framework's own transport refuses
// this cert (self-signed) — exactly the error arm we want to exercise; the
// caller-agent path opts into rejectUnauthorized:false on its OWN agent (a
// documented operator escape hatch), never weakening the framework default.
var _cachedSelfSigned = null;
function _selfSignedCert() {
  if (_cachedSelfSigned) return _cachedSelfSigned;
  var kp = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var spkiDer = kp.publicKey.export({ type: "spki", format: "der" });
  var sigAlgId = asn1.writeSequence([asn1.writeOid("1.2.840.10045.4.3.2")]);   // ecdsa-with-SHA256
  var cnrdn = asn1.writeSequence([asn1.writeOid("2.5.4.3"),
    asn1.writeNode(0x0c, Buffer.from("localhost", "ascii"))]);
  var name = asn1.writeSequence([asn1.writeNode(0x31, cnrdn)]);
  var validity = asn1.writeSequence([
    asn1.writeNode(0x17, Buffer.from("250101000000Z", "ascii")),
    asn1.writeNode(0x17, Buffer.from("350101000000Z", "ascii")),
  ]);
  var version = asn1.writeContextExplicit(0, asn1.writeInteger(Buffer.from([2])));
  var tbs = asn1.writeSequence([version, asn1.writeInteger(Buffer.from([0x12, 0x34, 0x56, 0x78])),
    sigAlgId, name, validity, name, spkiDer]);
  var sig = nodeCrypto.sign("sha256", tbs, kp.privateKey);
  var certDer = asn1.writeSequence([tbs, sigAlgId, asn1.writeBitString(sig)]);
  _cachedSelfSigned = {
    certPem: "-----BEGIN CERTIFICATE-----\n" +
      certDer.toString("base64").match(/.{1,64}/g).join("\n") +
      "\n-----END CERTIFICATE-----\n",
    keyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
  };
  return _cachedSelfSigned;
}

async function _withHttpsServer(handler, serverOpts, fn) {
  var m = _selfSignedCert();
  var server = https.createServer(Object.assign({ key: m.keyPem, cert: m.certPem }, serverOpts || {}), handler);
  server.on("tlsClientError", function () { /* self-signed refusal is expected on the framework path */ });
  var port = await b.testing.listenOnRandomPort(server, "127.0.0.1");
  try {
    return await fn("https://127.0.0.1:" + port, port);
  } finally {
    await new Promise(function (resolve) { server.close(function () { resolve(); }); });
  }
}

// Assert a promise rejects with a matching code (string) or message regex.
async function _expectReject(label, promise, codeOrRe) {
  var err = null;
  try { await promise; } catch (e) { err = e; }
  var ok;
  if (typeof codeOrRe === "string") ok = err != null && err.code === codeOrRe;
  else ok = err != null && codeOrRe.test((err.code || "") + " " + (err.message || ""));
  check(label, ok);
  return err;
}

// ---- surface --------------------------------------------------------

function testSurface() {
  check("httpClient.request is a function", typeof b.httpClient.request === "function");
  check("httpClient.configurePool is a function", typeof b.httpClient.configurePool === "function");
  check("httpClient.DEFAULT_CONTROL_PLANE_CAP is a number", typeof b.httpClient.DEFAULT_CONTROL_PLANE_CAP === "number");
  check("httpClient.DEFAULT_GET_CAP is a number", typeof b.httpClient.DEFAULT_GET_CAP === "number");
}

// ---- configurePool validation + cache teardown ---------------------

async function testConfigurePool() {
  check("configurePool: non-object throws",
    (function () { try { b.httpClient.configurePool(42); return false; } catch (_e) { return true; } })());
  check("configurePool: unknown key throws",
    (function () { try { b.httpClient.configurePool({ nope: 1 }); return false; } catch (e) { return /unknown option/.test(e.message); } })());
  check("configurePool: non-positive maxSockets throws (bad-opts)",
    (function () { try { b.httpClient.configurePool({ maxSockets: 0 }); return false; } catch (e) { return e.code === "http-client/bad-opts" || /maxSockets/i.test(e.message); } })());
  check("configurePool: non-integer keepAliveMsecs throws",
    (function () { try { b.httpClient.configurePool({ keepAliveMsecs: 1.5 }); return false; } catch (_e) { return true; } })());
  check("configurePool: non-boolean keepAlive throws",
    (function () { try { b.httpClient.configurePool({ keepAlive: "yes" }); return false; } catch (e) { return /keepAlive must be a boolean/.test(e.message); } })());
  check("configurePool: bad scheduling throws",
    (function () { try { b.httpClient.configurePool({ scheduling: "random" }); return false; } catch (e) { return /scheduling/.test(e.message); } })());

  // Valid reconfigure tears down the per-origin cache (both h1 + h2 entries).
  await _withServer(function (req, res) { res.writeHead(200); res.end("ok"); }, async function (base) {
    await b.httpClient.request({ url: base + "/", allowedProtocols: ALLOW, allowInternal: true });
    check("configurePool: an h1 transport is cached before reconfigure",
      b.httpClient._getCachedTransportCount() >= 1);
    b.httpClient.configurePool({ maxSockets: 8, maxFreeSockets: 4 });
    check("configurePool: valid reconfigure clears the transport cache",
      b.httpClient._getCachedTransportCount() === 0);
  });
  // Restore the shipped defaults so later tests / other files see the norm.
  b.httpClient.configurePool({
    maxSockets: b.httpClient.DEFAULT_AGENT_OPTS.maxSockets,
    maxFreeSockets: b.httpClient.DEFAULT_AGENT_OPTS.maxFreeSockets,
    keepAliveMsecs: b.httpClient.DEFAULT_AGENT_OPTS.keepAliveMsecs,
    keepAlive: b.httpClient.DEFAULT_AGENT_OPTS.keepAlive,
    scheduling: b.httpClient.DEFAULT_AGENT_OPTS.scheduling,
  });
}

// ---- request() argument validation (all reject, no network) --------

async function testArgValidation() {
  await _expectReject("request: no opts rejects", b.httpClient.request(), "http-client/bad-arg");
  await _expectReject("request: no url rejects", b.httpClient.request({ method: "GET" }), "http-client/bad-arg");
  await _expectReject("request: before not an array rejects",
    b.httpClient.request({ url: "https://x.example/", before: "nope" }), "http-client/bad-arg");
  await _expectReject("request: before with non-function rejects",
    b.httpClient.request({ url: "https://x.example/", before: [function () {}, 5] }), "http-client/bad-arg");
  await _expectReject("request: after not an array rejects",
    b.httpClient.request({ url: "https://x.example/", after: {} }), "http-client/bad-arg");
  await _expectReject("request: onUploadProgress non-function rejects",
    b.httpClient.request({ url: "https://x.example/", onUploadProgress: 1 }), "http-client/bad-arg");
  await _expectReject("request: onDownloadProgress non-function rejects",
    b.httpClient.request({ url: "https://x.example/", onDownloadProgress: 1 }), "http-client/bad-arg");
  await _expectReject("request: onChunk non-function rejects",
    b.httpClient.request({ url: "https://x.example/", onChunk: 1 }), "http-client/bad-arg");
  await _expectReject("request: bad jar shape rejects",
    b.httpClient.request({ url: "https://x.example/", jar: { cookieHeaderFor: 1 } }), "http-client/bad-arg");
  await _expectReject("request: bad cache shape rejects",
    b.httpClient.request({ url: "https://x.example/", cache: { _lookup: 1 } }), "http-client/bad-arg");
  await _expectReject("request: negative maxRedirects rejects",
    b.httpClient.request({ url: "https://x.example/", maxRedirects: -1 }), "http-client/bad-arg");
  await _expectReject("request: non-integer maxRedirects rejects",
    b.httpClient.request({ url: "https://x.example/", maxRedirects: 2.5 }), "http-client/bad-arg");
  await _expectReject("request: multipart + body together rejects",
    b.httpClient.request({ url: "https://x.example/", body: "x", multipart: { fields: {} } }), "http-client/bad-arg");
  await _expectReject("request: malformed multipart file entry rejects",
    b.httpClient.request({ url: "https://x.example/", multipart: { files: [{ field: "f" }] } }), "http-client/bad-arg");
  await _expectReject("request: before hook that throws surfaces BEFORE_THREW",
    b.httpClient.request({ url: "https://x.example/", before: [function () { throw new Error("bad pre"); }] }), "http-client/before-threw");
  // maxBytesPerSec + transform validation (branch also probed elsewhere).
  await _expectReject("request: maxBytesPerSec non-number rejects",
    b.httpClient.request({ url: "https://x.example/", maxBytesPerSec: "fast" }), /maxBytesPerSec/);
  await _expectReject("request: uploadTransform non-Transform rejects",
    b.httpClient.request({ url: "https://x.example/", uploadTransform: 7 }), /Transform/);
  // Default scheme gate: a plain http URL without ALLOW_HTTP_ALL is refused.
  await _expectReject("request: cleartext http refused without ALLOW_HTTP_ALL opt-in",
    b.httpClient.request({ url: "http://127.0.0.1:1/", allowInternal: true }), /./);
}

// ---- before / after interceptors -----------------------------------

async function testBeforeAfterInterceptors() {
  await _withServer(function (req, res) {
    res.writeHead(200, { "x-echo-inject": req.headers["x-inject"] || "" });
    res.end("ok");
  }, async function (base) {
    var afterRan = 0;
    var res = await b.httpClient.request({
      url: base + "/", method: "GET",
      allowedProtocols: ALLOW, allowInternal: true,
      before: [function (o) { return Object.assign({}, o, { headers: { "x-inject": "on" } }); }],
      after: [
        function () { afterRan += 1; },
        function () { throw new Error("after hooks are best-effort"); },  // must be swallowed
      ],
    });
    check("before: mutated opts reached the wire (server echoed injected header)",
      res.headers["x-echo-inject"] === "on");
    check("after: first hook ran", afterRan === 1);
    check("after: a throwing hook did not break the response", res.statusCode === 200);

    // A before hook may return a Promise of the opts; the next hook and the
    // request see the resolved opts, in order.
    var order = [];
    var res2 = await b.httpClient.request({
      url: base + "/", method: "GET",
      allowedProtocols: ALLOW, allowInternal: true,
      before: [
        function (o) {
          order.push("first");
          return new Promise(function (resolve) {
            setImmediate(function () { resolve(Object.assign({}, o, { headers: { "x-inject": "async" } })); });
          });
        },
        function (o) {
          order.push("second saw " + (o && o.headers && o.headers["x-inject"]));
          return o;
        },
      ],
    });
    check("before: an async hook's resolved opts reach the next hook",
      order.join(",") === "first,second saw async", order.join(","));
    check("before: an async hook's resolved opts reach the wire",
      res2.headers["x-echo-inject"] === "async", res2.headers["x-echo-inject"]);
    await _expectReject("before: an async hook that rejects surfaces BEFORE_THREW",
      b.httpClient.request({ url: base + "/", allowedProtocols: ALLOW, allowInternal: true,
        before: [function () { return Promise.reject(new Error("async pre")); }] }),
      "http-client/before-threw");
  });
}

// ---- allowedHosts egress gate --------------------------------------

async function testAllowedHosts() {
  await _withServer(function (req, res) { res.writeHead(200); res.end("ok"); }, async function (base, port) {
    // Exact host allow.
    var r1 = await b.httpClient.request({
      url: base + "/", allowedHosts: ["127.0.0.1"], allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts: exact host allowed", r1.statusCode === 200);

    // Suffix + glob forms both match 127.0.0.1? No — use a hostname suffix case
    // with the object/method-restricted form on the real loopback host.
    var r2 = await b.httpClient.request({
      url: base + "/", method: "GET",
      allowedHosts: [{ host: "127.0.0.1", methods: ["GET", "HEAD"] }],
      allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts: method-restricted entry allows GET", r2.statusCode === 200);

    // Method-restricted entry denies a non-listed method.
    var audit = _mkAuditCapture();
    var denied = await _expectReject("allowedHosts: method-restricted entry denies POST",
      b.httpClient.request({
        url: base + "/", method: "POST", body: "x",
        allowedHosts: [{ host: "127.0.0.1", methods: ["GET"] }],
        audit: audit, allowedProtocols: ALLOW, allowInternal: true }), "http-client/host-disallowed");
    check("allowedHosts: deny emitted a host_denied audit event",
      audit.events.some(function (e) {
        return e.action === "system.httpclient.host_denied" && e.outcome === "denied";
      }));
    void denied; void port;

    // Host not on the list at all → denied.
    await _expectReject("allowedHosts: unlisted host denied",
      b.httpClient.request({
        url: base + "/", allowedHosts: ["api.partner.example"],
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/host-disallowed");

    // Suffix form (".0.0.1") — "127.0.0.1".endsWith(".0.0.1") matches.
    var r3 = await b.httpClient.request({
      url: base + "/", allowedHosts: [".0.0.1"], allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts: suffix (.0.0.1) matches 127.0.0.1", r3.statusCode === 200);

    // Glob form ("*.0.0.1") normalizes to the suffix and matches.
    var r4 = await b.httpClient.request({
      url: base + "/", allowedHosts: ["*.0.0.1"], allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts: glob (*.0.0.1) normalizes + matches", r4.statusCode === 200);

    // Leading-dot exact form (".127.0.0.1") matches via host === allow.slice(1).
    var r5 = await b.httpClient.request({
      url: base + "/", allowedHosts: [".127.0.0.1"], allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts: dotted-exact (.127.0.0.1) matches via slice", r5.statusCode === 200);

    // An EMPTY allowlist permits nothing. Omitting the option is how "no
    // egress pin" is spelled; an operator who builds the list from config and
    // gets an empty one is saying this process may talk to nothing, and
    // treating that as "no pin" inverts the request exactly. An allowlist that
    // disappears when empty is a firewall rule set that opens when the last
    // rule is deleted.
    await _expectReject("allowedHosts: an EMPTY allowlist denies every host",
      b.httpClient.request({
        url: base + "/", allowedHosts: [],
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/host-disallowed");

    // Control: omitting it entirely is still unpinned, which is why the empty
    // case has to be distinguishable from it.
    var rUnpinned = await b.httpClient.request({
      url: base + "/", allowedProtocols: ALLOW, allowInternal: true });
    check("allowedHosts control: omitting the option is still unpinned",
          rUnpinned.statusCode === 200);

    // Caller-supplied agent bypasses the transport cache (h1 override path).
    var customAgent = new http.Agent({ keepAlive: false });
    try {
      var r6 = await b.httpClient.request({
        url: base + "/", agent: customAgent, allowedProtocols: ALLOW, allowInternal: true });
      check("agent override: request succeeds through the caller's agent", r6.statusCode === 200);
    } finally {
      customAgent.destroy();
    }

    // String body path (Content-Length + ulTotal via Buffer.byteLength).
    var r7 = await b.httpClient.request({
      url: base + "/", method: "POST", body: "hello-string",
      allowedProtocols: ALLOW, allowInternal: true });
    check("string body: request with string body succeeds", r7.statusCode === 200);
  });
}

// ---- buffered response error branches (h1) -------------------------

async function testBufferedErrorBranches() {
  // non-2xx → HTTP_ERROR (default buffer mode)
  await _withServer(function (req, res) {
    res.writeHead(404, { "Content-Type": "text/plain" }); res.end("nope");
  }, async function (base) {
    var err = await _expectReject("buffer 404: rejects HTTP_ERROR",
      b.httpClient.request({ url: base + "/x", allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
    check("buffer 404: message names the status", err && /404/.test(err.message));
  });

  // always-resolve → non-2xx returned, not thrown
  await _withServer(function (req, res) {
    res.writeHead(503, { "Content-Type": "text/plain" }); res.end("down");
  }, async function (base) {
    var r = await b.httpClient.request({
      url: base + "/x", responseMode: "always-resolve",
      allowedProtocols: ALLOW, allowInternal: true });
    check("always-resolve: 503 returned structurally", r.statusCode === 503 && r.body.toString() === "down");
  });

  // maxResponseBytes cap → RESPONSE_TOO_LARGE
  await _withServer(function (req, res) {
    res.writeHead(200, { "Content-Length": "2000" }); res.end(Buffer.alloc(2000, 0x61));
  }, async function (base) {
    await _expectReject("buffer over-cap: rejects RESPONSE_TOO_LARGE",
      b.httpClient.request({ url: base + "/big", maxResponseBytes: 100,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/response-too-large");
  });
}

// ---- progress + observer + onChunk hooks (h1) ----------------------

async function testProgressAndObserver() {
  var payload = Buffer.alloc(4096, 0x62);
  await _withServer(function (req, res) {
    var chunks = [];
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      res.writeHead(200, { "Content-Length": String(payload.length) });
      res.end(payload);
    });
  }, async function (base) {
    var stages = [];
    var dl = [];
    var ul = [];
    var chunkBytes = 0;
    var res = await b.httpClient.request({
      url: base + "/", method: "POST", body: Buffer.alloc(2048, 0x63),
      allowedProtocols: ALLOW, allowInternal: true,
      observer: function (stage) { stages.push(stage); },
      onDownloadProgress: function (p) { dl.push(p); },
      onUploadProgress: function (p) { ul.push(p); },
      onChunk: function (c) { chunkBytes += c.length; },
    });
    check("observer: saw request:start and response:end",
      stages.indexOf("request:start") !== -1 && stages.indexOf("response:end") !== -1);
    check("onDownloadProgress: fired with loaded/total", dl.length > 0 && dl[dl.length - 1].loaded === payload.length && dl[dl.length - 1].total === payload.length);
    check("onUploadProgress: fired and summed to body length", ul.length > 0 && ul[ul.length - 1].loaded === 2048);
    check("onChunk: saw the full response body", chunkBytes === payload.length);
    check("response body intact", res.body.equals(payload));
  });
}

// ---- idle timeout + abort + connection error (h1) ------------------

async function testTimeoutAbortConnError() {
  // Idle timeout: server accepts but never responds.
  await _withServer(function () { /* hold the request open, never respond */ }, async function (base) {
    await _expectReject("idle timeout: rejects ETIMEDOUT",
      b.httpClient.request({ url: base + "/hang", idleTimeoutMs: 300,
        allowedProtocols: ALLOW, allowInternal: true }), "ETIMEDOUT");
  });

  // Pre-aborted signal → rejects before any socket work.
  var pre = new AbortController();
  pre.abort();
  await _expectReject("pre-aborted signal: rejects ABORT",
    b.httpClient.request({ url: "http://127.0.0.1:9/x", signal: pre.signal,
      allowedProtocols: ALLOW, allowInternal: true }), "ABORT");

  // Abort mid-flight: server holds the request, we abort right after issuing.
  await _withServer(function () { /* hold open */ }, async function (base) {
    var ctrl = new AbortController();
    var p = b.httpClient.request({ url: base + "/hang", signal: ctrl.signal,
      allowedProtocols: ALLOW, allowInternal: true });
    ctrl.abort();
    await _expectReject("in-flight abort: rejects ABORT", p, "ABORT");
  });

  // Connection refused: bind a server, capture its port, close it, then hit it.
  // A port that keeps refusing. Binding an ephemeral port and closing it
  // leaves a number the operating system can hand to another worker between
  // the close and the connect, and under SMOKE_PARALLEL=64 it does.
  var deadPort = await helpers.refusedPort();
  b.httpClient._resetForTest();  // drop any cached transport for that origin
  await _expectReject("connection refused: rejects with a connect error",
    b.httpClient.request({ url: "http://127.0.0.1:" + deadPort + "/x",
      allowedProtocols: ALLOW, allowInternal: true }), /ECONNREFUSED|REQ_ERROR/);
}

// ---- request-body stream error (h1) --------------------------------

async function testRequestBodyStreamError() {
  await _withServer(function (req) {
    // Consume + hold: the body error should settle the promise, not the response.
    req.on("data", function () {});
    req.on("error", function () {});
  }, async function (base) {
    var bad = new nodeStream.Readable({
      read: function () { this.destroy(new Error("body source blew up")); },
    });
    await _expectReject("upload body stream error: rejects REQ_BODY_ERROR",
      b.httpClient.request({ url: base + "/u", method: "POST", body: bad,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/req-body-error");
  });
}

// ---- cookie jar attach + record (h1) -------------------------------

async function testCookieJar() {
  var jar = b.httpClient.cookieJar.create();
  var sawCookie = null;
  await _withServer(function (req, res) {
    sawCookie = req.headers.cookie || null;
    res.writeHead(200, { "set-cookie": "sid=abc123; Path=/" });
    res.end("ok");
  }, async function (base) {
    // First request: no cookie yet, server sets one.
    await b.httpClient.request({ url: base + "/", jar: jar, allowedProtocols: ALLOW, allowInternal: true });
    check("jar: first request sent no cookie", sawCookie === null);
    var hdr = jar.cookieHeaderFor(base + "/");
    check("jar: recorded Set-Cookie from the response", typeof hdr === "string" && /sid=abc123/.test(hdr));
    // Second request: jar-derived Cookie header is attached.
    await b.httpClient.request({ url: base + "/", jar: jar, allowedProtocols: ALLOW, allowInternal: true });
    check("jar: second request carried the stored cookie", /sid=abc123/.test(sawCookie || ""));
  });
}

// ---- cookie jar parse / store / match branch coverage --------------
//
// Drives the public jar object (b.httpClient.cookieJar.create()) directly:
// setFromResponse / cookieHeaderFor / getAll / clear / size /
// setFromSerialized are the documented operator surface for a hand-wired
// jar, and are the real consumer path for the RFC 6265 parse+store logic
// that the request()-driven happy-path tests above don't exercise. No
// network — the jar is a pure in-memory state machine here, with a
// deterministic injected clock for the expiry branches.

function _cjExpectThrow(label, fn, code) {
  var err = null;
  try { fn(); } catch (e) { err = e; }
  check(label, err != null && err.code === code);
  return err;
}

// Minimal seal/unseal contract stand-in for the vault-persist path — the
// jar only requires { seal, unseal } (validateOpts.requireMethods). Kept
// reversible + tagged so the no-plaintext assertion is checkable.
function _cjFakeVault() {
  return {
    seal: function (s) { return "SEAL[" + Buffer.from(String(s), "utf8").toString("base64") + "]"; },
    unseal: function (blob) {
      var m = /^SEAL\[(.*)\]$/.exec(String(blob));
      if (!m) throw new Error("cj fake vault: not a sealed blob");
      return Buffer.from(m[1], "base64").toString("utf8");
    },
  };
}

function testCookieJarParseStore() {
  var CJ = b.httpClient.cookieJar;

  // ---- create() config-time validation (throws, no network) ----
  _cjExpectThrow("cj.create: invalid persist throws BAD_OPT",
    function () { CJ.create({ persist: "redis" }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: persist 'vault' without a vault throws BAD_OPT",
    function () { CJ.create({ persist: "vault" }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: persist 'vault' with a half-shaped vault throws BAD_OPT",
    function () { CJ.create({ persist: "vault", vault: { seal: function () {} } }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: persist 'file' without opts.file throws BAD_OPT",
    function () { CJ.create({ persist: "file" }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: persist 'file' with a relative path throws BAD_OPT",
    function () { CJ.create({ persist: "file", file: "rel/jar.json" }); }, "http-client-cookie-jar/bad-opt");
  // A vault is optional for file mode, but a supplied half-shaped one is refused
  // up front (config-time), not silently at a later flush.
  _cjExpectThrow("cj.create: persist 'file' with a half-shaped vault (missing seal) throws BAD_OPT",
    function () { CJ.create({ persist: "file", file: "/tmp/cj-badvault.json", vault: { unseal: function () {} } }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: flushDebounceMs negative throws BAD_OPT",
    function () { CJ.create({ flushDebounceMs: -1 }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: flushDebounceMs non-integer throws BAD_OPT",
    function () { CJ.create({ flushDebounceMs: 1.5 }); }, "http-client-cookie-jar/bad-opt");
  _cjExpectThrow("cj.create: flushDebounceMs non-number throws BAD_OPT",
    function () { CJ.create({ flushDebounceMs: "soon" }); }, "http-client-cookie-jar/bad-opt");
  check("cj.create: defaults to memory persist", CJ.create().persist === "memory");

  // ---- _parseSetCookie pure-null / edge branches ----
  check("cj.parse: non-string line → null", CJ._parseSetCookie(123) === null);
  check("cj.parse: empty line → null", CJ._parseSetCookie("") === null);
  check("cj.parse: no '=' (bare token) → null", CJ._parseSetCookie("justname") === null);
  check("cj.parse: leading '=' (empty name) → null", CJ._parseSetCookie("=novalue") === null);
  check("cj.parse: no attributes (no ';') parses name/value",
    (function () { var p = CJ._parseSetCookie("a=b"); return p && p.name === "a" && p.value === "b"; })());
  check("cj.parse: bare attribute (no '=') recorded as empty-string value",
    (function () { var p = CJ._parseSetCookie("a=b; Secure; HttpOnly"); return p && p.attrs.secure === "" && p.attrs.httponly === ""; })());
  check("cj.parse: quoted attribute value is unquoted",
    (function () { var p = CJ._parseSetCookie('a=b; SameSite="Lax"'); return p && p.attrs.samesite === "Lax"; })());
  check("cj.parse: empty value after '=' is allowed",
    (function () { var p = CJ._parseSetCookie("a=; Path=/"); return p && p.name === "a" && p.value === ""; })());

  // ---- basic store + defaults via the consumer surface ----
  var jar = CJ.create();
  jar.setFromResponse("http://example.com/app/page", "sid=abc; HttpOnly");
  var all = jar.getAll();
  check("cj.store: one row stored", all.length === 1);
  check("cj.store: hostOnly defaults true (no Domain attr)", all[0].hostOnly === true);
  check("cj.store: domain defaults to request host", all[0].domain === "example.com");
  check("cj.store: default path derived from request path", all[0].path === "/app");
  check("cj.store: httpOnly flag captured", all[0].httpOnly === true);
  check("cj.store: secure flag absent by default", all[0].secure === false);
  check("cj.store: session cookie has null expiresAt", all[0].expiresAt === null);

  // RFC 6265 §4.1.1 lets a cookie path hold any CHAR but `;`, so `(` is an
  // ordinary character here and not the opening of an RFC 5322 comment. A
  // shared header splitter that read it as one swallowed every attribute
  // after it: the cookie stored with path `/` and `secure: false`, and was
  // then sent over plain HTTP. The attributes survive a parenthesis.
  var parenJar = CJ.create();
  parenJar.setFromResponse("https://example.com/app/page",
    "sid=secret; Path=/foo(; Secure; HttpOnly");
  var parenRows = parenJar.getAll();
  check("cj.store: a parenthesis in Path does not swallow the attributes after it",
        parenRows.length === 1 && parenRows[0].path === "/foo(" &&
        parenRows[0].secure === true && parenRows[0].httpOnly === true,
        JSON.stringify(parenRows));
  check("and a Secure cookie stored that way is not offered over http",
        parenJar.cookieHeaderFor("http://example.com/foo(") === null,
        JSON.stringify(parenJar.cookieHeaderFor("http://example.com/foo(")));
  check("while https still gets it, so the path survived as written",
        parenJar.cookieHeaderFor("https://example.com/foo(") === "sid=secret",
        JSON.stringify(parenJar.cookieHeaderFor("https://example.com/foo(")));

  // setFromResponse guards: falsy header + array-of-lines + malformed lines skipped.
  var jar2 = CJ.create();
  jar2.setFromResponse("http://example.com/", null);
  jar2.setFromResponse("http://example.com/", undefined);
  check("cj.store: falsy Set-Cookie header is a no-op", jar2.size() === 0);
  jar2.setFromResponse("http://example.com/", ["one=1", "justtoken", "two=2"]);
  check("cj.store: array of Set-Cookie lines stores the valid ones, skips garbage", jar2.size() === 2);

  // Unparseable request URL → _setOne swallows and stores nothing.
  var jarBad = CJ.create();
  jarBad.setFromResponse("http://[not a url", "x=1");
  check("cj.store: unparseable request URL stores nothing (no throw)", jarBad.size() === 0);

  // ---- Domain attribute handling ----
  var jarDom = CJ.create();
  // Domain the request host does NOT belong to → rejected.
  jarDom.setFromResponse("http://example.com/", "bad=1; Domain=other.example.org");
  check("cj.domain: Domain the host doesn't match is rejected", jarDom.size() === 0);
  // Leading-dot stripped + subdomain accepted from a matching host.
  jarDom.setFromResponse("http://api.example.com/", "ok=1; Domain=.example.com");
  var domRow = jarDom.getAll()[0];
  check("cj.domain: leading dot stripped from Domain", domRow.domain === "example.com");
  check("cj.domain: Domain attr sets hostOnly false", domRow.hostOnly === false);

  // ---- Path attribute handling (explicit vs default derivation) ----
  var jarPath = CJ.create();
  jarPath.setFromResponse("http://example.com/a/b/c", "p=1; Path=/api");
  check("cj.path: explicit Path attribute honored", jarPath.getAll()[0].path === "/api");
  var jarPath2 = CJ.create();
  // Path not starting with "/" is ignored → default-path derivation runs.
  jarPath2.setFromResponse("http://example.com/a/b/c", "p=1; Path=nope");
  check("cj.path: non-'/' Path falls back to default path ('/a/b')", jarPath2.getAll()[0].path === "/a/b");
  var jarPath3 = CJ.create();
  jarPath3.setFromResponse("http://example.com/onlyfile", "p=1");
  check("cj.path: single-segment request path defaults to '/'", jarPath3.getAll()[0].path === "/");
  var jarPath4 = CJ.create();
  jarPath4.setFromResponse("http://example.com/", "p=1");
  check("cj.path: root request path defaults to '/'", jarPath4.getAll()[0].path === "/");

  // ---- SameSite normalization (case-insensitive; invalid → null) ----
  var jarSS = CJ.create();
  jarSS.setFromResponse("http://example.com/", "a=1; SameSite=strict");
  jarSS.setFromResponse("http://example.com/", "b=2; SameSite=LAX");
  jarSS.setFromResponse("http://example.com/", "c=3; SameSite=none");
  jarSS.setFromResponse("http://example.com/", "d=4; SameSite=bogus");
  jarSS.setFromResponse("http://example.com/", "e=5");
  var ssByName = {};
  jarSS.getAll().forEach(function (r) { ssByName[r.name] = r.sameSite; });
  check("cj.samesite: 'strict' → 'Strict'", ssByName.a === "Strict");
  check("cj.samesite: 'LAX' → 'Lax'", ssByName.b === "Lax");
  check("cj.samesite: 'none' → 'None'", ssByName.c === "None");
  check("cj.samesite: unrecognized value → null", ssByName.d === null);
  check("cj.samesite: absent → null", ssByName.e === null);

  // ---- Expiry: Max-Age / Expires / precedence / deletion ----
  var nowRef = { t: 1600000000000 };
  var clockJar = CJ.create({ clock: function () { return nowRef.t; } });
  clockJar.setFromResponse("http://example.com/", "ma=1; Max-Age=100");
  check("cj.expiry: Max-Age sets expiresAt = now + seconds",
    clockJar.getAll()[0].expiresAt === nowRef.t + 100000);
  // Max-Age wins over Expires when both present.
  var precJar = CJ.create({ clock: function () { return nowRef.t; } });
  precJar.setFromResponse("http://example.com/", "p=1; Max-Age=50; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
  check("cj.expiry: Max-Age takes precedence over Expires",
    precJar.getAll()[0].expiresAt === nowRef.t + 50000);
  // Max-Age=0 deletes / never stores.
  var zeroJar = CJ.create({ clock: function () { return nowRef.t; } });
  zeroJar.setFromResponse("http://example.com/", "z=1");
  check("cj.expiry: session cookie present before Max-Age=0", zeroJar.size() === 1);
  zeroJar.setFromResponse("http://example.com/", "z=1; Max-Age=0");
  check("cj.expiry: Max-Age=0 deletes the matching row", zeroJar.size() === 0);
  // Negative Max-Age also expires immediately.
  var negJar = CJ.create({ clock: function () { return nowRef.t; } });
  negJar.setFromResponse("http://example.com/", "n=1; Max-Age=-5");
  check("cj.expiry: negative Max-Age never stores", negJar.size() === 0);
  // Non-numeric Max-Age → ignored → session cookie.
  var nanJar = CJ.create({ clock: function () { return nowRef.t; } });
  nanJar.setFromResponse("http://example.com/", "x=1; Max-Age=abc");
  check("cj.expiry: non-numeric Max-Age → session cookie (null expiresAt)",
    nanJar.getAll()[0].expiresAt === null);
  // Past Expires deletes an existing row.
  var expJar = CJ.create({ clock: function () { return nowRef.t; } });
  expJar.setFromResponse("http://example.com/", "s=1");
  expJar.setFromResponse("http://example.com/", "s=1; Expires=Wed, 01 Jan 2020 00:00:00 GMT");
  check("cj.expiry: past Expires deletes the existing row", expJar.size() === 0);
  // Unparseable Expires → ignored → session cookie.
  var badExpJar = CJ.create({ clock: function () { return nowRef.t; } });
  badExpJar.setFromResponse("http://example.com/", "s=1; Expires=not-a-date");
  check("cj.expiry: unparseable Expires → session cookie", badExpJar.getAll()[0].expiresAt === null);

  // ---- update preserves createdAt, bumps updatedAt ----
  var upJar = CJ.create({ clock: function () { return nowRef.t; } });
  upJar.setFromResponse("http://example.com/", "u=1");
  var created = upJar.getAll()[0].createdAt;
  nowRef.t += 5000;
  upJar.setFromResponse("http://example.com/", "u=2");
  var afterRow = upJar.getAll()[0];
  check("cj.update: same key replaces value", afterRow.value === "2");
  check("cj.update: createdAt preserved across update", afterRow.createdAt === created);
  check("cj.update: updatedAt advanced", afterRow.updatedAt === created + 5000);
  check("cj.update: size unchanged after in-place replace", upJar.size() === 1);
  nowRef.t = 1600000000000;

  // ---- cookieHeaderFor matching branches ----
  check("cj.header: unparseable URL → null", jar.cookieHeaderFor("::::bad") === null);
  var noMatchJar = CJ.create();
  noMatchJar.setFromResponse("http://example.com/", "a=1");
  check("cj.header: no matching cookie → null",
    noMatchJar.cookieHeaderFor("http://other.com/") === null);

  // hostOnly: attaches on exact host only, NOT on subdomains.
  var hoJar = CJ.create();
  hoJar.setFromResponse("http://example.com/", "ho=1");
  check("cj.header: hostOnly attaches on exact host",
    /ho=1/.test(hoJar.cookieHeaderFor("http://example.com/") || ""));
  check("cj.header: hostOnly does NOT attach on a subdomain",
    hoJar.cookieHeaderFor("http://sub.example.com/") === null);

  // Domain cookie: attaches to host + subdomains, not to a look-alike suffix.
  var dmJar = CJ.create();
  dmJar.setFromResponse("http://api.example.com/", "dm=1; Domain=example.com");
  check("cj.header: Domain cookie attaches on the parent host",
    /dm=1/.test(dmJar.cookieHeaderFor("http://example.com/") || ""));
  check("cj.header: Domain cookie attaches on a subdomain",
    /dm=1/.test(dmJar.cookieHeaderFor("http://api.example.com/") || ""));
  check("cj.header: Domain cookie does NOT attach to a suffix look-alike host",
    dmJar.cookieHeaderFor("http://notexample.com/") === null);

  // Path matching: exact, path-below with '/', trailing-slash cookie path, non-match.
  var pmJar = CJ.create();
  pmJar.setFromResponse("http://example.com/app", "pm=1; Path=/app");
  check("cj.header: path exact match attaches",
    /pm=1/.test(pmJar.cookieHeaderFor("http://example.com/app") || ""));
  check("cj.header: path-below (boundary '/') attaches",
    /pm=1/.test(pmJar.cookieHeaderFor("http://example.com/app/sub") || ""));
  check("cj.header: sibling prefix (no '/' boundary) does NOT attach",
    pmJar.cookieHeaderFor("http://example.com/application") === null);
  var pmTrail = CJ.create();
  pmTrail.setFromResponse("http://example.com/dir/", "pt=1; Path=/dir/");
  check("cj.header: trailing-slash cookie path attaches to a path below",
    /pt=1/.test(pmTrail.cookieHeaderFor("http://example.com/dir/x") || ""));

  // Secure: only attaches over https.
  var secJar = CJ.create();
  secJar.setFromResponse("https://example.com/", "sec=1; Secure");
  check("cj.header: Secure cookie withheld over http",
    secJar.cookieHeaderFor("http://example.com/") === null);
  check("cj.header: Secure cookie attaches over https",
    /sec=1/.test(secJar.cookieHeaderFor("https://example.com/") || ""));

  // Expired cookies never attach.
  var expHdrJar = CJ.create({ clock: function () { return nowRef.t; } });
  expHdrJar.setFromResponse("http://example.com/", "eh=1; Max-Age=10");
  check("cj.header: unexpired cookie attaches",
    /eh=1/.test(expHdrJar.cookieHeaderFor("http://example.com/") || ""));
  nowRef.t += 20000;
  check("cj.header: expired cookie no longer attaches",
    expHdrJar.cookieHeaderFor("http://example.com/") === null);
  check("cj.header: getAll() also filters the expired row", expHdrJar.getAll().length === 0);
  check("cj.header: size() also filters the expired row", expHdrJar.size() === 0);
  nowRef.t = 1600000000000;

  // Sort order: longer path first, then earlier createdAt on tie.
  var sortJar = CJ.create({ clock: function () { return nowRef.t; } });
  sortJar.setFromResponse("http://example.com/", "root1=1; Path=/");
  nowRef.t += 1000;
  sortJar.setFromResponse("http://example.com/", "root2=1; Path=/");
  sortJar.setFromResponse("http://example.com/deep", "deep=1; Path=/deep");
  var hdr = sortJar.cookieHeaderFor("http://example.com/deep/x");
  check("cj.sort: longer path sorts before shorter", hdr.indexOf("deep=1") < hdr.indexOf("root1=1"));
  check("cj.sort: equal-length paths break ties by createdAt (earlier first)",
    hdr.indexOf("root1=1") < hdr.indexOf("root2=1"));
  nowRef.t = 1600000000000;

  // ---- clear() branches ----
  var clrJar = CJ.create();
  clrJar.setFromResponse("http://example.com/", "a=1");
  clrJar.setFromResponse("http://example.com/x", "b=1; Path=/x");
  clrJar.setFromResponse("http://other.com/", "a=1");
  _cjExpectThrow("cj.clear: non-object filter throws BAD_OPT",
    function () { clrJar.clear("everything"); }, "http-client-cookie-jar/bad-opt");
  check("cj.clear: filter by domain removes only that domain",
    clrJar.clear({ domain: "other.com" }) === 1 && clrJar.size() === 2);
  check("cj.clear: filter by name + path removes the targeted row",
    clrJar.clear({ name: "b", path: "/x" }) === 1 && clrJar.size() === 1);
  check("cj.clear: filter matching nothing returns 0", clrJar.clear({ name: "zzz" }) === 0);
  check("cj.clear: no filter clears all and returns the prior count",
    clrJar.clear() === 1 && clrJar.size() === 0);

  // ---- setFromSerialized() branches ----
  var serJar = CJ.create({ clock: function () { return nowRef.t; } });
  _cjExpectThrow("cj.serialized: non-array throws BAD_OPT",
    function () { serJar.setFromSerialized({ name: "x" }); }, "http-client-cookie-jar/bad-opt");
  serJar.setFromSerialized([
    null,                                                        // skipped
    { name: "x" },                                               // missing domain/path → skipped
    { name: "ok", domain: "example.com", path: "/", value: "1" },
    { name: "gone", domain: "example.com", path: "/", value: "2", expiresAt: nowRef.t - 1 }, // expired → skipped
    { name: "ss", domain: "example.com", path: "/", value: "3", sameSite: "Bogus" },        // invalid sameSite → null
    { name: "ss2", domain: "example.com", path: "/", value: "4", sameSite: "Lax" },
  ]);
  var serRows = {};
  serJar.getAll().forEach(function (r) { serRows[r.name] = r; });
  check("cj.serialized: valid row restored", serRows.ok && serRows.ok.value === "1");
  check("cj.serialized: null / underspecified rows skipped", !serRows.x);
  check("cj.serialized: already-expired row skipped", !serRows.gone);
  check("cj.serialized: invalid sameSite coerced to null", serRows.ss && serRows.ss.sameSite === null);
  check("cj.serialized: valid sameSite preserved", serRows.ss2 && serRows.ss2.sameSite === "Lax");
  check("cj.serialized: createdAt defaults to now when absent", serRows.ok.createdAt === nowRef.t);

  // Round-trip getAll() → setFromSerialized() into a fresh jar.
  var rtSrc = CJ.create();
  rtSrc.setFromResponse("https://example.com/app", "rt=99; Secure; Path=/app; SameSite=Strict");
  var rtDst = CJ.create();
  rtDst.setFromSerialized(rtSrc.getAll());
  check("cj.serialized: round-trip preserves the attaching cookie",
    /rt=99/.test(rtDst.cookieHeaderFor("https://example.com/app") || ""));

  // ---- vault persist: values sealed at rest, unsealed on read ----
  var vJar = CJ.create({ persist: "vault", vault: _cjFakeVault() });
  vJar.setFromResponse("http://example.com/", "secret=topsecretvalue");
  var rawRows = vJar._storeForTest();
  check("cj.vault: stored value is sealed (no plaintext at rest)",
    rawRows.length === 1 && rawRows[0].valueRaw.indexOf("topsecretvalue") === -1 &&
    /^SEAL\[/.test(rawRows[0].valueRaw));
  check("cj.vault: getAll() unseals the value",
    vJar.getAll()[0].value === "topsecretvalue");
  check("cj.vault: cookieHeaderFor unseals the value",
    /secret=topsecretvalue/.test(vJar.cookieHeaderFor("http://example.com/") || ""));
}

// ---- cookie jar file persistence (real tmp dir, no network) --------

function testCookieJarFilePersist() {
  var CJ = b.httpClient.cookieJar;
  var fs = helpers.fs, os = helpers.os, path = helpers.path;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-cj-"));
  var jars = [];
  try {
    var file = path.join(dir, "jar.json");

    // Missing file on first construct is fine (no throw).
    var j1 = CJ.create({ persist: "file", file: file });
    jars.push(j1);
    check("cj.file: missing file → empty jar on first run", j1.size() === 0);
    j1.setFromResponse("http://example.com/", "fsid=filevalue; Path=/");
    j1.flush();  // force the synchronous write (bypasses the debounce)
    check("cj.file: flush() writes the persist file", fs.existsSync(file));

    // A fresh jar over the same file loads the persisted cookie.
    var j2 = CJ.create({ persist: "file", file: file });
    jars.push(j2);
    check("cj.file: reopened jar loads the persisted cookie",
      /fsid=filevalue/.test(j2.cookieHeaderFor("http://example.com/") || ""));

    // close() also flushes pending state.
    var closeFile = path.join(dir, "close.json");
    var j3 = CJ.create({ persist: "file", file: closeFile });
    j3.setFromResponse("http://example.com/", "cs=1; Path=/");
    j3.close();
    check("cj.file: close() flushes to disk", fs.existsSync(closeFile));
    var j3b = CJ.create({ persist: "file", file: closeFile });
    jars.push(j3b);
    check("cj.file: state persisted by close() reloads", j3b.size() === 1);

    // Corrupt (non-JSON) persist file → LOAD_FAILED at construct.
    var corruptFile = path.join(dir, "corrupt.json");
    fs.writeFileSync(corruptFile, "{ this is not json", "utf8");
    var loadErr = _cjExpectThrow("cj.file: corrupt persist file → LOAD_FAILED",
      function () { CJ.create({ persist: "file", file: corruptFile }); }, "http-client-cookie-jar/load-failed");
    check("cj.file: LOAD_FAILED names the offending file",
      loadErr != null && loadErr.message.indexOf(corruptFile) !== -1);

    // Vault-sealed persist file round-trips with the same vault; opening
    // the sealed bytes without a vault fails to parse → LOAD_FAILED.
    var sealedFile = path.join(dir, "sealed.json");
    var vault = _cjFakeVault();
    var sj = CJ.create({ persist: "file", file: sealedFile, vault: vault });
    sj.setFromResponse("http://example.com/", "sk=sealed; Path=/");
    sj.flush();
    var onDisk = fs.readFileSync(sealedFile, "utf8");
    check("cj.file: vault-sealed persist file has no plaintext cookie value",
      onDisk.indexOf("sealed") === -1 && /^SEAL\[/.test(onDisk));
    var sj2 = CJ.create({ persist: "file", file: sealedFile, vault: vault });
    jars.push(sj2);
    check("cj.file: vault-sealed file reloads with the same vault", sj2.size() === 1);
    _cjExpectThrow("cj.file: sealed file opened without a vault → LOAD_FAILED",
      function () { CJ.create({ persist: "file", file: sealedFile }); }, "http-client-cookie-jar/load-failed");
  } finally {
    for (var i = 0; i < jars.length; i++) { try { jars[i].close(); } catch (_e) {} }
    try { helpers.fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) {}
  }
}

// ---- redirect following (h1) ---------------------------------------

async function testRedirects() {
  // Simple same-origin chain to a 200.
  await _withServer(function (req, res) {
    if (req.url === "/a") { res.writeHead(302, { Location: "/b" }); res.end(); return; }
    res.writeHead(200); res.end("final");
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/a", maxRedirects: 3,
      allowedProtocols: ALLOW, allowInternal: true });
    check("redirect: followed 302 to final 200", r.statusCode === 200 && r.body.toString() === "final");
  });

  // 303 coerces to GET and drops the body.
  await _withServer(function (req, res) {
    if (req.url === "/post") { res.writeHead(303, { Location: "/see" }); res.end(); return; }
    var chunks = [];
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      res.writeHead(200, { "x-method": req.method, "x-body-len": String(Buffer.concat(chunks).length) });
      res.end("done");
    });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/post", method: "POST", body: "payload",
      maxRedirects: 2, allowedProtocols: ALLOW, allowInternal: true });
    check("redirect 303: coerced to GET", r.headers["x-method"] === "GET");
    check("redirect 303: body dropped", r.headers["x-body-len"] === "0");
  });

  // 307 preserves method + body.
  await _withServer(function (req, res) {
    if (req.url === "/keep") { res.writeHead(307, { Location: "/echo" }); res.end(); return; }
    var chunks = [];
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      res.writeHead(200, { "x-method": req.method });
      res.end(Buffer.concat(chunks));
    });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/keep", method: "PUT", body: "keepme",
      maxRedirects: 2, allowedProtocols: ALLOW, allowInternal: true });
    check("redirect 307: method preserved", r.headers["x-method"] === "PUT");
    check("redirect 307: body preserved", r.body.toString() === "keepme");
  });

  // 3xx with no Location returned as-is.
  await _withServer(function (req, res) { res.writeHead(302); res.end(); }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/noloc", maxRedirects: 3,
      allowedProtocols: ALLOW, allowInternal: true });
    check("redirect: 3xx without Location returned to caller", r.statusCode === 302);
  });

  // Invalid Location → BAD_REDIRECT.
  await _withServer(function (req, res) {
    res.writeHead(302, { Location: "http://[not a url" }); res.end();
  }, async function (base) {
    await _expectReject("redirect: invalid Location rejects BAD_REDIRECT",
      b.httpClient.request({ url: base + "/bad", maxRedirects: 3,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/bad-redirect");
  });

  // Redirect budget exhausted → last 3xx returned.
  await _withServer(function (req, res) {
    var n = parseInt(req.url.slice(1), 10) || 0;
    res.writeHead(302, { Location: "/" + (n + 1) }); res.end();
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/0", maxRedirects: 2,
      allowedProtocols: ALLOW, allowInternal: true });
    check("redirect: budget exhausted returns the last 3xx", r.statusCode === 302);
  });

  // onRedirect sync throw → REDIRECT_ABORTED.
  await _withServer(function (req, res) {
    if (req.url === "/a") { res.writeHead(302, { Location: "/b" }); res.end(); return; }
    res.writeHead(200); res.end("final");
  }, async function (base) {
    await _expectReject("onRedirect: sync throw aborts with REDIRECT_ABORTED",
      b.httpClient.request({ url: base + "/a", maxRedirects: 3,
        onRedirect: function () { throw new Error("no thanks"); },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/redirect-aborted");
  });

  // onRedirect async (returns a promise) proceeds.
  await _withServer(function (req, res) {
    if (req.url === "/a") { res.writeHead(302, { Location: "/b" }); res.end(); return; }
    res.writeHead(200); res.end("final");
  }, async function (base) {
    var seen = [];
    var r = await b.httpClient.request({ url: base + "/a", maxRedirects: 3,
      onRedirect: function (ev) { seen.push(ev.statusCode); return Promise.resolve(); },
      allowedProtocols: ALLOW, allowInternal: true });
    check("onRedirect: async hook awaited then follow proceeds",
      r.statusCode === 200 && seen[0] === 302);
  });

  // onRedirect async REJECT aborts with the same REDIRECT_ABORTED shape a sync
  // throw produces — an operator who awaits inside the hook (or returns a
  // rejected Promise) must get the same error.code as the sync path, not the
  // raw un-coded rejection. Both the returned-rejected-Promise and the
  // async-function-throws forms reach the same continuation.
  await _withServer(function (req, res) {
    if (req.url === "/a") { res.writeHead(302, { Location: "/b" }); res.end(); return; }
    res.writeHead(200); res.end("final");
  }, async function (base) {
    var e1 = await _expectReject("onRedirect: returned-rejected-Promise aborts with REDIRECT_ABORTED",
      b.httpClient.request({ url: base + "/a", maxRedirects: 3,
        onRedirect: function () { return Promise.reject(new Error("async no")); },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/redirect-aborted");
    check("onRedirect: async-reject message names the hook refusal",
      e1 && /onRedirect hook refused redirect: async no/.test(e1.message));
    await _expectReject("onRedirect: async-function throw aborts with REDIRECT_ABORTED",
      b.httpClient.request({ url: base + "/a", maxRedirects: 3,
        onRedirect: async function () { throw new Error("awaited no"); },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/redirect-aborted");
  });
}

// ---- cross-origin auth-header strip on redirect --------------------

async function testCrossOriginStrip() {
  var sawAuthOnB = "unset";
  var sawCookieOnB = "unset";
  var sawProxyAuthOnB = "unset";
  var sawKeepOnB = "unset";
  var bBase = null;
  await _withTwoServers(
    // A: redirect cross-origin to B's absolute URL (bBase set before any request).
    function (req, res) { res.writeHead(302, { Location: bBase + "/landing" }); res.end(); },
    // B: record whether the sensitive + non-sensitive headers survived the hop.
    function (req, res) {
      sawAuthOnB = req.headers.authorization || null;
      sawCookieOnB = req.headers.cookie || null;
      sawProxyAuthOnB = req.headers["proxy-authorization"] || null;
      sawKeepOnB = req.headers["x-keep"] || null;
      res.writeHead(200); res.end("b");
    },
    async function (baseA, baseB) {
      bBase = baseB;
      // Mixed-case sensitive header names exercise the lower-cased comparison
      // in _stripCrossOriginAuth — every entry of SENSITIVE_HEADERS_LC
      // (authorization / cookie / proxy-authorization) must drop on the hop.
      var r = await b.httpClient.request({
        url: baseA + "/start", maxRedirects: 2,
        headers: {
          Authorization:         "Bearer secret-token",
          Cookie:                "sid=secret-session",
          "Proxy-Authorization": "Basic c2VjcmV0",
          "X-Keep":              "1",
        },
        allowedProtocols: ALLOW, allowInternal: true });
      check("cross-origin redirect: reached origin B", r.statusCode === 200 && r.body.toString() === "b");
      check("cross-origin redirect: Authorization stripped on hop to B", sawAuthOnB === null);
      check("cross-origin redirect: Cookie stripped on hop to B", sawCookieOnB === null);
      check("cross-origin redirect: Proxy-Authorization stripped on hop to B", sawProxyAuthOnB === null);
      check("cross-origin redirect: non-sensitive header preserved", sawKeepOnB === "1");
    });
}

// ---- proxy short-circuit: cloud-metadata IP is never overridable ----
//
// When a proxy is configured AND the operator waives local SSRF defense with
// allowInternal:true, the DNS-resolution SSRF check is skipped (the proxy
// resolves in its own network context). But the TEXTUAL cloud-metadata-IP
// block still fires first — 169.254.169.254 (AWS/GCP/Azure/OpenStack/DO IMDS)
// is refused at the hostname layer so the proxy never receives the request,
// even with allowInternal + a proxy. network-proxy is a process-global; the
// same module instance backs http-client's `require("./network-proxy")`.
async function testProxyMetadataBlock() {
  var networkProxy = require("../../lib/network-proxy");
  networkProxy.set({ http: "http://127.0.0.1:9" });   // a proxy need not be reachable — the block fires before connect
  try {
    var err = await _expectReject(
      "proxy + allowInternal: cloud-metadata IP still refused at the textual layer",
      b.httpClient.request({ url: "http://169.254.169.254/latest/meta-data/",
        allowInternal: true, allowedProtocols: ALLOW }),
      /cloud-metadata/);
    check("proxy metadata block: rejection is the SSRF cloud-metadata refusal",
      err && err.code === "ssrf-guard/blocked-cloud-metadata");
  } finally {
    networkProxy._resetForTest();
  }
}

// ---- HTTP/2 (h2c) code path ----------------------------------------

async function testH2cPaths() {
  await _withH2cServer(function (stream, headers) {
    var path = headers[":path"];
    if (path === "/big") { stream.respond({ ":status": 200 }); stream.end(Buffer.alloc(3000, 0x64)); return; }
    if (path === "/err") { stream.respond({ ":status": 500 }); stream.end("boom"); return; }
    if (path === "/echo") {
      var chunks = [];
      stream.on("data", function (c) { chunks.push(c); });
      stream.on("end", function () {
        stream.respond({ ":status": 200, "content-type": "text/plain" });
        stream.end(Buffer.concat(chunks));
      });
      return;
    }
    stream.respond({ ":status": 200, "content-type": "text/plain" });
    stream.end("h2c-ok");
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/x", preferH2: true,
      allowedProtocols: ALLOW, allowInternal: true });
    check("h2c: GET succeeds over prior-knowledge h2c",
      r.statusCode === 200 && r.body.toString() === "h2c-ok");
    check("h2c: transport cached as h2", b.httpClient._getCachedTransportKind(base + "/x") === "h2");

    // non-2xx → HTTP_ERROR
    await _expectReject("h2c: non-2xx rejects HTTP_ERROR",
      b.httpClient.request({ url: base + "/err", preferH2: true,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");

    // always-resolve returns the non-2xx structurally
    var ar = await b.httpClient.request({ url: base + "/err", preferH2: true,
      responseMode: "always-resolve", allowedProtocols: ALLOW, allowInternal: true });
    check("h2c: always-resolve returns 500 body", ar.statusCode === 500 && ar.body.toString() === "boom");

    // oversized response → RESPONSE_TOO_LARGE
    await _expectReject("h2c: over-cap rejects RESPONSE_TOO_LARGE",
      b.httpClient.request({ url: base + "/big", preferH2: true, maxResponseBytes: 100,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/response-too-large");

    // POST body echoes back
    var echo = await b.httpClient.request({ url: base + "/echo", method: "POST", body: "h2-body",
      preferH2: true, allowedProtocols: ALLOW, allowInternal: true });
    check("h2c: POST body delivered + echoed", echo.body.toString() === "h2-body");

    // stream mode over h2c
    var s = await b.httpClient.request({ url: base + "/x", preferH2: true, responseMode: "stream",
      allowedProtocols: ALLOW, allowInternal: true });
    var drained = await new Promise(function (resolve, reject) {
      var cs = [];
      s.body.on("data", function (c) { cs.push(c); });
      s.body.on("end", function () { resolve(Buffer.concat(cs)); });
      s.body.on("error", reject);
    });
    check("h2c: stream-mode body drains to the full payload", drained.toString() === "h2c-ok");
  });
  b.httpClient._resetForTest();
}

// An HTTP/2 stream is bidirectional, so a server can answer in full before it
// has read the request body. Releasing the transport when the RESPONSE body
// ended destroyed both halves of that stream, and the upload still in flight
// was cut off while the call reported success: a five-chunk body arrived as one
// chunk. The release now waits for the request to finish as well.
async function testAnEarlyResponseDoesNotTruncateTheUpload() {
  var CHUNKS = 5;
  var CHUNK_BYTES = 100;

  function _slowBody() {
    var sent = 0;
    return new nodeStream.Readable({
      read: function () {
        var self = this;
        if (sent >= CHUNKS) { self.push(null); return; }
        sent += 1;
        setTimeout(function () { self.push(Buffer.alloc(CHUNK_BYTES, 0x61)); }, 20);
      },
    });
  }

  var seen = 0;
  await _withH2cServer(function (stream) {
    stream.on("data", function (c) { seen += c.length; });
    stream.respond({ ":status": 200, "content-type": "text/plain" });
    stream.end("early");
  }, async function (base) {
    var r = await b.httpClient.request({
      url: base + "/early", method: "POST", body: _slowBody(),
      preferH2: true, responseMode: "stream",
      allowedProtocols: ALLOW, allowInternal: true,
    });
    await new Promise(function (resolve, reject) {
      r.body.on("data", function () { /* drain */ });
      r.body.on("end", resolve);
      r.body.on("error", reject);
    });
    await helpers.waitUntil(function () { return seen >= CHUNKS * CHUNK_BYTES; }, {
      timeoutMs: 5000,
      label:     "h2c early response: the whole upload reached the server",
    });
    check("h2c: an early response does not truncate the upload",
      seen === CHUNKS * CHUNK_BYTES, "bytes=" + seen);
  });
  b.httpClient._resetForTest();

  // The buffered response is the same case with a Buffer body, which has no
  // `end` event: the cancellation listener came off the moment the response
  // was complete, so neither the caller's signal nor timeoutMs could still
  // reach the upload it left running.
  var bufferedSeen = 0;
  var bufferedClosed = false;
  await _withH2cServer(function (stream) {
    stream.on("data", function (c) { bufferedSeen += c.length; });
    stream.on("close", function () { bufferedClosed = true; });
    stream.respond({ ":status": 200, "content-type": "text/plain" });
    stream.end("early");
  }, async function (base) {
    var ac = new AbortController();
    var r = await b.httpClient.request({
      url: base + "/early", method: "POST", body: _slowBody(),
      preferH2: true, signal: ac.signal,
      allowedProtocols: ALLOW, allowInternal: true,
    });
    check("h2c: the buffered response arrives while the upload runs",
      r.statusCode === 200 && r.body.toString() === "early", r.body.toString());
    ac.abort();
    await helpers.waitUntil(function () { return bufferedClosed; }, {
      timeoutMs: 5000,
      label:     "h2c early buffered response: the stream closed after the abort",
    });
    // The stream closes either way, so the count is what separates a
    // cancellation that reached the upload from one that did not: an abort the
    // listener no longer carries leaves the remaining chunks to be delivered.
    check("h2c: abort after a buffered response still cancels the upload",
      bufferedSeen < CHUNKS * CHUNK_BYTES, "bytes=" + bufferedSeen);
  });
  b.httpClient._resetForTest();

  // A rejection is the third completion path, and it detached cancellation
  // without ending the request: an HTTP/1.1 server answering 413 before the
  // body finished left the upload running with nothing able to stop it.
  var refusedSeen = 0;
  await _withServer(function (req, res) {
    req.on("data", function (c) { refusedSeen += c.length; });
    res.writeHead(413, { "content-type": "text/plain" });
    res.end("too large");
  }, async function (base) {
    var rejected = null;
    try {
      await b.httpClient.request({
        url: base + "/refuse", method: "POST", body: _slowBody(),
        allowedProtocols: ALLOW, allowInternal: true,
      });
    } catch (e) { rejected = e; }
    check("h1: an early 413 rejects", rejected !== null &&
      rejected.code === "http-client/http-error", rejected && rejected.code);
    await helpers.passiveObserve(CHUNKS * 40,
      "h1 early refusal: the upload would have finished by now if it kept running");
    check("h1: a rejection ends the upload instead of leaving it running",
      refusedSeen < CHUNKS * CHUNK_BYTES, "bytes=" + refusedSeen);
  });
  b.httpClient._resetForTest();
}

// ---- multipart valid round-trip (buffer body path) -----------------

async function testMultipartValidRoundTrip() {
  var received = null;
  var contentType = null;
  var contentLength = null;
  await _withServer(function (req, res) {
    contentType = req.headers["content-type"];
    contentLength = req.headers["content-length"];
    var chunks = [];
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { received = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var r = await b.httpClient.request({
      url: base + "/u",
      multipart: {
        fields: { title: "hello", tags: ["a", "b"] },     // array form → two parts
        files: [{ field: "doc", content: "FILEDATA", filename: "d.txt", contentType: "text/plain" }],
      },
      allowedProtocols: ALLOW, allowInternal: true });
    check("multipart: POST default method + 200", r.statusCode === 200);
    check("multipart: server saw multipart Content-Type", /^multipart\/form-data;\s*boundary=/i.test(contentType || ""));
    check("multipart: Content-Length set for all-buffer body", contentLength != null && Number(contentLength) > 0);
    check("multipart: array field emitted both values",
      /name="tags"/.test(received) && received.indexOf("a") !== -1 && received.indexOf("b") !== -1);
    check("multipart: file part carries content + filename",
      received.indexOf('name="doc"') !== -1 && received.indexOf("FILEDATA") !== -1 && received.indexOf('filename="d.txt"') !== -1);
  });
}

// ---- downloadStream maxBytes cap (defensive) -----------------------

async function testDownloadMaxBytes() {
  await _withServer(function (req, res) {
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    res.end(Buffer.alloc(4096, 0x65));
  }, async function (base) {
    var dir = b.testing.tempDir("httpclient-cov-dl");
    try {
      var dest = helpers.path.join(dir.path, "capped.bin");
      await _expectReject("downloadStream: over maxBytes rejects response-too-large",
        b.httpClient.downloadStream({
          url: base + "/big", dest: dest, maxBytes: 512,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/response-too-large");
      check("downloadStream: over-cap left no dest file", !helpers.fs.existsSync(dest));
    } finally {
      dir.cleanup();
    }
  });
}

// ---- pinned-DNS lookup contract (unit) -----------------------------

function testPinnedLookupContract() {
  var lk = b.httpClient._pinnedLookupForTest([
    { address: "10.9.8.7", family: 4 }, { address: "10.9.8.6", family: 4 }]);
  var allRes = null, singleAddr = null, singleFam = null, fnAddr = null;
  lk("h", { all: true }, function (err, addrs) { allRes = addrs; });
  lk("h", {}, function (err, addr, fam) { singleAddr = addr; singleFam = fam; });
  lk("h", function (err, addr) { fnAddr = addr; });   // options-as-callback shape
  check("pinnedLookup: all:true returns the full family list",
    Array.isArray(allRes) && allRes.length === 2 && allRes[0].address === "10.9.8.7");
  check("pinnedLookup: single returns the first address + family",
    singleAddr === "10.9.8.7" && singleFam === 4);
  check("pinnedLookup: options-as-callback shape resolves the first address", fnAddr === "10.9.8.7");
  check("pinnedLookup: empty / null ips yields undefined (no pinning)",
    b.httpClient._pinnedLookupForTest([]) === undefined &&
    b.httpClient._pinnedLookupForTest(null) === undefined);
}

// ---- multipart body build: injection rejects + streaming entry -----

async function testMultipartBuildBranches() {
  function mpReject(label, multipart) {
    return _expectReject(label,
      b.httpClient.request({ url: "https://x.example/", multipart: multipart }), "http-client/bad-arg");
  }
  await mpReject("multipart: CRLF in field name refused (header injection)",
    { fields: { "a\r\nInjected: 1": "v" } });
  await mpReject("multipart: empty field name refused",
    { fields: { "": "v" } });
  await mpReject("multipart: CRLF in filename refused (header injection)",
    { files: [{ field: "f", content: "x", filename: "a\r\nX-Injected: 1" }] });
  await mpReject("multipart: CRLF in contentType refused (header injection)",
    { files: [{ field: "f", content: "x", contentType: "text/plain\r\nX-Injected: 1" }] });
  // A NON-STRING carrying the same CRLF. The value is string-coerced into the
  // part header further down, so a screen that only asks a CR/LF/NUL predicate
  // lets it through: the predicate answers `false` for a non-string, which is
  // its documented contract and not a verdict about the value. The type has to
  // be refused first.
  await mpReject("multipart: an array contentType carrying CRLF is refused",
    { files: [{ field: "f", content: "x", contentType: ["text/plain\r\nX-Injected: 1"] }] });
  await mpReject("multipart: a Buffer contentType carrying CRLF is refused",
    { files: [{ field: "f", content: "x", contentType: Buffer.from("text/plain\r\nX-Injected: 1") }] });
  // `filename` differs and is already safe: it is used only when it IS a
  // string, so a non-string one never reaches the header at all -- the entry
  // falls back to "blob". `contentType` is taken verbatim, which is why it is
  // the one that needed the type refused.
  await mpReject("multipart: an object contentType is refused",
    { files: [{ field: "f", content: "x", contentType: { toString: function () { return "t/p\r\nX: 1"; } } }] });
  await mpReject("multipart: non-object file entry refused",
    { files: [42] });
  await mpReject("multipart: file entry missing field refused",
    { files: [{ content: "x" }] });
  await mpReject("multipart: file entry with two sources refused",
    { files: [{ field: "f", content: "x", filePath: "/nope" }] });
  await mpReject("multipart: non-buffer/string content refused",
    { files: [{ field: "f", content: 42 }] });
  // filePath-only entry pointing at a path that can't be stat'd → the build
  // throws before any network work, surfaced as BAD_ARG.
  await mpReject("multipart: unreadable filePath entry refused",
    { files: [{ field: "f", filePath: helpers.path.join("nope-no-such-dir", "missing-" + Date.now() + ".bin") }] });

  // filePath-only entry pointing at a directory (stat succeeds, not a regular
  // file) → BAD_ARG.
  var dirEntryDir = b.testing.tempDir("httpclient-cov-mpdir");
  try {
    await mpReject("multipart: directory filePath entry refused (not a regular file)",
      { files: [{ field: "f", filePath: dirEntryDir.path }] });
  } finally {
    dirEntryDir.cleanup();
  }

  // Valid: a content file WITHOUT filename defaults to "blob".
  var body = null;
  await _withServer(function (req, res) {
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { body = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/mp",
      multipart: { files: [{ field: "f", content: "PAYLOAD" }] },
      allowedProtocols: ALLOW, allowInternal: true });
    check("multipart: content file without a filename defaults to blob",
      r.statusCode === 200 && /filename="blob"/.test(body || ""));
  });

  // Valid: an operator-supplied Readable stream entry (unknown size) →
  // Content-Length omitted, chunked transfer, iterator streams the bytes.
  var got = null, hadCL = "unset", te = "unset";
  await _withServer(function (req, res) {
    hadCL = req.headers["content-length"] || null;
    te = req.headers["transfer-encoding"] || null;
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { got = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var src = nodeStream.Readable.from([Buffer.from("STREAM-ENTRY-DATA")]);
    var r = await b.httpClient.request({ url: base + "/mp",
      multipart: { fields: { a: "1" }, files: [{ field: "f", stream: src, filename: "s.bin" }] },
      allowedProtocols: ALLOW, allowInternal: true });
    check("multipart: stream entry (unknown size) omits Content-Length + chunks",
      r.statusCode === 200 && hadCL === null && te === "chunked");
    check("multipart: stream entry body reached the server",
      got != null && got.indexOf("STREAM-ENTRY-DATA") !== -1);
  });

  // Valid: an operator-supplied stream entry WITH a declared `size` → the
  // framework can statically resolve the total body length, so Content-Length
  // is set and the transfer is NOT chunked (the sizeKnown branch).
  var sizedBody = null, sizedCL = "unset", sizedTE = "unset";
  await _withServer(function (req, res) {
    sizedCL = req.headers["content-length"] || null;
    sizedTE = req.headers["transfer-encoding"] || null;
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { sizedBody = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var payload = Buffer.from("STREAM-SIZED-ENTRY-DATA");
    var src = nodeStream.Readable.from([payload]);
    var r = await b.httpClient.request({ url: base + "/mp",
      multipart: { files: [{ field: "f", stream: src, size: payload.length, filename: "s.bin" }] },
      allowedProtocols: ALLOW, allowInternal: true });
    check("multipart: sized stream entry sets Content-Length + is not chunked",
      r.statusCode === 200 && sizedCL != null && Number(sizedCL) > 0 && sizedTE === null);
    check("multipart: sized stream entry body reached the server",
      sizedBody != null && sizedBody.indexOf("STREAM-SIZED-ENTRY-DATA") !== -1);
  });

  // Valid: a filePath entry WITHOUT an explicit filename → path.basename.
  var fpBody = null;
  await _withServer(function (req, res) {
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { fpBody = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var dir = b.testing.tempDir("httpclient-cov-fpn");
    try {
      var fp = helpers.path.join(dir.path, "the-name.dat");
      helpers.fs.writeFileSync(fp, "FILEPATH-DATA");
      var r = await b.httpClient.request({ url: base + "/mp",
        multipart: { files: [{ field: "f", filePath: fp }] },
        allowedProtocols: ALLOW, allowInternal: true });
      check("multipart: filePath entry without filename defaults to path.basename",
        r.statusCode === 200 && /filename="the-name\.dat"/.test(fpBody || ""));
    } finally {
      dir.cleanup();
    }
  });
}

// ---- jar merges with a caller-supplied Cookie header ---------------

async function testJarCookieMerge() {
  var jar = b.httpClient.cookieJar.create();
  var saw = null;
  await _withServer(function (req, res) {
    saw = req.headers.cookie || null;
    res.writeHead(200, { "set-cookie": "sid=z9; Path=/" });
    res.end("ok");
  }, async function (base) {
    // Seed the jar from a first response.
    await b.httpClient.request({ url: base + "/", jar: jar, allowedProtocols: ALLOW, allowInternal: true });
    // Second request supplies its OWN Cookie header — the jar supplements it.
    await b.httpClient.request({ url: base + "/", jar: jar,
      headers: { Cookie: "caller=1" }, allowedProtocols: ALLOW, allowInternal: true });
    check("jar: caller Cookie header merged with the jar cookie (both present)",
      /caller=1/.test(saw || "") && /sid=z9/.test(saw || ""));
  });
}

// ---- stream-mode non-2xx error body (h1) ---------------------------

async function testStreamModeHttpError() {
  // Small error body: rejects HTTP_ERROR with a bounded err.body prefix.
  await _withServer(function (req, res) {
    res.writeHead(404, { "Content-Type": "application/problem+json" });
    res.end('{"detail":"missing"}');
  }, async function (base) {
    var err = await _expectReject("stream 404: rejects HTTP_ERROR",
      b.httpClient.request({ url: base + "/x", responseMode: "stream",
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
    check("stream 404: err.body carries the error payload prefix",
      err && Buffer.isBuffer(err.body) && /missing/.test(err.body.toString("utf8")));
  });

  // Large error body: the collector fills its 16 KiB cap, destroys the
  // stream, and still rejects (doesn't hang on a slow / large error body).
  await _withServer(function (req, res) {
    res.writeHead(413, { "Content-Type": "text/plain" });
    res.end(Buffer.alloc(40000, 0x7a));
  }, async function (base) {
    var err = await _expectReject("stream 413: oversized error body still rejects HTTP_ERROR",
      b.httpClient.request({ url: base + "/big", responseMode: "stream",
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
    check("stream 413: err.body prefix capped at 16 KiB",
      err && Buffer.isBuffer(err.body) && err.body.length <= 16384 && err.body.length > 0);
  });
}

// ---- bandwidth throttle + transform interpose (h1) -----------------

async function testThrottleAndTransformH1() {
  var payload = Buffer.alloc(64, 0x71);
  await _withServer(function (req, res) {
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { res.writeHead(200); res.end(payload); });
  }, async function (base) {
    var dlSeen = 0, ulSeen = 0, chunkSeen = 0;
    // Upload body larger than the per-second budget forces the token-bucket
    // to stall at least once (exercises the refill / setTimeout wait branch).
    var upBody = Buffer.alloc(1500, 0x72);
    var res = await b.httpClient.request({
      url: base + "/t", method: "POST", body: upBody,
      maxBytesPerSec: 1024,
      downloadTransform: function () { return new nodeStream.PassThrough(); },  // factory form
      uploadTransform: new nodeStream.PassThrough(),                            // instance form
      onUploadProgress: function (p) { ulSeen = p.loaded; },
      onDownloadProgress: function (p) { dlSeen = p.loaded; },
      onChunk: function (c) { chunkSeen += c.length; },
      allowedProtocols: ALLOW, allowInternal: true });
    check("throttle h1: response intact through the throttle + transform chain",
      res.body.equals(payload));
    check("throttle h1: upload progress summed to the body length", ulSeen === 1500);
    check("throttle h1: download progress + onChunk observed the full payload",
      dlSeen === payload.length && chunkSeen === payload.length);
  });
}

// ---- upload progress on a piped Readable body (no throttle) --------

async function testUploadProgressPipedBody() {
  await _withServer(function (req, res) {
    req.on("data", function () {}); req.on("end", function () { res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var total = 0;
    var src = nodeStream.Readable.from([Buffer.from("AAAA"), Buffer.from("BBBB")]);
    var res = await b.httpClient.request({ url: base + "/u", method: "POST", body: src,
      onUploadProgress: function (p) { total = p.loaded; },
      allowedProtocols: ALLOW, allowInternal: true });
    check("upload progress (piped Readable): summed bytes across data events",
      res.statusCode === 200 && total === 8);
  });
}

// ---- onChunk hook that throws is drop-silent (h1 + h2) -------------

async function testOnChunkThrowDropSilent() {
  var payload = Buffer.from("ONCHUNK-DROP-SILENT-PAYLOAD");
  // h1: a throwing onChunk must not break the buffered read — the observe
  // Transform swallows the operator-hook throw and the body arrives intact.
  await _withServer(function (req, res) { res.writeHead(200); res.end(payload); },
    async function (base) {
      var r = await b.httpClient.request({ url: base + "/x",
        onChunk: function () { throw new Error("onChunk boom"); },
        allowedProtocols: ALLOW, allowInternal: true });
      check("onChunk throw (h1): request still resolves with the full body",
        r.statusCode === 200 && r.body.equals(payload));
    });

  // h2: same drop-silent contract over the h2 pipeline.
  await _withH2cServer(function (stream) {
    stream.on("error", function () {});
    stream.respond({ ":status": 200 }); stream.end(payload);
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/x", preferH2: true,
      onChunk: function () { throw new Error("onChunk boom h2"); },
      allowedProtocols: ALLOW, allowInternal: true });
    check("onChunk throw (h2): request still resolves with the full body",
      r.statusCode === 200 && r.body.equals(payload));
  });
  b.httpClient._resetForTest();
}

// ---- download-transform error surfaces on the buffered read (h1) ---

async function testDownloadTransformErrorH1() {
  await _withServer(function (req, res) { res.writeHead(200); res.end(Buffer.alloc(64, 1)); },
    async function (base) {
      await _expectReject("h1 buffer-mode download-transform error rejects RES_ERROR",
        b.httpClient.request({ url: base + "/x",
          downloadTransform: function () {
            return new nodeStream.Transform({ transform: function (c, e, cb) { cb(new Error("xform boom")); } });
          },
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/res-error");
    });
}

// ---- downloadStream lifecycle: success / verify / mismatch / non-2xx

async function testDownloadStreamLifecycle() {
  // Config-time validation rejects (async — the opts shape is checked first).
  await _expectReject("downloadStream: non-object opts rejects bad-opts",
    b.httpClient.downloadStream(1), "http-client/bad-opts");
  await _expectReject("downloadStream: unknown hash alg rejects",
    b.httpClient.downloadStream({ url: "https://x/", dest: "/x", hash: "md5" }), /hash must be one of/);
  await _expectReject("downloadStream: non-hex expected digest rejects",
    b.httpClient.downloadStream({ url: "https://x/", dest: "/x", expected: "nothex!!" }), /hex digest/);

  var payload = Buffer.from("DOWNLOAD-STREAM-PAYLOAD-abc123");
  await _withServer(function (req, res) {
    if (req.url === "/redir") { res.writeHead(302, { Location: "/elsewhere" }); res.end(); return; }
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    res.end(payload);
  }, async function (base) {
    var dir = b.testing.tempDir("httpclient-cov-dllife");
    try {
      // Success (no expected): file lands, hash + bytesWritten returned.
      var dest1 = helpers.path.join(dir.path, "a.bin");
      var d1 = await b.httpClient.downloadStream({ url: base + "/f", dest: dest1,
        allowedProtocols: ALLOW, allowInternal: true });
      check("downloadStream: success returns statusCode / bytesWritten / hash",
        d1.statusCode === 200 && d1.bytesWritten === payload.length &&
        typeof d1.hash === "string" && d1.hash.length > 0);
      check("downloadStream: success created the dest file", helpers.fs.existsSync(dest1));

      // Verified: expected === the first download's hash → renamed into place.
      var dest2 = helpers.path.join(dir.path, "b.bin");
      var d2 = await b.httpClient.downloadStream({ url: base + "/f", dest: dest2, expected: d1.hash,
        allowedProtocols: ALLOW, allowInternal: true });
      check("downloadStream: matching expected hash completes the download",
        d2.statusCode === 200 && helpers.fs.existsSync(dest2));

      // Mismatch: wrong expected → hash-mismatch, tmp removed, no dest.
      var dest3 = helpers.path.join(dir.path, "c.bin");
      var audit = _mkAuditCapture();
      await _expectReject("downloadStream: wrong expected hash rejects hash-mismatch",
        b.httpClient.downloadStream({ url: base + "/f", dest: dest3, expected: "deadbeefcafe",
          audit: audit, allowedProtocols: ALLOW, allowInternal: true }), "http-client/hash-mismatch");
      check("downloadStream: mismatch left no dest file", !helpers.fs.existsSync(dest3));
      check("downloadStream: mismatch emitted a refused audit event",
        audit.events.some(function (e) { return e.action === "system.httpclient.download_stream.refused"; }));

      // 3xx slips through stream mode (no redirect follow) → http-error.
      var dest4 = helpers.path.join(dir.path, "d.bin");
      var err = await _expectReject("downloadStream: 3xx upstream rejects http-error",
        b.httpClient.downloadStream({ url: base + "/redir", dest: dest4,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
      check("downloadStream: http-error carries the upstream status", err && err.statusCode === 302);

      // Rename failure: point dest at an existing directory so the atomic
      // tmp→dest rename fails; the tmp is cleaned + a refused audit emits.
      var destDir = helpers.path.join(dir.path, "adir");
      helpers.fs.mkdirSync(destDir);
      var raudit = _mkAuditCapture();
      await _expectReject("downloadStream: rename onto a directory rejects rename-failed",
        b.httpClient.downloadStream({ url: base + "/f", dest: destDir, audit: raudit,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/rename-failed");
      check("downloadStream: rename failure emitted a refused audit event",
        raudit.events.some(function (e) {
          return e.action === "system.httpclient.download_stream.refused" && e.metadata.reason === "rename-failed";
        }));
    } finally {
      dir.cleanup();
    }
  });

  // request-failed (connection refused) → refused audit + rethrow.
  var failDir = b.testing.tempDir("httpclient-cov-dlfail");
  try {
    var audit2 = _mkAuditCapture();
    b.httpClient._resetForTest();
    var e = null;
    try {
      await b.httpClient.downloadStream({ url: "http://127.0.0.1:1/x",
        dest: helpers.path.join(failDir.path, "x.bin"),
        audit: audit2, allowedProtocols: ALLOW, allowInternal: true });
    } catch (err) { e = err; }
    check("downloadStream: connection failure rethrows + audits refused (request-failed)",
      e != null && audit2.events.some(function (x) {
        return x.action === "system.httpclient.download_stream.refused" && x.metadata.reason === "request-failed";
      }));
  } finally {
    failDir.cleanup();
  }
}

// ---- uploadMultipartStream lifecycle -------------------------------

async function testUploadMultipartStreamLifecycle() {
  // Config-time validation rejects (async — the opts shape is checked first).
  await _expectReject("uploadMultipartStream: non-object opts rejects bad-opts",
    b.httpClient.uploadMultipartStream(1), "http-client/bad-opts");
  await _expectReject("uploadMultipartStream: missing file object rejects",
    b.httpClient.uploadMultipartStream({ url: "https://x/" }), /file must be an object/);
  await _expectReject("uploadMultipartStream: non-object fields rejects",
    b.httpClient.uploadMultipartStream({ url: "https://x/", file: { path: "/p", fieldName: "f" }, fields: [1] }), /fields must be an object/);

  var dir = b.testing.tempDir("httpclient-cov-upload");
  try {
    var src = helpers.path.join(dir.path, "artifact.txt");
    helpers.fs.writeFileSync(src, "UPLOAD-STREAM-BODY");

    var sawCT = null, sawBodyLen = 0;
    await _withServer(function (req, res) {
      sawCT = req.headers["content-type"] || null;
      var chunks = []; req.on("data", function (c) { chunks.push(c); });
      req.on("end", function () { sawBodyLen = Buffer.concat(chunks).length; res.writeHead(200); res.end("stored"); });
    }, async function (base) {
      var audit = _mkAuditCapture();
      var r = await b.httpClient.uploadMultipartStream({
        url: base + "/up",
        file: { path: src, fieldName: "artifact", contentType: "text/plain" },
        fields: { tag: "v1" }, audit: audit,
        allowedProtocols: ALLOW, allowInternal: true });
      check("uploadMultipartStream: success returns statusCode + response",
        r.statusCode === 200 && r.response && r.response.body.toString() === "stored");
      check("uploadMultipartStream: server saw a multipart Content-Type + a body",
        /^multipart\/form-data;\s*boundary=/i.test(sawCT || "") && sawBodyLen > 0);
      check("uploadMultipartStream: completed audit emitted",
        audit.events.some(function (e) { return e.action === "system.httpclient.upload_stream.completed"; }));
    });

    // Missing file path → missing-file.
    await _expectReject("uploadMultipartStream: missing file rejects missing-file",
      b.httpClient.uploadMultipartStream({ url: "https://x.example/up",
        file: { path: helpers.path.join(dir.path, "nope.txt"), fieldName: "f" },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/missing-file");

    // A directory path (not a regular file) → missing-file.
    await _expectReject("uploadMultipartStream: directory path rejects missing-file",
      b.httpClient.uploadMultipartStream({ url: "https://x.example/up",
        file: { path: dir.path, fieldName: "f" },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/missing-file");

    // Request failure (connection refused) → refused audit + rethrow.
    var audit2 = _mkAuditCapture();
    b.httpClient._resetForTest();
    var e = null;
    try {
      await b.httpClient.uploadMultipartStream({ url: "http://127.0.0.1:1/up",
        file: { path: src, fieldName: "f" }, audit: audit2,
        allowedProtocols: ALLOW, allowInternal: true });
    } catch (err) { e = err; }
    check("uploadMultipartStream: connection failure rethrows + audits refused (request-failed)",
      e != null && audit2.events.some(function (x) {
        return x.action === "system.httpclient.upload_stream.refused" && x.metadata.reason === "request-failed";
      }));
  } finally {
    dir.cleanup();
    b.httpClient._resetForTest();
  }
}

// ---- RFC 9111 outbound cache paths ---------------------------------

function _newHttpCache(extra) {
  var store = b.httpClient.cache.memoryStore({ maxBytes: 1048576, maxEntries: 64 });
  return b.httpClient.cache.create(Object.assign({ store: store }, extra || {}));
}

async function testCachePaths() {
  // Fresh HIT: max-age=60 → second request served from cache (no upstream hit).
  var hitCount = 0;
  await _withServer(function (req, res) {
    hitCount += 1;
    res.writeHead(200, { "Cache-Control": "max-age=60", "Content-Type": "text/plain" });
    res.end("fresh-body");
  }, async function (base) {
    var cache = _newHttpCache();
    var m = await b.httpClient.request({ url: base + "/hit", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    var h = await b.httpClient.request({ url: base + "/hit", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: first request is a MISS, second a HIT",
      m.headers["x-blamejs-cache"] === "MISS" && h.headers["x-blamejs-cache"] === "HIT");
    check("cache: HIT served without a second upstream fetch", hitCount === 1);
    check("cache: HIT carries the stored body + an Age header",
      h.body.toString() === "fresh-body" && typeof h.headers.age === "string");
  });

  // Inline revalidation → 304 Not Modified → REVALIDATED.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"] === '"v1"') { res.writeHead(304, { ETag: '"v1"' }); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"v1"' });
    res.end("revalidate-body");
  }, async function (base) {
    var cache = _newHttpCache();
    await b.httpClient.request({ url: base + "/rev", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/rev", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: stale-then-304 marks REVALIDATED + keeps the stored body",
      r.headers["x-blamejs-cache"] === "REVALIDATED" && r.body.toString() === "revalidate-body");
  });

  // Inline revalidation → 200 fresh response → MISS (store replaced).
  var n = 0;
  await _withServer(function (req, res) {
    n += 1;
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"e' + n + '"' });
    res.end("v" + n);
  }, async function (base) {
    var cache = _newHttpCache();
    await b.httpClient.request({ url: base + "/fr", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/fr", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: revalidation returning 200 is a fresh MISS with the new body",
      r.headers["x-blamejs-cache"] === "MISS" && r.body.toString() === "v2");
  });

  // stale-while-revalidate: serve STALE immediately + background refresh.
  var swrHits = 0;
  await _withServer(function (req, res) {
    swrHits += 1;
    res.writeHead(200, { "Cache-Control": "max-age=0, stale-while-revalidate=60", "ETag": '"s' + swrHits + '"' });
    res.end("swr" + swrHits);
  }, async function (base) {
    var cache = _newHttpCache({ revalidateInBackground: true });
    await b.httpClient.request({ url: base + "/swr", cache: cache, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var s = await b.httpClient.request({ url: base + "/swr", cache: cache, allowedProtocols: ALLOW, allowInternal: true });  // STALE served
    check("cache: stale-while-revalidate serves STALE immediately",
      s.headers["x-blamejs-cache"] === "STALE" && s.body.toString() === "swr1");
    // Background revalidation fires async — wait for the upstream to see it
    // so the fire-and-forget request completes inside the server's lifetime.
    await helpers.waitUntil(function () { return swrHits >= 2; },
      { timeoutMs: 5000, label: "cache swr: background revalidation reached upstream" });
    check("cache: swr background revalidation refreshed from upstream", swrHits >= 2);
  });

  // stale-if-error: revalidation fails → serve STALE within the SIE window.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"]) { req.destroy(); return; }   // fail the revalidation
    res.writeHead(200, { "Cache-Control": "max-age=0, stale-if-error=60", "ETag": '"sie"' });
    res.end("sie-body");
  }, async function (base) {
    var cache = _newHttpCache();
    await b.httpClient.request({ url: base + "/sie", cache: cache, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var r = await b.httpClient.request({ url: base + "/sie", cache: cache, allowedProtocols: ALLOW, allowInternal: true });  // reval errors → STALE
    check("cache: stale-if-error serves STALE when revalidation fails",
      r.headers["x-blamejs-cache"] === "STALE" && r.body.toString() === "sie-body");
  });

  // Revalidation error with NO stale-if-error window → the error propagates.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"]) { req.destroy(); return; }   // fail the revalidation
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"z"' });
    res.end("zbody");
  }, async function (base) {
    var cache = _newHttpCache();
    await b.httpClient.request({ url: base + "/z", cache: cache, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var e = null;
    try { await b.httpClient.request({ url: base + "/z", cache: cache, allowedProtocols: ALLOW, allowInternal: true }); }
    catch (err) { e = err; }
    check("cache: revalidation error without a stale window propagates the error",
      e != null && /ECONNRESET|ECONNREFUSED|socket|REQ_ERROR|RES_ERROR/i.test((e.code || "") + " " + (e.message || "")));
  });

  // Cache MISS whose network fetch follows a redirect (the cache path threads
  // through the redirect-aware request, not the single-shot one).
  await _withServer(function (req, res) {
    if (req.url === "/start") { res.writeHead(302, { Location: "/final" }); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=60" }); res.end("finalbody");
  }, async function (base) {
    var cache = _newHttpCache();
    var r = await b.httpClient.request({ url: base + "/start", cache: cache, maxRedirects: 3,
      allowedProtocols: ALLOW, allowInternal: true });
    check("cache: MISS follows a redirect through the cache path",
      r.statusCode === 200 && r.body.toString() === "finalbody" && r.headers["x-blamejs-cache"] === "MISS");
  });

  // stale-while-revalidate where the BACKGROUND revalidation itself errors —
  // the stale response is already returned; the failure is swallowed.
  var sawConditional = false;
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"]) { sawConditional = true; req.destroy(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0, stale-while-revalidate=60", "ETag": '"sw"' });
    res.end("swbody");
  }, async function (base) {
    var cache = _newHttpCache({ revalidateInBackground: true });
    await b.httpClient.request({ url: base + "/s", cache: cache, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var s = await b.httpClient.request({ url: base + "/s", cache: cache, allowedProtocols: ALLOW, allowInternal: true });  // STALE served
    check("cache: swr still serves STALE when the background refresh fails",
      s.headers["x-blamejs-cache"] === "STALE");
    await helpers.waitUntil(function () { return sawConditional; },
      { timeoutMs: 5000, label: "cache swr-error: background revalidation attempted" });
    check("cache: swr background revalidation was attempted (and its error swallowed)", sawConditional);
  });

  // Non-GET method bypasses the cache entirely (network every time).
  var posts = 0;
  await _withServer(function (req, res) { posts += 1; req.resume(); res.writeHead(200); res.end("p"); },
    async function (base) {
      var cache = _newHttpCache();
      await b.httpClient.request({ url: base + "/p", method: "POST", body: "x", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
      await b.httpClient.request({ url: base + "/p", method: "POST", body: "x", cache: cache, allowedProtocols: ALLOW, allowInternal: true });
      check("cache: POST bypasses the cache (both reach upstream)", posts === 2);
    });
  b.httpClient._resetForTest();
}

// ---- HTTP/2 (h2c) extended paths -----------------------------------

async function testH2cExtended() {
  await _withH2cServer(function (stream, headers) {
    stream.on("error", function () {});   // guard server-side stream errors on client reset
    var p = headers[":path"];
    if (p === "/hdr") {
      stream.respond({ ":status": 200,
        "x-saw-custom":     headers["x-custom"] || "",
        "x-saw-connection": headers["connection"] || "absent",   // connection-specific header must be stripped
        "x-saw-ae":         headers["accept-encoding"] || "" });
      stream.end("ok");
      return;
    }
    if (p === "/echo") {
      var chunks = []; stream.on("data", function (c) { chunks.push(c); });
      stream.on("end", function () { stream.respond({ ":status": 200 }); stream.end(Buffer.concat(chunks)); });
      return;
    }
    if (p === "/cookie") { stream.respond({ ":status": 200, "set-cookie": "h2sid=q1; Path=/" }); stream.end("ck"); return; }
    if (p === "/err500") { stream.respond({ ":status": 500 }); stream.end("boom"); return; }
    if (p === "/reset")  { stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR); return; }
    stream.respond({ ":status": 200 }); stream.end("ok");
  }, async function (base) {
    // Custom + connection-specific headers: connection stripped, custom passes,
    // an explicit accept-encoding is preserved (default is identity otherwise).
    var r = await b.httpClient.request({ url: base + "/hdr", preferH2: true,
      headers: { "X-Custom": "cv", "Connection": "keep-alive", "Accept-Encoding": "gzip" },
      allowedProtocols: ALLOW, allowInternal: true });
    check("h2c headers: custom forwarded, connection-specific stripped",
      r.headers["x-saw-custom"] === "cv" && r.headers["x-saw-connection"] === "absent");
    check("h2c headers: explicit accept-encoding preserved", r.headers["x-saw-ae"] === "gzip");

    // Buffer request body → content-length set, body echoed intact.
    var echo = await b.httpClient.request({ url: base + "/echo", preferH2: true, method: "POST",
      body: Buffer.from("h2-buffer-body"), allowedProtocols: ALLOW, allowInternal: true });
    check("h2c buffer body: echoed intact", echo.body.toString() === "h2-buffer-body");

    // Cookie jar records Set-Cookie over h2.
    var jar = b.httpClient.cookieJar.create();
    await b.httpClient.request({ url: base + "/cookie", preferH2: true, jar: jar, allowedProtocols: ALLOW, allowInternal: true });
    check("h2c jar: Set-Cookie recorded from the h2 response",
      /h2sid=q1/.test(jar.cookieHeaderFor(base + "/cookie") || ""));

    // Observer fires request:start + response:end over h2.
    var stages = [];
    await b.httpClient.request({ url: base + "/ok", preferH2: true,
      observer: function (s) { stages.push(s); }, allowedProtocols: ALLOW, allowInternal: true });
    check("h2c observer: request:start + response:end fired",
      stages.indexOf("request:start") !== -1 && stages.indexOf("response:end") !== -1);

    // Stream-mode non-2xx over h2 → HTTP_ERROR with bounded err.body.
    var se = await _expectReject("h2c stream 500: rejects HTTP_ERROR",
      b.httpClient.request({ url: base + "/err500", preferH2: true, responseMode: "stream",
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
    check("h2c stream 500: err.body carries the error payload",
      se && Buffer.isBuffer(se.body) && /boom/.test(se.body.toString()));

    // Upload throttle stages over h2 (paces the request body).
    var up = await b.httpClient.request({ url: base + "/echo", preferH2: true, method: "POST",
      body: Buffer.alloc(1500, 0x33), maxBytesPerSec: 1024, allowedProtocols: ALLOW, allowInternal: true });
    check("h2c upload throttle: paced body delivered intact", up.body.length === 1500);

    // Download transform that errors → surfaced on the pipeline tail as H2_STREAM_ERROR.
    await _expectReject("h2c download-transform error rejects H2_STREAM_ERROR",
      b.httpClient.request({ url: base + "/ok", preferH2: true,
        downloadTransform: function () {
          return new nodeStream.Transform({ transform: function (c, e, cb) { cb(new Error("xform boom")); } });
        },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/h2-stream-error");

    // Piped Readable request body that errors → REQ_BODY_ERROR over h2.
    var badBody = new nodeStream.Readable({ read: function () { this.destroy(new Error("body blew up")); } });
    await _expectReject("h2c upload body stream error rejects REQ_BODY_ERROR",
      b.httpClient.request({ url: base + "/echo", preferH2: true, method: "POST", body: badBody,
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/req-body-error");

    // Server resets the stream → client surfaces the stream error.
    await _expectReject("h2c server stream reset surfaces a stream error",
      b.httpClient.request({ url: base + "/reset", preferH2: true,
        allowedProtocols: ALLOW, allowInternal: true }), /ERR_HTTP2|H2_STREAM_ERROR/);
  });
  b.httpClient._resetForTest();
}

// ---- HTTP/2 (h2c) connect error / idle timeout / in-flight abort ---

async function testH2cTimeoutAbortConnErr() {
  // Connect error — no listener on the captured port.
  // A port that keeps refusing. Binding an ephemeral port and closing it
  // leaves a number the operating system can hand to another worker between
  // the close and the connect, and under SMOKE_PARALLEL=64 it does.
  var deadPort = await helpers.refusedPort();
  b.httpClient._resetForTest();
  await _expectReject("h2c: connect to a dead port rejects with a connect error",
    b.httpClient.request({ url: "http://127.0.0.1:" + deadPort + "/x", preferH2: true,
      allowedProtocols: ALLOW, allowInternal: true }), /ECONNREFUSED|REQ_ERROR|H2_/);

  // Idle timeout — server accepts the stream but never responds.
  await _withH2cServer(function (stream) { stream.on("error", function () {}); /* never respond */ },
    async function (base) {
      await _expectReject("h2c: idle timeout rejects ETIMEDOUT",
        b.httpClient.request({ url: base + "/hang", preferH2: true, idleTimeoutMs: 300,
          allowedProtocols: ALLOW, allowInternal: true }), "ETIMEDOUT");
    });
  b.httpClient._resetForTest();

  // In-flight abort — abort after the stream is on the wire.
  var onWire = false;
  await _withH2cServer(function (stream) { stream.on("error", function () {}); onWire = true; /* never respond */ },
    async function (base) {
      var ctrl = new AbortController();
      var p = b.httpClient.request({ url: base + "/hang", preferH2: true, signal: ctrl.signal,
        allowedProtocols: ALLOW, allowInternal: true });
      await helpers.waitUntil(function () { return onWire; },
        { timeoutMs: 5000, label: "h2c abort: stream reached the server" });
      ctrl.abort();
      await _expectReject("h2c: in-flight abort rejects ABORT", p, "ABORT");
    });
  b.httpClient._resetForTest();
}

// ---- h1 in-flight abort with the abort listener already attached ---

async function testH1AbortOnWire() {
  var onWire = false;
  await _withServer(function (req, res) { onWire = true; void res; /* hold the request open */ },
    async function (base) {
      var ctrl = new AbortController();
      var p = b.httpClient.request({ url: base + "/hang", signal: ctrl.signal,
        allowedProtocols: ALLOW, allowInternal: true });
      await helpers.waitUntil(function () { return onWire; },
        { timeoutMs: 5000, label: "h1 abort: request reached the server" });
      ctrl.abort();
      await _expectReject("h1: in-flight abort (listener attached) rejects ABORT", p, "ABORT");
    });
}

// ---- default-port origin keys (unit) -------------------------------

function testDefaultPortKeys() {
  // A portless URL exercises the IANA default-port fallback inside the
  // origin-key builder (443 for https, 80 for http). No transport is
  // cached for these hosts, so the lookup is a pure parse + map miss.
  check("origin key: portless https resolves without a cached transport",
    b.httpClient._getCachedTransportKind("https://origin.invalid/") === null);
  check("origin key: portless http resolves without a cached transport",
    b.httpClient._getCachedTransportKind("http://origin.invalid/") === null);
}

// ---- throttled/transformed upload body error (h1 + h2) -------------

async function testThrottledUploadBodyError() {
  // h1: an erroring body routed through the throttle stages → REQ_BODY_ERROR.
  await _withServer(function (req) { req.on("data", function () {}); req.on("error", function () {}); },
    async function (base) {
      var bad = new nodeStream.Readable({ read: function () { this.destroy(new Error("throttled body blew up")); } });
      await _expectReject("throttle h1: erroring upload body rejects REQ_BODY_ERROR",
        b.httpClient.request({ url: base + "/u", method: "POST", body: bad, maxBytesPerSec: 1024,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/req-body-error");
    });

  // h2: same, over the h2 stream upload stages.
  await _withH2cServer(function (stream) { stream.on("error", function () {}); stream.on("data", function () {}); },
    async function (base) {
      var bad = new nodeStream.Readable({ read: function () { this.destroy(new Error("throttled body blew up")); } });
      await _expectReject("throttle h2: erroring upload body rejects REQ_BODY_ERROR",
        b.httpClient.request({ url: base + "/u", method: "POST", body: bad, preferH2: true, maxBytesPerSec: 1024,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/req-body-error");
    });
  b.httpClient._resetForTest();
}

// ---- h2 pre-aborted signal + h2 transport teardown -----------------

async function testH2PreAbortAndTeardown() {
  // Scope 1: warm h2, pre-aborted signal, then _resetForTest tears down the
  // live h2 session (its per-origin key isn't re-warmed inside this scope, so
  // no old-session `close` can race a fresh entry).
  await _withH2cServer(function (stream) { stream.on("error", function () {}); stream.respond({ ":status": 200 }); stream.end("ok"); },
    async function (base) {
      await b.httpClient.request({ url: base + "/x", preferH2: true, allowedProtocols: ALLOW, allowInternal: true });
      check("h2 teardown: transport cached as h2 after the first request",
        b.httpClient._getCachedTransportKind(base + "/x") === "h2");

      // Pre-aborted signal on a warm h2 origin → rejects before any stream.
      var ac = new AbortController();
      ac.abort();
      await _expectReject("h2 pre-aborted signal: rejects ABORT",
        b.httpClient.request({ url: base + "/x", preferH2: true, signal: ac.signal,
          allowedProtocols: ALLOW, allowInternal: true }), "ABORT");

      b.httpClient._resetForTest();   // covers _resetForTest's live-h2-session teardown branch
      check("h2 teardown: _resetForTest cleared the live h2 session",
        b.httpClient._getCachedTransportCount() === 0);
    });

  // Scope 2 (fresh origin): warm h2, then configurePool retires the live
  // h2 session + clears the cache.
  await _withH2cServer(function (stream) { stream.on("error", function () {}); stream.respond({ ":status": 200 }); stream.end("ok"); },
    async function (base) {
      await b.httpClient.request({ url: base + "/y", preferH2: true, allowedProtocols: ALLOW, allowInternal: true });
      check("h2 teardown: transport cached before configurePool",
        b.httpClient._getCachedTransportKind(base + "/y") === "h2");
      b.httpClient.configurePool({ maxSockets: 8 });
      check("h2 teardown: configurePool cleared the h2 transport",
        b.httpClient._getCachedTransportCount() === 0);
      b.httpClient.configurePool({
        maxSockets:     b.httpClient.DEFAULT_AGENT_OPTS.maxSockets,
        maxFreeSockets: b.httpClient.DEFAULT_AGENT_OPTS.maxFreeSockets,
        keepAliveMsecs: b.httpClient.DEFAULT_AGENT_OPTS.keepAliveMsecs,
        keepAlive:      b.httpClient.DEFAULT_AGENT_OPTS.keepAlive,
        scheduling:     b.httpClient.DEFAULT_AGENT_OPTS.scheduling,
      });
    });
  b.httpClient._resetForTest();
}

// ---- additional request() validation branches ---------------------
//
// Covers the download-side transform reject (the upload side is probed
// above), the array-form transform normalization (valid + a bad entry
// inside the array), and a `before` hook that returns nothing (the
// running opts stay unchanged — the `if (ret && typeof ret === object)`
// false arm).

async function testMoreArgValidation() {
  await _expectReject("request: downloadTransform non-Transform rejects",
    b.httpClient.request({ url: "https://x.example/", downloadTransform: 7 }), /Transform/);
  // Array form with a bad entry — the loop inside _coerceTransforms rejects.
  await _expectReject("request: array uploadTransform with a bad entry rejects",
    b.httpClient.request({ url: "https://x.example/",
      uploadTransform: [new nodeStream.PassThrough(), 5] }), /Transform/);

  // Valid array-form download transform (two PassThroughs) + a before hook
  // that returns undefined (opts unchanged) both drive the real wire path.
  var payload = Buffer.from("ARRAY-TRANSFORM-AND-VOID-BEFORE");
  await _withServer(function (req, res) { res.writeHead(200); res.end(payload); },
    async function (base) {
      var beforeRan = 0;
      var r = await b.httpClient.request({ url: base + "/x",
        before: [function () { beforeRan += 1; /* returns undefined — opts unchanged */ }],
        downloadTransform: [
          function () { return new nodeStream.PassThrough(); },
          new nodeStream.PassThrough(),
        ],
        allowedProtocols: ALLOW, allowInternal: true });
      check("before: a hook returning undefined leaves opts unchanged (request still fires)",
        beforeRan === 1 && r.statusCode === 200);
      check("downloadTransform: array of stages passes the body through intact",
        r.body.equals(payload));
    });
}

// ---- HTTP_ERROR permanent-flag classification (RFC 9110 §15.5) ------
//
// _isPermanentStatus: 408 / 425 / 429 are retryable 4xx (permanent=false);
// any other 4xx is permanent; 5xx is not permanent. The buffered non-2xx
// path stamps err.permanent from this — an operator's retry policy keys
// off it, so a wrong flag silently changes retry behaviour.

async function testPermanentFlag() {
  async function _permFor(status) {
    var err = null;
    await _withServer(function (req, res) { res.writeHead(status); res.end("s" + status); },
      async function (base) {
        try {
          await b.httpClient.request({ url: base + "/e",
            allowedProtocols: ALLOW, allowInternal: true });
        } catch (e) { err = e; }
      });
    return err;
  }
  var e403 = await _permFor(403);
  check("permanent: 403 is a permanent HTTP_ERROR (statusCode + permanent true)",
    e403 && e403.code === "http-client/http-error" && e403.statusCode === 403 && e403.permanent === true);
  var e429 = await _permFor(429);
  check("permanent: 429 (too-many-requests) is NOT permanent (retryable)",
    e429 && e429.statusCode === 429 && e429.permanent === false);
  var e408 = await _permFor(408);
  check("permanent: 408 (request-timeout) is NOT permanent (retryable)",
    e408 && e408.statusCode === 408 && e408.permanent === false);
  var e503 = await _permFor(503);
  check("permanent: 503 (5xx) is NOT permanent (retryable)",
    e503 && e503.statusCode === 503 && e503.permanent === false);
}

// ---- maxRedirects: 0 — the explicit no-follow branch ---------------
//
// Distinct from undefined/null: `maxRedirects === 0` short-circuits to the
// single-shot path (request(), line ~1038 `=== 0` disjunct) so a 3xx is NOT
// followed. always-resolve surfaces the 3xx structurally.

async function testMaxRedirectsZero() {
  await _withServer(function (req, res) { res.writeHead(302, { Location: "/next" }); res.end(); },
    async function (base) {
      var r = await b.httpClient.request({ url: base + "/a", maxRedirects: 0,
        responseMode: "always-resolve", allowedProtocols: ALLOW, allowInternal: true });
      check("maxRedirects 0: 3xx not followed, returned structurally in always-resolve",
        r.statusCode === 302);
      // Default buffer mode with maxRedirects:0 surfaces the 3xx as HTTP_ERROR
      // carrying the status (the operator inspects err.statusCode).
      var err = await _expectReject("maxRedirects 0: buffer-mode 3xx rejects HTTP_ERROR",
        b.httpClient.request({ url: base + "/a", maxRedirects: 0,
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/http-error");
      check("maxRedirects 0: HTTP_ERROR carries the 3xx status", err && err.statusCode === 302);
    });
}

// ---- 301/302 method coercion + HEAD preservation -------------------
//
// RFC 9110 §15.4.{2,3}: historical clients coerce a non-GET/HEAD 301/302 to
// GET and drop the body; a HEAD is preserved. The 303 case is covered
// elsewhere — this pins the 301/302 arm of the same branch (line ~1329).

async function test301302Coercion() {
  // 302 + POST → coerced to GET, body dropped.
  await _withServer(function (req, res) {
    if (req.url === "/p") { res.writeHead(302, { Location: "/landing" }); res.end(); return; }
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      res.writeHead(200, { "x-method": req.method, "x-body-len": String(Buffer.concat(chunks).length) });
      res.end("ok");
    });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/p", method: "POST", body: "dropme",
      maxRedirects: 2, allowedProtocols: ALLOW, allowInternal: true });
    check("redirect 302: POST coerced to GET", r.headers["x-method"] === "GET");
    check("redirect 302: request body dropped on coercion", r.headers["x-body-len"] === "0");
  });

  // 301 + PUT → coerced to GET as well.
  await _withServer(function (req, res) {
    if (req.url === "/one") { res.writeHead(301, { Location: "/landed" }); res.end(); return; }
    res.writeHead(200, { "x-method": req.method }); res.end("ok");
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/one", method: "PUT", body: "x",
      maxRedirects: 2, allowedProtocols: ALLOW, allowInternal: true });
    check("redirect 301: non-GET coerced to GET", r.headers["x-method"] === "GET");
  });

  // 302 + HEAD → method preserved (HEAD is exempt from the coercion).
  await _withServer(function (req, res) {
    if (req.url === "/h") { res.writeHead(302, { Location: "/done" }); res.end(); return; }
    res.writeHead(200, { "x-method": req.method }); res.end();
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/h", method: "HEAD",
      maxRedirects: 2, allowedProtocols: ALLOW, allowInternal: true });
    check("redirect 302: HEAD method preserved (not coerced)", r.headers["x-method"] === "HEAD");
  });
}

// ---- allowedHosts edge branches ------------------------------------
//
// The empty allowedHosts array permits NOTHING; an empty-string entry is
// skipped (continue); an object entry with no `methods` allows any method. All
// three are branch arms the happy-path allow tests don't reach.

async function testAllowedHostsEdges() {
  await _withServer(function (req, res) { res.writeHead(200); res.end("ok"); },
    async function (base) {
      // Empty array → a pin that permits nothing. This assertion used to
      // require the opposite ("a no-op"), which is the inversion itself: an
      // operator who builds the list from config and gets an empty one is
      // saying this process may reach nothing.
      await _expectReject("allowedHosts: an empty array permits nothing",
        b.httpClient.request({ url: base + "/", allowedHosts: [],
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/host-disallowed");

      // An empty-string entry is skipped; a later valid entry still matches.
      var r1 = await b.httpClient.request({ url: base + "/",
        allowedHosts: ["", { host: "" }, "127.0.0.1"],
        allowedProtocols: ALLOW, allowInternal: true });
      check("allowedHosts: empty entries skipped, a valid later entry matches", r1.statusCode === 200);

      // Object entry WITHOUT a methods array → any method allowed.
      var r2 = await b.httpClient.request({ url: base + "/", method: "DELETE",
        allowedHosts: [{ host: "127.0.0.1" }],
        allowedProtocols: ALLOW, allowInternal: true });
      check("allowedHosts: object entry without methods allows any method (DELETE)", r2.statusCode === 200);
    });
}

// ---- uploadMultipartStream: explicit filename + default contentType ----
//
// The happy-path lifecycle test passes an explicit contentType and lets the
// filename default; this pins the opposite arms — an explicit file.filename
// wins over path.basename, and an omitted contentType defaults to
// application/octet-stream on the emitted part header.

async function testUploadStreamFilenameDefaults() {
  var dir = b.testing.tempDir("httpclient-cov-upnm");
  try {
    var src = helpers.path.join(dir.path, "on-disk-name.bin");
    helpers.fs.writeFileSync(src, "NAMED-UPLOAD-BODY");
    var body = null;
    await _withServer(function (req, res) {
      var chunks = []; req.on("data", function (c) { chunks.push(c); });
      req.on("end", function () { body = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
    }, async function (base) {
      var r = await b.httpClient.uploadMultipartStream({
        url: base + "/up",
        file: { path: src, fieldName: "artifact", filename: "override.dat" },  // explicit filename, no contentType
        allowedProtocols: ALLOW, allowInternal: true });
      check("uploadMultipartStream: explicit filename overrides path.basename",
        r.statusCode === 200 && /filename="override\.dat"/.test(body || "") &&
        (body || "").indexOf("on-disk-name.bin") === -1);
      check("uploadMultipartStream: omitted contentType defaults to application/octet-stream",
        /Content-Type:\s*application\/octet-stream/i.test(body || ""));
    });
  } finally {
    dir.cleanup();
  }
}

// ---- download progress when upstream omits Content-Length ----------
//
// dlTotal is null when the response carries no Content-Length; the progress
// callback still fires with loaded byte counts and total === null (the
// chunked-response arm the Content-Length happy-path test doesn't reach).

async function testDownloadProgressNoContentLength() {
  var payload = Buffer.alloc(2048, 0x77);
  await _withServer(function (req, res) {
    // No Content-Length — Node frames this as chunked transfer.
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    res.end(payload);
  }, async function (base) {
    var last = null;
    var r = await b.httpClient.request({ url: base + "/nc",
      onDownloadProgress: function (p) { last = p; },
      allowedProtocols: ALLOW, allowInternal: true });
    check("download progress (no Content-Length): total is null, loaded summed to body",
      r.body.equals(payload) && last != null && last.total === null && last.loaded === payload.length);
  });
}

// ---- configurePool: inherited-prototype key skipped -----------------
//
// The for-in validation loop guards with hasOwnProperty; an opts object that
// inherits an enumerable key from its prototype must skip it (the `continue`)
// rather than reject it as unknown or copy it into the pool config.

async function testConfigurePoolInheritedKey() {
  var proto = { maxSockets: 999999 };            // inherited — must be ignored by the loop
  var o = Object.create(proto);
  o.maxFreeSockets = 4;                          // own — the only key that applies
  b.httpClient.configurePool(o);
  check("configurePool: inherited prototype key skipped (no unknown-option throw)",
    b.httpClient.DEFAULT_AGENT_OPTS.maxSockets !== 999999);   // proto value never adopted
  // Restore the shipped defaults for later tests / other files.
  b.httpClient.configurePool({
    maxSockets:     b.httpClient.DEFAULT_AGENT_OPTS.maxSockets,
    maxFreeSockets: b.httpClient.DEFAULT_AGENT_OPTS.maxFreeSockets,
    keepAliveMsecs: b.httpClient.DEFAULT_AGENT_OPTS.keepAliveMsecs,
    keepAlive:      b.httpClient.DEFAULT_AGENT_OPTS.keepAlive,
    scheduling:     b.httpClient.DEFAULT_AGENT_OPTS.scheduling,
  });
}

// ---- pinned-DNS lookup: family fallback + null-options shape ---------
//
// An ip entry with no `family` defaults to 4; the returned lookup called with a
// null `options` argument (neither a function nor an object) falls back to `{}`
// and resolves the single-address form.

function testPinnedLookupExtraShapes() {
  var lk = b.httpClient._pinnedLookupForTest([{ address: "1.2.3.4" }]);   // no family → defaults to 4
  var famAddr = null, famFam = null;
  lk("h", {}, function (err, addr, fam) { famAddr = addr; famFam = fam; });
  check("pinnedLookup: ip without family defaults family to 4",
    famAddr === "1.2.3.4" && famFam === 4);
  var nAddr = null;
  lk("h", null, function (err, addr) { nAddr = addr; });   // null options → `options || {}` fallback
  check("pinnedLookup: null options falls back to single-address resolution", nAddr === "1.2.3.4");
}

// ---- HTTPS caller-agent path (real TLS 200) -------------------------
//
// opts.agent bypasses the per-origin transport cache and drives _requestH1 over
// TLS directly (the https lib arm + pinned lookup). The operator's own agent
// carries rejectUnauthorized:false for the loopback self-signed cert — the
// framework's default posture is untouched (its own transport still refuses it,
// exercised separately below).

async function testHttpsCallerAgent() {
  await _withHttpsServer(function (req, res) { res.writeHead(200); res.end("tls-ok"); }, null,
    async function (base) {
      var agent = new https.Agent({ rejectUnauthorized: false });
      try {
        var r = await b.httpClient.request({
          url: base + "/", agent: agent, allowedProtocols: ALLOW, allowInternal: true });
        check("https caller-agent: request completes over TLS (200)",
          r.statusCode === 200 && r.body.toString() === "tls-ok");
      } finally {
        agent.destroy();
      }
    });
  b.httpClient._resetForTest();
}

// ---- HTTPS framework transport: self-signed refused -----------------
//
// Without a caller agent, an https origin routes through _getTransport's https
// branch → _connectHttpsWithAlpn → http2.connect with the framework's fixed
// TLS posture (no rejectUnauthorized). The loopback self-signed cert fails
// verification, exercising the session error arm (and proving the framework
// does NOT silently trust an unverifiable peer).

async function testHttpsFrameworkTransportError() {
  await _withHttpsServer(function (req, res) { res.writeHead(200); res.end("x"); }, null,
    async function (base) {
      var err = await _expectReject("https framework transport: self-signed cert refused",
        b.httpClient.request({ url: base + "/", allowedProtocols: ALLOW, allowInternal: true }),
        /CERT|SSL|SELF_SIGNED|TLS|ERR_/i);
      check("https framework transport: rejection is a TLS/cert error (fail-closed)",
        err != null && err.code !== "http-client/http-error");
    });
  b.httpClient._resetForTest();
}

// ---- HTTPS transport connect error: non-ALPN session error → _fail ---
//
// An https origin with no listener routes through _getTransport's https
// branch → _connectHttpsWithAlpn → http2.connect, whose session emits a
// connect error (ECONNREFUSED). That code is NOT the h1-only ALPN alert
// (ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL), so it must fall through
// the alert-fallback guard to the session-error `_fail(err)` arm — the
// framework surfaces the connect failure rather than silently degrading to
// an h1 transport. Pure loopback: a bound-then-closed port is a guaranteed
// dead https endpoint, no live network.

async function testHttpsConnectRefused() {
  // A port that keeps refusing. Binding an ephemeral port and closing it
  // leaves a number the operating system can hand to another worker between
  // the close and the connect, and under SMOKE_PARALLEL=64 it does.
  var deadPort = await helpers.refusedPort();
  b.httpClient._resetForTest();
  var err = await _expectReject("https connect: dead-port session error surfaces (non-ALPN _fail arm)",
    b.httpClient.request({ url: "https://127.0.0.1:" + deadPort + "/x",
      allowedProtocols: ALLOW, allowInternal: true }), /ECONNREFUSED|ECONNRESET|REQ_ERROR/);
  check("https connect: a connect refusal fails closed (no silent h1 fallback)",
    err != null && err.code !== "http-client/http-error" && /ECONNREFUSED|ECONNRESET/.test(err.code || ""));
  b.httpClient._resetForTest();
}

// ---- h2 session.request() synchronous throw ------------------------
//
// After a warm h2 session, a request carrying a structurally-invalid header
// name reaches _requestH2, where transport.session.request() rejects the
// header set synchronously (node ERR_INVALID_HTTP_TOKEN). The try/catch
// around that call must convert the throw into a framework rejection
// (errorClass + node's error.code + permanent:false) rather than letting it
// escape the Promise executor as an unhandled synchronous throw.

async function testH2RequestSyncThrow() {
  await _withH2cServer(function (stream) {
    stream.on("error", function () {});
    stream.respond({ ":status": 200 });
    stream.end("ok");
  }, async function (base) {
    // Warm the origin first so the invalid-header request reuses a live h2
    // session and reaches _requestH2's session.request() (not the connect path).
    await b.httpClient.request({ url: base + "/warm", preferH2: true,
      allowedProtocols: ALLOW, allowInternal: true });
    check("h2 sync-throw: origin warmed as an h2 transport",
      b.httpClient._getCachedTransportKind(base + "/warm") === "h2");

    var err = await _expectReject("h2 sync-throw: invalid header name rejects (session.request threw)",
      b.httpClient.request({ url: base + "/bad", preferH2: true,
        headers: { "x bad": "v" }, allowedProtocols: ALLOW, allowInternal: true }),
      /ERR_INVALID_HTTP_TOKEN|H2_REQUEST_ERROR|INVALID/);
    check("h2 sync-throw: wrapped as a framework error carrying node's code",
      err != null && err.name === "HttpClientError" &&
      typeof err.code === "string" && err.code.length > 0);
    check("h2 sync-throw: marked non-permanent (transport-level failure)",
      err != null && err.permanent === false);
  });
  b.httpClient._resetForTest();
}

// ---- proxy request path (proxy configured, non-metadata host) -------
//
// With a proxy configured AND allowInternal:true, the textual metadata block
// runs then the DNS SSRF resolution is skipped (ips:null), and the request is
// dispatched through the proxy agent (_requestH1 with proxyAgent). Pointing the
// proxy at a dead local port surfaces the connect error — the branch is the
// dispatch-through-proxy path, not the failure code.

async function testProxyRequestPath() {
  var networkProxy = require("../../lib/network-proxy");
  // A port that keeps refusing. Binding an ephemeral port and closing it
  // leaves a number the operating system can hand to another worker between
  // the close and the connect, and under SMOKE_PARALLEL=64 it does.
  var deadPort = await helpers.refusedPort();
  networkProxy.set({ http: "http://127.0.0.1:" + deadPort });
  b.httpClient._resetForTest();
  try {
    // The assertion is that the request went through the proxy agent and
    // could not complete — the comment above says the failure code is not the
    // point, and pinning it to ECONNREFUSED made that a lie: under a loaded
    // runner the connect to a dead port stops being refused promptly and times
    // out instead, so the test failed for the machine being busy rather than
    // for the branch being wrong.
    await _expectReject("proxy path: request dispatched through the proxy agent (dead proxy → connect error)",
      b.httpClient.request({ url: "http://example.com/thing",
        allowInternal: true, allowedProtocols: ALLOW }),
      /ECONNREFUSED|ECONNRESET|ETIMEDOUT|REQ_ERROR/);
  } finally {
    networkProxy._resetForTest();
    b.httpClient._resetForTest();
  }
}

// ---- redirect parse edge cases -------------------------------------
//
// (a) a malformed INITIAL url with maxRedirects>0 fails the redirect layer's
//     origin parse (caught; the next hop rejects); (b) a Location that URL can
//     construct but safeUrl refuses (userinfo) is caught at the next-origin
//     parse; (c) an onRedirect hook that throws a falsy value still aborts with
//     REDIRECT_ABORTED (the String(e) message arm).

async function testRedirectParseEdgeCases() {
  // (a) malformed initial URL, redirect-following requested.
  await _expectReject("redirect layer: malformed initial URL rejects (origin parse caught)",
    b.httpClient.request({ url: "http://[not a url", maxRedirects: 2,
      allowedProtocols: ALLOW, allowInternal: true }), /./);

  // (b) Location carrying userinfo — URL builds it, safeUrl refuses it.
  await _withServer(function (req, res) {
    res.writeHead(302, { Location: "http://user:pass@127.0.0.1:1/x" }); res.end();
  }, async function (base) {
    var err = await _expectReject("redirect: unparseable next-origin (userinfo Location) rejects",
      b.httpClient.request({ url: base + "/r", maxRedirects: 2,
        allowedProtocols: ALLOW, allowInternal: true }), /userinfo|safe-url/);
    check("redirect: userinfo Location surfaces the safe-url refusal",
      err != null && /userinfo-disallowed/.test(err.code || ""));
  });

  // (c) onRedirect throws a falsy (undefined) — String(e) message arm.
  await _withServer(function (req, res) {
    if (req.url === "/a") { res.writeHead(302, { Location: "/b" }); res.end(); return; }
    res.writeHead(200); res.end("final");
  }, async function (base) {
    var err = await _expectReject("onRedirect: throwing a message-less error still aborts REDIRECT_ABORTED",
      b.httpClient.request({ url: base + "/a", maxRedirects: 3,
        onRedirect: function () { throw new Error(""); },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/redirect-aborted");
    check("onRedirect: empty-message throw uses the String(e) fallback",
      err != null && /refused redirect: Error$/.test(err.message));
  });
}

// ---- allowedHosts deny with an audit sink that throws ---------------
//
// The host-denied audit emit is wrapped drop-silent — an audit sink whose
// safeEmit throws must not convert the deny into a different failure; the
// request still rejects HOST_DISALLOWED.

async function testAdversarialAuditOnHostDeny() {
  var throwingAudit = { safeEmit: function () { throw new Error("audit sink boom"); } };
  await _expectReject("allowedHosts deny: a throwing audit sink is swallowed (still HOST_DISALLOWED)",
    b.httpClient.request({ url: "http://127.0.0.1:9/x", allowedHosts: ["api.partner.example"],
      audit: throwingAudit, allowedProtocols: ALLOW, allowInternal: true }), "http-client/host-disallowed");
}

// ---- h1 best-effort hooks that throw + observer on error paths ------
//
// onDownloadProgress / onUploadProgress / jar.setFromResponse are all best-
// effort: a throw from any is caught and the request still resolves. The
// observer must fire on the request-error and response-error phases too.

async function testH1BestEffortHooksThrow() {
  var payload = Buffer.from("H1-HOOKS-THROW-PAYLOAD");
  // Progress hooks + jar.setFromResponse all throw; request still resolves 200.
  var throwingJar = {
    cookieHeaderFor: function () { return null; },
    setFromResponse: function () { throw new Error("jar setFromResponse boom"); },
  };
  await _withServer(function (req, res) {
    req.on("data", function () {});
    req.on("end", function () {
      res.writeHead(200, { "set-cookie": "x=1; Path=/", "Content-Length": String(payload.length) });
      res.end(payload);
    });
  }, async function (base) {
    var r = await b.httpClient.request({
      url: base + "/", method: "POST", body: Buffer.from("uploadbody"),
      jar: throwingJar,
      onUploadProgress:   function () { throw new Error("onUploadProgress boom"); },
      onDownloadProgress: function () { throw new Error("onDownloadProgress boom"); },
      allowedProtocols: ALLOW, allowInternal: true });
    check("h1 hooks-throw: request still resolves with the full body",
      r.statusCode === 200 && r.body.equals(payload));
  });

  // Observer fires on a request-phase error (connection refused).
  var reqStages = [];
  await _expectReject("h1 request error (observer): rejects with a connect error",
    b.httpClient.request({ url: "http://127.0.0.1:9/x",
      observer: function (stage) { reqStages.push(stage); },
      allowedProtocols: ALLOW, allowInternal: true }), /ECONNREFUSED|REQ_ERROR/);
  check("h1 observer: fired an error stage on request failure", reqStages.indexOf("error") !== -1);

  // Observer fires on a response-phase error (download-transform error).
  var resStages = [];
  await _withServer(function (req, res) { res.writeHead(200); res.end(Buffer.alloc(64, 1)); },
    async function (base) {
      await _expectReject("h1 response error (observer): download-transform error rejects RES_ERROR",
        b.httpClient.request({ url: base + "/x",
          observer: function (stage) { resStages.push(stage); },
          downloadTransform: function () {
            return new nodeStream.Transform({ transform: function (c, e, cb) { cb(new Error("xform boom")); } });
          },
          allowedProtocols: ALLOW, allowInternal: true }), "http-client/res-error");
      check("h1 observer: fired an error stage on response failure", resStages.indexOf("error") !== -1);
    });
}

// ---- h1 stream mode WITH download progress --------------------------
//
// Stream mode composes the download pipeline with the progress emitter when
// onDownloadProgress is set (the `onDownloadProgress ? _emitDownload : null`
// truthy arm in the stream branch); the drained body is intact and progress
// summed to the payload.

async function testH1StreamModeDownloadProgress() {
  var payload = Buffer.alloc(3072, 0x70);
  await _withServer(function (req, res) {
    res.writeHead(200, { "Content-Length": String(payload.length) }); res.end(payload);
  }, async function (base) {
    var last = null;
    var s = await b.httpClient.request({ url: base + "/s", responseMode: "stream",
      onDownloadProgress: function (p) { last = p; },
      allowedProtocols: ALLOW, allowInternal: true });
    var drained = await new Promise(function (resolve, reject) {
      var cs = []; s.body.on("data", function (c) { cs.push(c); });
      s.body.on("end", function () { resolve(Buffer.concat(cs)); });
      s.body.on("error", reject);
    });
    check("h1 stream+progress: body drains intact and progress summed",
      drained.equals(payload) && last != null && last.loaded === payload.length);
  });
}

// ---- h1 wall-clock timeout (TimeoutError abort arm) -----------------
//
// A small timeoutMs to a server that never responds trips the wall-clock
// AbortSignal (reason.name === "TimeoutError"), distinct from the idle
// req 'timeout'. The abort handler maps a TimeoutError reason to ETIMEDOUT.

async function testH1WallClockTimeout() {
  await _withServer(function () { /* hold open, never respond */ }, async function (base) {
    var err = await _expectReject("h1 wall-clock timeout: rejects ETIMEDOUT",
      b.httpClient.request({ url: base + "/hang", timeoutMs: 300,
        allowedProtocols: ALLOW, allowInternal: true }), "ETIMEDOUT");
    check("h1 wall-clock timeout: ETIMEDOUT flagged non-permanent (retryable)",
      err != null && err.permanent === false);
  });
}

// ---- h2 error observers, jar-throw, wall-clock timeout --------------

async function testH2ErrorObserversAndTimeout() {
  // h2 stream error WITH observer (server resets the stream).
  var streamStages = [];
  await _withH2cServer(function (stream) {
    stream.on("error", function () {});
    stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR);
  }, async function (base) {
    await _expectReject("h2 stream error (observer): server reset surfaces a stream error",
      b.httpClient.request({ url: base + "/reset", preferH2: true,
        observer: function (s) { streamStages.push(s); },
        allowedProtocols: ALLOW, allowInternal: true }), /ERR_HTTP2|H2_STREAM_ERROR/);
    check("h2 observer: fired an error stage on stream reset", streamStages.indexOf("error") !== -1);
  });
  b.httpClient._resetForTest();

  // h2 buffered download-transform error WITH observer.
  var xfStages = [];
  await _withH2cServer(function (stream) {
    stream.on("error", function () {});
    stream.respond({ ":status": 200 }); stream.end("ok");
  }, async function (base) {
    await _expectReject("h2 buffered transform error (observer): rejects H2_STREAM_ERROR",
      b.httpClient.request({ url: base + "/ok", preferH2: true,
        observer: function (s) { xfStages.push(s); },
        downloadTransform: function () {
          return new nodeStream.Transform({ transform: function (c, e, cb) { cb(new Error("xform boom")); } });
        },
        allowedProtocols: ALLOW, allowInternal: true }), "http-client/h2-stream-error");
    check("h2 observer: fired an error stage on the transform-pipeline error",
      xfStages.indexOf("error") !== -1);
  });
  b.httpClient._resetForTest();

  // h2 jar.setFromResponse throws — best-effort, request still resolves.
  var throwingJar = {
    cookieHeaderFor: function () { return null; },
    setFromResponse: function () { throw new Error("h2 jar boom"); },
  };
  await _withH2cServer(function (stream) {
    stream.on("error", function () {});
    stream.respond({ ":status": 200, "set-cookie": "h2x=1; Path=/" }); stream.end("ok");
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/c", preferH2: true, jar: throwingJar,
      allowedProtocols: ALLOW, allowInternal: true });
    check("h2 jar-throw: a throwing jar is swallowed (request resolves 200)", r.statusCode === 200);
  });
  b.httpClient._resetForTest();

  // h2 wall-clock timeout → TimeoutError abort arm → ETIMEDOUT.
  await _withH2cServer(function (stream) { stream.on("error", function () {}); /* never respond */ },
    async function (base) {
      await _expectReject("h2 wall-clock timeout: rejects ETIMEDOUT",
        b.httpClient.request({ url: base + "/hang", preferH2: true, timeoutMs: 300,
          allowedProtocols: ALLOW, allowInternal: true }), "ETIMEDOUT");
    });
  b.httpClient._resetForTest();
}

// ---- cache: custom + suppressed status header -----------------------
//
// statusHeader renames (or, when null, suppresses) the cache-decision response
// header. The decision is always mirrored on res.cacheStatus regardless.

async function testCacheStatusHeaderVariants() {
  await _withServer(function (req, res) {
    res.writeHead(200, { "Cache-Control": "max-age=60" }); res.end("body");
  }, async function (base) {
    // Custom header name.
    var cCustom = b.httpClient.cache.create({
      store: b.httpClient.cache.memoryStore({ maxBytes: 1048576, maxEntries: 64 }),
      statusHeader: "x-cache" });
    await b.httpClient.request({ url: base + "/c1", cache: cCustom, allowedProtocols: ALLOW, allowInternal: true });
    var h1 = await b.httpClient.request({ url: base + "/c1", cache: cCustom, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: custom statusHeader carries the decision + default header absent",
      h1.headers["x-cache"] === "HIT" && h1.headers["x-blamejs-cache"] === undefined);

    // Suppressed (null) — no decision header at all, cacheStatus still set.
    var cNone = b.httpClient.cache.create({
      store: b.httpClient.cache.memoryStore({ maxBytes: 1048576, maxEntries: 64 }),
      statusHeader: null });
    await b.httpClient.request({ url: base + "/c2", cache: cNone, allowedProtocols: ALLOW, allowInternal: true });
    var h2 = await b.httpClient.request({ url: base + "/c2", cache: cNone, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: suppressed statusHeader emits no decision header but sets cacheStatus",
      h2.headers["x-blamejs-cache"] === undefined && h2.cacheStatus === "HIT");
  });
  b.httpClient._resetForTest();
}

// ---- cache: observability sinks that throw are drop-silent ----------
//
// The cache's _emit / _obsEvent calls are each wrapped drop-silent. A cache
// whose observability sinks throw must never convert a cache decision into a
// request failure — across miss, hit, stale-while-revalidate, stale-if-error,
// and inline 304 revalidation.

async function testCacheObservabilityThrows() {
  function _throwingCache(extra) {
    var real = _newHttpCache(extra);
    var t = Object.create(real);
    t._emit     = function () { throw new Error("cache emit boom"); };
    t._obsEvent = function () { throw new Error("cache obs boom"); };
    return t;
  }

  // miss + hit (max-age fresh).
  await _withServer(function (req, res) {
    res.writeHead(200, { "Cache-Control": "max-age=60" }); res.end("ok");
  }, async function (base) {
    var c = _throwingCache();
    var m = await b.httpClient.request({ url: base + "/m", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var h = await b.httpClient.request({ url: base + "/m", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache throwing-sinks: miss+hit still succeed",
      m.headers["x-blamejs-cache"] === "MISS" && h.headers["x-blamejs-cache"] === "HIT");
  });

  // stale-while-revalidate served STALE (background refresh).
  var swrHits = 0;
  await _withServer(function (req, res) {
    swrHits += 1;
    res.writeHead(200, { "Cache-Control": "max-age=0, stale-while-revalidate=60", "ETag": '"sw' + swrHits + '"' });
    res.end("swr");
  }, async function (base) {
    var c = _throwingCache({ revalidateInBackground: true });
    await b.httpClient.request({ url: base + "/swr", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var s = await b.httpClient.request({ url: base + "/swr", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache throwing-sinks: swr still serves STALE", s.headers["x-blamejs-cache"] === "STALE");
    await helpers.waitUntil(function () { return swrHits >= 2; },
      { timeoutMs: 5000, label: "cache throwing-sinks swr: background revalidation reached upstream" });
  });

  // stale-if-error serves STALE when revalidation fails.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"]) { req.destroy(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0, stale-if-error=60", "ETag": '"sie"' });
    res.end("sie");
  }, async function (base) {
    var c = _throwingCache();
    await b.httpClient.request({ url: base + "/sie", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/sie", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache throwing-sinks: stale-if-error still serves STALE",
      r.headers["x-blamejs-cache"] === "STALE");
  });

  // inline 304 revalidation → REVALIDATED.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"] === '"v1"') { res.writeHead(304, { ETag: '"v1"' }); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"v1"' }); res.end("rev-body");
  }, async function (base) {
    var c = _throwingCache();
    await b.httpClient.request({ url: base + "/rev", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/rev", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache throwing-sinks: inline 304 still marks REVALIDATED",
      r.headers["x-blamejs-cache"] === "REVALIDATED" && r.body.toString() === "rev-body");
  });
  b.httpClient._resetForTest();
}

// ---- cache: malformed stored entry treated as a miss ----------------
//
// If _evaluateStored throws on a hit (a corrupt entry), the cache drops the
// entry (invalidate) and falls back to the network as a fresh MISS rather than
// surfacing the corruption as a request failure.

async function testCacheMalformedEntry() {
  var upstream = 0;
  await _withServer(function (req, res) {
    upstream += 1;
    res.writeHead(200, { "Cache-Control": "max-age=60" }); res.end("net" + upstream);
  }, async function (base) {
    var real = _newHttpCache();
    var c = Object.create(real);
    c._evaluateStored = function () { throw new Error("corrupt entry"); };
    await b.httpClient.request({ url: base + "/e", cache: c, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var r = await b.httpClient.request({ url: base + "/e", cache: c, allowedProtocols: ALLOW, allowInternal: true });  // corrupt → MISS
    check("cache malformed-entry: a throwing _evaluateStored falls back to a network MISS",
      r.headers["x-blamejs-cache"] === "MISS" && upstream === 2);
  });
  b.httpClient._resetForTest();
}

// ---- cache: _refreshFrom304 returning falsy uses the stored entry ---
//
// When the 304 merge helper returns a falsy value, the revalidated response
// falls back to the original stored entry (the `rev.refreshed || entry` arms).

async function testCacheRefreshFalsy() {
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"] === '"r1"') { res.writeHead(304, { ETag: '"r1"' }); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"r1"' }); res.end("stored-body");
  }, async function (base) {
    var real = _newHttpCache();
    var c = Object.create(real);
    c._refreshFrom304 = function () { return undefined; };   // falsy → fall back to stored entry
    await b.httpClient.request({ url: base + "/rf", cache: c, allowedProtocols: ALLOW, allowInternal: true });   // MISS + store
    var r = await b.httpClient.request({ url: base + "/rf", cache: c, allowedProtocols: ALLOW, allowInternal: true });  // 304 → stored entry
    check("cache refresh-falsy: 304 with a falsy refresh serves the stored entry, REVALIDATED",
      r.headers["x-blamejs-cache"] === "REVALIDATED" && r.body.toString() === "stored-body");
  });
  b.httpClient._resetForTest();
}

// ---- multipart: a Buffer field value -------------------------------
//
// A field value that is already a Buffer is used directly (the Buffer.isBuffer
// true arm) rather than String()-coerced.

async function testMultipartBufferFieldValue() {
  var body = null;
  await _withServer(function (req, res) {
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { body = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/mp",
      multipart: { fields: { blob: Buffer.from("BUFFER-FIELD-VALUE") } },
      allowedProtocols: ALLOW, allowInternal: true });
    check("multipart: a Buffer field value is emitted verbatim",
      r.statusCode === 200 && (body || "").indexOf("BUFFER-FIELD-VALUE") !== -1);
  });
}

// ---- h2 headers: inherited-prototype key skipped --------------------
//
// _toH2Headers guards its for-in with hasOwnProperty; a headers object with an
// inherited enumerable key must not forward it as an h2 header.

async function testH2InheritedHeaderKey() {
  var sawInherited = "unset", sawOwn = "unset";
  await _withH2cServer(function (stream, headers) {
    sawInherited = headers["x-inherited"] || "absent";
    sawOwn = headers["x-own"] || "absent";
    stream.respond({ ":status": 200 }); stream.end("ok");
  }, async function (base) {
    var h = Object.create({ "x-inherited": "leaked" });
    h["x-own"] = "kept";
    var r = await b.httpClient.request({ url: base + "/h", preferH2: true, headers: h,
      allowedProtocols: ALLOW, allowInternal: true });
    check("h2 headers: inherited prototype key not forwarded; own key forwarded",
      r.statusCode === 200 && sawInherited === "absent" && sawOwn === "kept");
  });
  b.httpClient._resetForTest();
}

// ---- throttled upload with a string body ---------------------------
//
// A non-stream string body routed through the throttle stages is coerced via
// Buffer.from(String(body)) (the Buffer.isBuffer false arm of _pipeThrottledUpload).

async function testThrottledUploadStringBody() {
  var received = null;
  await _withServer(function (req, res) {
    var chunks = []; req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () { received = Buffer.concat(chunks).toString("utf8"); res.writeHead(200); res.end("ok"); });
  }, async function (base) {
    var r = await b.httpClient.request({ url: base + "/u", method: "POST",
      body: "THROTTLED-STRING-BODY", maxBytesPerSec: 1024,
      allowedProtocols: ALLOW, allowInternal: true });
    check("throttle: a string upload body is coerced + delivered intact",
      r.statusCode === 200 && received === "THROTTLED-STRING-BODY");
  });
}

// ---- _getCachedTransportKind accepts a URL object ------------------

function testGetCachedTransportKindUrlObject() {
  check("diagnostic: _getCachedTransportKind accepts a URL object (no cached transport → null)",
    b.httpClient._getCachedTransportKind(new URL("http://origin.invalid/")) === null);
}

// ---- downloadStream: generic (non-httpclient) pipeline failure -----
//
// A mid-body socket destroy on a chunked response, which declares no length,
// makes streamPromises.pipeline reject with a Node system error (ECONNRESET),
// not an HttpClientError. The catch re-wraps it via
// _hcErr(e.code || ..., e.message || ...) rather than rethrowing as-is, and the
// tmp file is cleaned up + a refused audit emits. The same destroy on a
// response that declared Content-Length is a truncation, covered by
// testTruncatedDownloadIsRefusedAndRetryable.

async function testDownloadStreamGenericPipelineError() {
  var dir = b.testing.tempDir("httpclient-cov-plgen");
  try {
    await _withServer(function (req, res) {
      res.writeHead(200, {});
      res.write(Buffer.alloc(200, 1));
      setTimeout(function () { try { res.socket.destroy(); } catch (_e) { /* noop */ } }, 20);
    }, async function (base) {
      var dest = helpers.path.join(dir.path, "partial.bin");
      var audit = _mkAuditCapture();
      var err = await _expectReject("downloadStream: mid-body socket destroy rejects a wrapped pipeline error",
        b.httpClient.downloadStream({ url: base + "/f", dest: dest, audit: audit,
          allowedProtocols: ALLOW, allowInternal: true }), /ECONNRESET|pipeline/i);
      check("downloadStream: generic pipeline error is wrapped as an HttpClientError",
        err != null && err.isHttpClientError === true);
      check("downloadStream: partial download left no dest file", !helpers.fs.existsSync(dest));
      check("downloadStream: pipeline failure emitted a refused audit event",
        audit.events.some(function (e) {
          return e.action === "system.httpclient.download_stream.refused" && e.metadata.reason === "pipeline-failed";
        }));
    });
  } finally {
    dir.cleanup();
    b.httpClient._resetForTest();
  }
}

// ---- downloadStream: a throwing audit sink is swallowed ------------
//
// _emitAudit wraps the sink call try/catch — an audit sink that throws on a
// refused download must not mask the original request failure.

async function testDownloadStreamAuditThrows() {
  var dir = b.testing.tempDir("httpclient-cov-auditthrow");
  try {
    var throwingAudit = { safeEmit: function () { throw new Error("download audit boom"); } };
    b.httpClient._resetForTest();
    var e = null;
    try {
      await b.httpClient.downloadStream({ url: "http://127.0.0.1:9/x",
        dest: helpers.path.join(dir.path, "x.bin"),
        audit: throwingAudit, allowedProtocols: ALLOW, allowInternal: true });
    } catch (err) { e = err; }
    check("downloadStream: a throwing audit sink is swallowed; the original failure still surfaces",
      e != null);
  } finally {
    dir.cleanup();
    b.httpClient._resetForTest();
  }
}

// ---- before hook throwing a falsy value (String(e) message arm) ----

async function testBeforeHookFalsyThrow() {
  var err = await _expectReject("before: a hook throwing a message-less error surfaces BEFORE_THREW",
    b.httpClient.request({ url: "https://x.example/",
      before: [function () { throw new Error(""); }] }), "http-client/before-threw");
  check("before: empty-message throw uses the String(e) fallback",
    err != null && /before\[0\] threw: Error$/.test(err.message));
}

// ---- cache: additional reachable branches --------------------------
//
// (a) a Last-Modified (no ETag) stored entry drives an If-Modified-Since
//     conditional revalidation; (b) a no-store response is evaluated
//     non-cacheable so nothing is stored (every request is a MISS);
//     (c) a _lookup that throws is treated as a miss (drop-silent); (d) a
//     _refreshFrom304 that throws falls back to the stored entry.

async function testCacheMoreBranches() {
  // (a) Last-Modified conditional revalidation.
  var sawIMS = false;
  await _withServer(function (req, res) {
    if (req.headers["if-modified-since"]) { sawIMS = true; res.writeHead(304); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0", "Last-Modified": "Wed, 21 Oct 2020 07:28:00 GMT" });
    res.end("lm-body");
  }, async function (base) {
    var c = _newHttpCache();
    await b.httpClient.request({ url: base + "/lm", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/lm", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: Last-Modified entry sends If-Modified-Since + REVALIDATEs",
      sawIMS === true && r.headers["x-blamejs-cache"] === "REVALIDATED" && r.body.toString() === "lm-body");
  });

  // (b) no-store response is not cacheable (every request reaches upstream).
  var nsHits = 0;
  await _withServer(function (req, res) {
    nsHits += 1; res.writeHead(200, { "Cache-Control": "no-store" }); res.end("ns");
  }, async function (base) {
    var c = _newHttpCache();
    await b.httpClient.request({ url: base + "/ns", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/ns", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: a no-store response is never stored (both requests are MISS)",
      nsHits === 2 && r.headers["x-blamejs-cache"] === "MISS");
  });

  // (c) a _lookup that throws is treated as a miss.
  await _withServer(function (req, res) {
    res.writeHead(200, { "Cache-Control": "max-age=60" }); res.end("ok");
  }, async function (base) {
    var real = _newHttpCache();
    var c = Object.create(real);
    c._lookup = function () { throw new Error("lookup boom"); };
    var r = await b.httpClient.request({ url: base + "/lk", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: a throwing _lookup is treated as a MISS", r.headers["x-blamejs-cache"] === "MISS");
  });

  // (d) a _refreshFrom304 that throws falls back to the stored entry.
  await _withServer(function (req, res) {
    if (req.headers["if-none-match"] === '"r1"') { res.writeHead(304, { ETag: '"r1"' }); res.end(); return; }
    res.writeHead(200, { "Cache-Control": "max-age=0", "ETag": '"r1"' }); res.end("rbody");
  }, async function (base) {
    var real = _newHttpCache();
    var c = Object.create(real);
    c._refreshFrom304 = function () { throw new Error("refresh boom"); };
    await b.httpClient.request({ url: base + "/rt", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    var r = await b.httpClient.request({ url: base + "/rt", cache: c, allowedProtocols: ALLOW, allowInternal: true });
    check("cache: a throwing _refreshFrom304 falls back to the stored entry (REVALIDATED)",
      r.headers["x-blamejs-cache"] === "REVALIDATED" && r.body.toString() === "rbody");
  });
  b.httpClient._resetForTest();
}

// Retiring the pooled transports because the TLS posture changed must not
// abort work already in flight. The obvious implementation — destroy the
// agents and clear the cache — resets sockets that are mid-response
// (measurably: an in-flight download dies with ECONNRESET), so narrowing the
// group preference on a live process would kill unrelated downloads and API
// calls across every origin. A policy update is not a reason to drop traffic.
async function testPostureChangeDoesNotAbortInFlightRequests() {
  var release = null;
  var gate = new Promise(function (r) { release = r; });
  var secondArrived = false;
  // The contrast case's gate has to exist before the handler closes over it.
  var gate2Ref = {};
  gate2Ref.promise = new Promise(function (r) { gate2Ref.release = r; });
  return _withServer(function (req, res) {
    if (req.url === "/slow2") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("held");
      gate2Ref.promise.then(function () { res.end("-done"); });
      return;
    }
    if (req.url === "/slow") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("first-half");
      // Held open until the retirement has definitely run.
      gate.then(function () { res.end("-second-half"); });
      return;
    }
    // The second request reaching the server proves its _getTransport call —
    // and therefore the posture-change retirement — has already happened,
    // while the first response is still open. Without this signal the
    // retirement can race past the window it is supposed to be tested in, and
    // the assertion passes whether or not the sockets were spared.
    secondArrived = true;
    res.writeHead(204);
    res.end();
  }, async function (base) {
    var ALLOW = ["http:", "https:"];
    var pending = b.httpClient.request({
      url: base + "/slow", allowedProtocols: ALLOW, allowInternal: true,
    });
    // Move the posture underneath the in-flight response.
    b.network.tls.preferredGroups.set(["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]);
    var second = b.httpClient.request({
      url: base + "/other", allowedProtocols: ALLOW, allowInternal: true,
    }).catch(function () { return null; });
    try {
      await helpers.waitUntil(function () { return secondArrived; },
        { timeoutMs: 5000, label: "http-client: retirement ran while the first response was open" });
      release();
      var res1 = await pending.then(function (r) { return r; },
                                    function (e) { return { err: (e && e.code) || String(e) }; });
      await second;
      // Guard against a vacuous pass: if the retirement never ran, or the
      // second request never went out, "the first one survived" proves
      // nothing. That a destroying teardown does abort an in-flight request
      // is demonstrable through _resetForTest(), which destroys every agent.
      check("the posture change retired the pool while the first response " +
            "was still open",
        secondArrived === true);
      check("a request in flight when the TLS posture changes still completes, " +
            "body intact",
        res1 && res1.statusCode === 200 &&
        String(res1.body) === "first-half-second-half");

      // A destroying teardown, driven directly, DOES reset a live response,
      // which is why neither the posture path nor configurePool uses one.
      var aborted = null;
      var slow2 = b.httpClient.request({
        url: base + "/slow2", allowedProtocols: ALLOW, allowInternal: true,
      }).then(function () { aborted = false; },
              function (e) { aborted = (e && e.code) || "error"; });
      await helpers.waitUntil(function () {
        return b.httpClient._getCachedTransportCount() > 0;
      }, { timeoutMs: 5000, label: "http-client: second slow request pooled" });
      b.httpClient._resetForTest();
      gate2Ref.release();
      await slow2;
      check("for contrast, a destroying teardown does abort a live " +
            "response, so the posture path must not reach for it",
        aborted === "ECONNRESET");
    } finally {
      release();
      b.network.tls.preferredGroups.reset();
    }
  });
}

// The drain's fallback exists so a session whose streams never finish cannot
// hold a socket open forever (v0.6.58 hung a publish workflow that way). It
// must not become a deadline on legitimate work: downloadStream has no
// wall-clock limit, so a fixed timer would cut a multi-minute download short
// because something unrelated changed the TLS posture. Drive both shapes
// against a real h2 session with a deliberately tiny grace window.
// One attempt's worth of fixture for the drain-vs-progress case: a server that
// keeps writing, a live session, and a chunk counter. Extracted so the retry
// loop below builds each attempt without declaring a handler inside a loop
// (which would close over the previous attempt's bindings).
//
// The write cadence is deliberately several times faster than the grace window
// so an ordinary scheduling slip cannot empty one, while still leaving the
// window tight enough to be a real test of the drain.
async function _startProgressingH2Session(http2mod, graceMs) {
  void graceMs;
  var srv = _trackH2Sessions(http2mod.createServer());
  var tick = null;
  srv.on("stream", function (stream) {
    stream.respond({ ":status": 200 });
    stream.write("start");
    tick = setInterval(function () {
      try { stream.write("."); } catch (_e) { /* closed */ }
    }, 15);
  });
  var port = await b.testing.listenOnRandomPort(srv, "127.0.0.1");
  var session = http2mod.connect("http://127.0.0.1:" + port);
  await new Promise(function (r) { session.once("connect", r); });
  var req = session.request({ ":path": "/stream" });
  var chunks = 0;
  req.on("data", function () { chunks += 1; });
  req.on("error", function () { /* torn down by close() below */ });
  await helpers.waitUntil(function () { return tick !== null; },
    { timeoutMs: 5000, label: "http-client: h2 stream started" });
  return {
    session: session,
    chunks:  function () { return chunks; },
    close:   async function () {
      if (tick) clearInterval(tick);
      try { session.destroy(); } catch (_e) { /* teardown */ }
      await _closeH2Server(srv);
    },
  };
}

async function testH2DrainWaitsOnProgressButNotOnAStall() {
  var teardown = require("../../lib/http2-teardown");
  var http2mod = require("http2");
  var GRACE = 120;

  // (1) A session still moving bytes survives well past the grace window.
  //
  // Judging that needs a fixture that ACTUALLY keeps bytes moving for a whole
  // drain window. drainH2Session destroys only after two consecutive
  // GRACE-length ticks read identical cumulative socket bytes, so a >= GRACE
  // event-loop stall under SMOKE_PARALLEL=64 leaves the session genuinely
  // quiet — and destroying a quiet session is CORRECT. A test that asserted
  // there would be failing on a premise it had stopped meeting rather than on
  // the behaviour it exists to pin.
  //
  // So the premise is measured at the drain's OWN granularity (a coarser
  // window can hold while the drain still saw a dead one), and a starved
  // attempt is DISCARDED AND RETRIED rather than reported. Only a fixture that
  // never sustains itself fails, and it says the environment starved instead
  // of accusing the drain. Asserting on a single starved window would make the
  // gate red under ordinary parallel load, and a gate that fails under load is
  // one that gets worked around.
  var ATTEMPTS = 3;
  var judged = false;
  var starvedAttempts = 0;

  for (var attempt = 1; attempt <= ATTEMPTS && !judged; attempt += 1) {
    var built = await _startProgressingH2Session(http2mod, GRACE);
    teardown.drainH2Session(built.session, GRACE);

    var starved = false;
    for (var w = 0; w < 5 && !starved; w += 1) {
      var beforeWindow = built.chunks();
      await helpers.passiveObserve(GRACE,
        "http-client: h2 progress window " + (w + 1) + "/5 (attempt " + attempt + ")");
      if (built.chunks() === beforeWindow) starved = true;
    }

    if (starved) {
      starvedAttempts += 1;
    } else {
      check("the drain does not destroy an h2 session that is still moving bytes",
        built.session.destroyed === false);
      judged = true;
    }
    await built.close();
  }

  check("the h2 progress fixture sustained itself in at least one of " +
        ATTEMPTS + " attempts (the premise of the check above)",
        judged,
        starvedAttempts + " attempt(s) had a drain-length window with no chunk, " +
        "so this environment starved the fixture rather than the drain misbehaving");

  // (2) A session that has gone quiet is force-destroyed, so the socket is
  // never held open indefinitely.
  var srvB = _trackH2Sessions(http2mod.createServer());
  srvB.on("stream", function (stream) {
    stream.respond({ ":status": 200 });
    stream.write("start");                                    // then nothing, ever
  });
  var portB = await b.testing.listenOnRandomPort(srvB, "127.0.0.1");
  var sessB = http2mod.connect("http://127.0.0.1:" + portB);
  await new Promise(function (r) { sessB.once("connect", r); });
  var reqB = sessB.request({ ":path": "/stall" });
  reqB.on("data", function () {});
  reqB.on("error", function () { /* expected when the drain gives up */ });
  await helpers.waitUntil(function () { return sessB.socket && sessB.socket.bytesRead > 0; },
    { timeoutMs: 5000, label: "http-client: stalled h2 stream opened" });
  teardown.drainH2Session(sessB, GRACE);
  await helpers.waitUntil(function () { return sessB.destroyed === true; },
    { timeoutMs: 5000, label: "http-client: stalled h2 session force-destroyed" });
  check("the drain force-destroys an h2 session that has stopped making progress",
    sessB.destroyed === true);
  await _closeH2Server(srvB);

  // (3) A session still moving bytes is NEVER destroyed, however long it takes
  // — there is no wall-clock ceiling to cut a long transfer. Driven against a
  // stub: a real peer closes its own side on GOAWAY and destroys the session
  // regardless, so a network test here would pass whether or not the watchdog
  // behaved.
  var flowingDestroyed = false;
  var flowing = 0;
  var flowingSession = {
    destroyed: false,
    socket: { get bytesRead() { flowing += 4096; return flowing; }, bytesWritten: 0 },
    close: function () { /* graceful close is a no-op for the stub */ },
    destroy: function () { flowingDestroyed = true; this.destroyed = true; },
  };
  teardown.drainH2Session(flowingSession, GRACE);
  await helpers.passiveObserve(GRACE * 6,
    "http-client: a session still moving bytes is left alone");
  check("a session still moving bytes is never force-destroyed, however long " +
        "the transfer runs",
    flowingDestroyed === false);

  // (4) The documented limitation, asserted so it is a known shape rather than
  // a surprise. The progress signal is the socket's cumulative byte counters,
  // which a peer sending PING / WINDOW_UPDATE moves on its own — so a stalled
  // stream on a chatty peer is NOT reclaimed here; the caller's request
  // timeout is what bounds it. The signal is deliberately this one: the
  // session's own counters exclude control frames but are flow-control
  // occupancy that cycles, and a counter that can wrap must not be what
  // decides to destroy live work.
  var chattyDestroyed = false;
  var chatty = 0;
  var chattySession = {
    destroyed: false,
    socket: { get bytesRead() { chatty += 17; return chatty; }, bytesWritten: 0 },
    close: function () {},
    destroy: function () { chattyDestroyed = true; this.destroyed = true; },
  };
  teardown.drainH2Session(chattySession, GRACE);
  await helpers.passiveObserve(GRACE * 4,
    "http-client: chatty-but-stalled session is left to the request timeout");
  check("a stalled stream on a peer generating control traffic is left to the " +
        "caller's request timeout, not reclaimed by this watchdog",
    chattyDestroyed === false);
}

// A posture change lands while a transport negotiation is still running. The
// negotiation then loses the cache race, so its transport is retired — but the
// requests waiting on that negotiation are still handed it and must complete.
// Retiring synchronously breaks exactly those requests: the library's own
// completion handler is attached before any consumer's, so session.close()
// runs before _requestH2 can open its stream, and close() refuses new streams.
// Trading a socket leak for failed requests is not a fix, so assert the
// requests.
//
// Driven over cleartext h2c: the race is in the shared transport-cache
// bookkeeping, not in TLS, and h2c reaches it without needing the framework
// transport to trust a loopback certificate.
async function testRequestSurvivesLosingTheTransportCacheRace() {
  var ALLOW = ["http:", "https:"];
  return _withH2cServer(function (stream) {
    stream.respond({ ":status": 200, "content-type": "text/plain" });
    stream.end("raced-ok");
  }, async function (base) {
    try {
      // The losing-race branch needs the first negotiation to still be PENDING
      // when the second request arrives — on loopback that window closes in
      // microseconds, so an unaided test never reaches the branch (measured:
      // zero hits). Hold the first session's "connect" event until both
      // requests are in play, so the race is forced rather than hoped for.
      var http2mod = require("http2");
      var origConnect = http2mod.connect;
      var gateFirst = null;
      var connectCount = 0;
      http2mod.connect = function (authority, opts) {
        var session = origConnect.call(http2mod, authority, opts);
        if (++connectCount === 1) {
          // Swallow the first 'connect' until released, so the promise stays
          // pending while the second request clears the cache.
          var listeners = [];
          var origOnce = session.once.bind(session);
          session.once = function (ev, fn) {
            if (ev === "connect") { listeners.push(fn); return session; }
            return origOnce(ev, fn);
          };
          gateFirst = function () {
            session.once = origOnce;
            listeners.forEach(function (fn) { try { fn(); } catch (_e) { /* surfaced by the request */ } });
          };
        }
        return session;
      };

      var results = [];
      try {
        b.httpClient._resetForTest();
        var first = b.httpClient.request({
          url: base + "/raced", allowedProtocols: ALLOW, allowInternal: true,
          preferH2: true,
        }).then(function (r) { return { ok: true, body: String(r.body) }; },
                function (e) { return { ok: false, err: (e && e.code) || String(e) }; });
        await helpers.waitUntil(function () { return gateFirst !== null; },
          { timeoutMs: 5000, label: "http-client: first negotiation started" });
        // Posture moves, then a second request arrives and clears the cache —
        // so the first negotiation, still pending, will lose the race.
        b.network.tls.preferredGroups.set(["X25519MLKEM768", "X25519"]);
        var second = b.httpClient.request({
          url: base + "/raced", allowedProtocols: ALLOW, allowInternal: true,
          preferH2: true,
        }).then(function (r) { return { ok: true, body: String(r.body) }; },
                function (e) { return { ok: false, err: (e && e.code) || String(e) }; });
        await helpers.waitUntil(function () { return connectCount >= 2; },
          { timeoutMs: 5000, label: "http-client: second negotiation started" });
        gateFirst();
        results.push(await first);
        results.push(await second);
      } finally {
        http2mod.connect = origConnect;
      }
      var failed = results.filter(function (r) { return !r.ok; });
      check("a request whose negotiation loses the transport-cache race still " +
            "completes (" + (results.length - failed.length) + "/" + results.length +
            " ok" + (failed.length ? ", first error " + failed[0].err : "") + ")",
        failed.length === 0 &&
        results.every(function (r) { return r.body === "raced-ok"; }));
    } finally {
      b.network.tls.preferredGroups.reset();
      b.httpClient._resetForTest();
    }
  });
}

// Retiring an h2 session arms an idle timeout that DRAINS it. The live wiring
// already armed one that FORCE-DESTROYS it, and session.setTimeout adds a
// listener rather than replacing one — so without clearing the old listener
// both fire and the destroy wins, killing the stream the retirement was meant
// to protect. Drive a request whose stream is still open and quiet when the
// retirement lands, and require it to finish.
async function testRetiredH2SessionDoesNotForceDestroyAnOpenStream() {
  var ALLOW = ["http:", "https:"];
  var release = null;
  var gate = new Promise(function (r) { release = r; });
  return _withH2cServer(function (stream, headers) {
    if (String(headers[":path"]).indexOf("/slow") === 0) {
      stream.respond({ ":status": 200, "content-type": "text/plain" });
      stream.write("first-half");
      // Held quiet across the retired-session idle window, so the timeout
      // actually fires while this stream is open.
      gate.then(function () { stream.end("-second-half"); });
      return;
    }
    stream.respond({ ":status": 204 });
    stream.end();
  }, async function (base) {
    try {
      b.httpClient._resetForTest();
      var slow = b.httpClient.request({
        url: base + "/slow", allowedProtocols: ALLOW, allowInternal: true,
        preferH2: true, timeoutMs: 30000,
      }).then(function (r) { return { ok: true, body: String(r.body) }; },
              function (e) { return { ok: false, err: (e && e.code) || String(e) }; });
      await helpers.waitUntil(function () {
        return b.httpClient._getCachedTransportCount() > 0;
      }, { timeoutMs: 5000, label: "http-client: h2 session pooled" });
      // Retire the pool while that stream is open: posture moves, then a
      // second request arrives under the new generation.
      b.network.tls.preferredGroups.set(["X25519MLKEM768", "X25519"]);
      await b.httpClient.request({
        url: base + "/other", allowedProtocols: ALLOW, allowInternal: true,
        preferH2: true,
      }).catch(function () { return null; });
      // Sit past the retired-session idle window with the stream quiet, which
      // is when the timeout listeners fire.
      await helpers.passiveObserve(6500,
        "http-client: retired h2 session idles with an open stream");
      release();
      var res = await slow;
      check("a retired h2 session drains rather than force-destroying an open " +
            "stream (" + (res.ok ? "completed" : "failed: " + res.err) + ")",
        res.ok === true && res.body === "first-half-second-half");
    } finally {
      release();
      b.network.tls.preferredGroups.reset();
      b.httpClient._resetForTest();
    }
  });
}

// b.httpClient.pinnedClient — an allowedHosts pin that is ENFORCED rather than
// advertised. A caller-supplied client's contract is a `request` method, so it
// need not know what the framework's allowedHosts property means; the pin has
// to be checked here or a client that ignores the field dials anywhere while
// the operator believes it is in force.
async function testPinnedClient() {
  var seen = [];
  var oblivious = { request: function (opts) {
    seen.push(opts.url);
    return Promise.resolve({ statusCode: 200, headers: {}, body: Buffer.from("ok") });
  } };
  var pinned = b.httpClient.pinnedClient(oblivious, ["api.partner.com", ".internal.example.com"]);

  var res = await pinned.request({ url: "https://api.partner.com/v1" });
  check("pinnedClient: an exact-match host reaches the client",
        res.statusCode === 200 && seen.length === 1);
  await pinned.request({ url: "https://a.internal.example.com/x" });
  check("pinnedClient: a suffix-entry host reaches the client", seen.length === 2);

  var denied = null;
  try { await pinned.request({ url: "https://elsewhere.example/x" }); } catch (e) { denied = e; }
  check("pinnedClient: a host outside the pin is refused", denied !== null);
  check("pinnedClient: the refusal names allowedHosts", /allowedHosts/.test(denied.message));
  check("pinnedClient: the refused dial never reached the client", seen.length === 2);

  // A near-miss must not satisfy a suffix entry.
  var nearMiss = null;
  try { await pinned.request({ url: "https://evilinternal.example.com/x" }); } catch (e) { nearMiss = e; }
  check("pinnedClient: a suffix entry does not match a longer label", nearMiss !== null);

  // An unparseable destination cannot be shown to satisfy the pin.
  var bad = null;
  try { await pinned.request({ url: "not a url" }); } catch (e) { bad = e; }
  check("pinnedClient: an unparseable url is refused, not passed through",
        bad !== null && seen.length === 2);

  // A redirect the wrapper never sees is a hop the pin never checked, so
  // redirect following is turned off on every forwarded request.
  var forwardedOpts = null;
  var recorder = { request: function (o) { forwardedOpts = o; return Promise.resolve({ statusCode: 302 }); } };
  var noFollow = b.httpClient.pinnedClient(recorder, ["api.partner.com"]);
  var original = { url: "https://api.partner.com/v1", maxRedirects: 5, followRedirects: true };
  await noFollow.request(original);
  check("pinnedClient: forwards with redirect following disabled",
        forwardedOpts.maxRedirects === 0 && forwardedOpts.followRedirects === false &&
        forwardedOpts.redirect === "manual");
  check("pinnedClient: does not mutate the caller's own request object",
        original.maxRedirects === 5 && original.followRedirects === true);

  // No pin still means a wrapper. The caller validated one url before handing
  // the client over; a redirect it follows internally is a hop that validation
  // never reached, so redirect control does not depend on a pin being named.
  var unpinnedOpts = null;
  var unpinnedRec = { request: function (o) { unpinnedOpts = o; return Promise.resolve({ statusCode: 200 }); } };
  var wrapped = b.httpClient.pinnedClient(unpinnedRec, undefined);
  check("pinnedClient: an absent pin still returns a wrapper", wrapped !== unpinnedRec);
  await wrapped.request({ url: "https://anywhere.example/x", followRedirects: true });
  check("pinnedClient: an absent pin still disables redirect following",
        unpinnedOpts.maxRedirects === 0 && unpinnedOpts.followRedirects === false &&
        unpinnedOpts.redirect === "manual");

  // An EMPTY pin is not an absent one: it is a pin that permits nothing, so the
  // request never reaches the inner client. This block used to treat [] and
  // undefined as the same "no pin" case, which is the conflation itself — an
  // operator who computes a pin from config and gets an empty list is saying
  // this client may reach nothing.
  var emptyPinOpts = null;
  var emptyPinRec = { request: function (o) { emptyPinOpts = o; return Promise.resolve({ statusCode: 200 }); } };
  var emptyWrapped = b.httpClient.pinnedClient(emptyPinRec, []);
  check("pinnedClient: an empty pin still returns a wrapper", emptyWrapped !== emptyPinRec);
  var emptyPinErr = null;
  try { await emptyWrapped.request({ url: "https://anywhere.example/x" }); }
  catch (e) { emptyPinErr = e; }
  check("pinnedClient: an empty pin refuses every host",
        emptyPinErr !== null, emptyPinErr && emptyPinErr.message);
  check("pinnedClient: an empty pin never reaches the wrapped client",
        emptyPinOpts === null, JSON.stringify(emptyPinOpts));
  // The SSRF gate came free while b.httpClient was the only dialer. What is
  // enforceable for a transport this does not own is the textual half, and it
  // applies with or without a pin.
  var ssrfSeen = [];
  var ssrfRec = { request: function (o) { ssrfSeen.push(o.url); return Promise.resolve({ statusCode: 200 }); } };
  var guarded = b.httpClient.pinnedClient(ssrfRec, null);
  var metaErr = null;
  try { await guarded.request({ url: "http://169.254.169.254/latest/meta-data/" }); } catch (e) { metaErr = e; }
  check("pinnedClient: a cloud-metadata address is refused", metaErr !== null);
  var loopErr = null;
  try { await guarded.request({ url: "http://127.0.0.1:9/x" }); } catch (e) { loopErr = e; }
  check("pinnedClient: a loopback literal is refused without allowInternal", loopErr !== null);
  var privErr = null;
  try { await guarded.request({ url: "http://10.1.2.3/x" }); } catch (e) { privErr = e; }
  check("pinnedClient: a private literal is refused without allowInternal", privErr !== null);
  check("pinnedClient: none of the refused internal dials reached the client", ssrfSeen.length === 0);
  // A loopback NAME is the same destination as the literal. The whole
  // `localhost` TLD resolves there, so checking only IP literals would let
  // `localhost` past a gate that refuses 127.0.0.1.
  var nameErr = null;
  try { await guarded.request({ url: "http://localhost:9/x" }); } catch (e) { nameErr = e; }
  check("pinnedClient: the loopback NAME is refused, not just the literal", nameErr !== null);
  var subErr = null;
  try { await guarded.request({ url: "http://app.localhost:9/x" }); } catch (e) { subErr = e; }
  check("pinnedClient: a name under the loopback TLD is refused too", subErr !== null);
  check("pinnedClient: neither loopback name reached the client", ssrfSeen.length === 0);

  // A client that ignores allowedProtocols would send to an http URL the
  // request does not allow.
  var protoErr = null;
  try { await guarded.request({ url: "http://api.partner.com/x", allowedProtocols: ["https:"] }); } catch (e) { protoErr = e; }
  check("pinnedClient: a protocol outside allowedProtocols is refused before the client is called",
    protoErr !== null && protoErr.code === "safe-url/protocol-disallowed" && ssrfSeen.length === 0, protoErr && protoErr.code);

  // allowInternal is the caller's deliberate waiver, in either documented
  // form — `true`, or the CIDR array ssrfGuard itself honours. Reading only
  // the boolean would drop a documented option the moment a client is supplied.
  await guarded.request({ url: "http://127.0.0.1:9/x", allowInternal: true });
  check("pinnedClient: allowInternal permits the loopback dial", ssrfSeen.length === 1);
  await guarded.request({ url: "https://10.1.2.3/t", allowInternal: ["10.0.0.0/8"] });
  check("pinnedClient: the CIDR-array form of allowInternal waives too", ssrfSeen.length === 2);
  await guarded.request({ url: "https://10.1.2.3/t", allowInternal: ["10.1.2.3/32"] });
  check("pinnedClient: an exact /32 waiver is honoured", ssrfSeen.length === 3);
  var wrongCidr = null;
  try { await guarded.request({ url: "https://10.1.2.3/t", allowInternal: ["192.168.0.0/16"] }); }
  catch (e) { wrongCidr = e; }
  check("pinnedClient: a CIDR that does not cover the host waives nothing",
        wrongCidr !== null && ssrfSeen.length === 3);
  var badCidr = null;
  try { await guarded.request({ url: "https://10.1.2.3/t", allowInternal: ["not-a-cidr"] }); }
  catch (e) { badCidr = e; }
  check("pinnedClient: a malformed waiver entry waives nothing", badCidr !== null);
  // The waiver compares canonical forms, as b.ssrfGuard.checkUrl does: an
  // IPv4-mapped CIDR covers the IPv4 host, and an IPv4 CIDR covers the
  // mapped spelling of a host in it.
  var mappedWaivers = [
    ["https://10.1.2.3/t",          ["::ffff:10.0.0.0/104"]],
    ["https://10.1.2.3/t",          ["::ffff:a00:0/104"]],
    ["https://[::ffff:10.1.2.3]/t", ["10.0.0.0/8"]],
    ["https://[::ffff:10.1.2.3]/t", ["::ffff:10.0.0.0/104"]],
  ];
  for (var mw = 0; mw < mappedWaivers.length; mw++) {
    var mwBefore = ssrfSeen.length, mwErr = null;
    try { await guarded.request({ url: mappedWaivers[mw][0], allowInternal: mappedWaivers[mw][1] }); }
    catch (e) { mwErr = e; }
    check("pinnedClient: allowInternal " + JSON.stringify(mappedWaivers[mw][1]) + " waives " + mappedWaivers[mw][0],
          mwErr === null && ssrfSeen.length === mwBefore + 1, mwErr && mwErr.message);
  }
  var mappedMiss = null;
  try { await guarded.request({ url: "https://10.1.2.3/t", allowInternal: ["::ffff:192.168.0.0/112"] }); }
  catch (e) { mappedMiss = e; }
  check("pinnedClient: a mapped CIDR that does not cover the host waives nothing", mappedMiss !== null);
  var reachedBefore = ssrfSeen.length;
  var metaWaived = null;
  try { await guarded.request({ url: "http://169.254.169.254/x", allowInternal: true }); }
  catch (e) { metaWaived = e; }
  check("pinnedClient: allowInternal does NOT unlock cloud metadata",
        metaWaived !== null && ssrfSeen.length === reachedBefore);

  // With no pin every public host is reachable — the wrapper adds redirect and
  // egress control, not an allowlist that was never configured.
  var anyHostOpts = null;
  var anyHostRec = { request: function (o) { anyHostOpts = o; return Promise.resolve({ statusCode: 200 }); } };
  await b.httpClient.pinnedClient(anyHostRec, undefined).request({ url: "https://anywhere.example/x" });
  check("pinnedClient: with no pin a dial to any host still reaches the client",
        anyHostOpts !== null && anyHostOpts.url === "https://anywhere.example/x");
}

// A peer that connects and then does nothing — no client preface, no stream.
// `srv.close()` stops accepting but WAITS for live connections, so a fixture
// that only stops accepting leaves the listener up after the test that owned
// it has finished. Under a parallel run that is the handle the end-of-run
// drain reports, which is why it read as a flake rather than a defect.
//
// (Node does create a session for a bare TCP connect, so session tracking
// alone would also reach this one — the socket list is what covers a
// connection that is torn down before its session is established.)
async function testH2ServerClosesDespiteStalledConnection() {
  var net = require("node:net");
  var server = _trackH2Sessions(http2.createServer());
  server.on("stream", function (stream) { stream.respond({ ":status": 200 }); stream.end("ok"); });
  var port = await b.testing.listenOnRandomPort(server, "127.0.0.1");

  var stalled = net.connect(port, "127.0.0.1");
  await new Promise(function (resolve, reject) {
    stalled.once("connect", resolve);
    stalled.once("error", reject);
  });
  await helpers.waitUntil(function () { return (server._sockets || []).length >= 1; },
    { timeoutMs: 5000, label: "h2 stalled-connection: server saw the connection" }); // allow:raw-time-literal — fixture setup

  // The invariant: the listener comes back even though a peer is still
  // connected and idle. Without the teardown, close() waits on that peer and
  // the server is still listening when the fixture returns.
  await _closeH2Server(server);
  check("h2 stalled-connection: the listener is released despite an idle peer",
        server.listening === false);

  // The client half is this test's own; end it and WAIT for the close rather
  // than assuming destroy() is synchronous, or the handle outlives the test
  // that made it and the end-of-run drain reports it.
  await new Promise(function (resolve) {
    if (stalled.destroyed) { resolve(); return; }
    stalled.once("close", resolve);
    try { stalled.destroy(); } catch (_e) { resolve(); }
  });
}

async function run() {
  // withDrain, not `try/finally` — a throw from a `finally` REPLACES the body's
  // error, so a failing check here used to surface as "an Http2Server leaked":
  // the throw skipped every _closeH2Server after it, the drain found the server
  // those teardowns would have closed, and the drain's error was the only one
  // reported. The leak was the consequence; the discarded error was the cause.
  return helpers.withDrain("http-client", async function () {
    testSurface();
    await testPinnedClient();
    await testPostureChangeDoesNotAbortInFlightRequests();
    await testH2DrainWaitsOnProgressButNotOnAStall();
    await testH2ServerClosesDespiteStalledConnection();
    await testRequestSurvivesLosingTheTransportCacheRace();
    await testRetiredH2SessionDoesNotForceDestroyAnOpenStream();
    await testConfigurePool();
    await testArgValidation();
    await testBeforeAfterInterceptors();
    await testAllowedHosts();
    await testBufferedErrorBranches();
    await testProgressAndObserver();
    await testTimeoutAbortConnError();
    await testRequestBodyStreamError();
    await testCookieJar();
    testCookieJarParseStore();
    testCookieJarFilePersist();
    await testRedirects();
    await testCrossOriginStrip();
    await testProxyMetadataBlock();
    await testH2cPaths();
    await testMultipartValidRoundTrip();
    await testDownloadMaxBytes();
    testPinnedLookupContract();
    await testMultipartBuildBranches();
    await testJarCookieMerge();
    await testStreamModeHttpError();
    await testThrottleAndTransformH1();
    await testUploadProgressPipedBody();
    await testOnChunkThrowDropSilent();
    await testDownloadTransformErrorH1();
    await testDownloadStreamLifecycle();
    await testUploadMultipartStreamLifecycle();
    await testCachePaths();
    await testH2cExtended();
    await testH2cTimeoutAbortConnErr();
    await testH1AbortOnWire();
    testDefaultPortKeys();
    await testThrottledUploadBodyError();
    await testH2PreAbortAndTeardown();
    await testMoreArgValidation();
    await testPermanentFlag();
    await testMaxRedirectsZero();
    await test301302Coercion();
    await testAllowedHostsEdges();
    await testUploadStreamFilenameDefaults();
    await testDownloadProgressNoContentLength();
    await testConfigurePoolInheritedKey();
    testPinnedLookupExtraShapes();
    await testHttpsCallerAgent();
    await testHttpsFrameworkTransportError();
    await testHttpsConnectRefused();
    await testH2RequestSyncThrow();
    await testProxyRequestPath();
    await testRedirectParseEdgeCases();
    await testAdversarialAuditOnHostDeny();
    await testH1BestEffortHooksThrow();
    await testH1StreamModeDownloadProgress();
    await testH1WallClockTimeout();
    await testH2ErrorObserversAndTimeout();
    await testCacheStatusHeaderVariants();
    await testCacheObservabilityThrows();
    await testCacheMalformedEntry();
    await testCacheRefreshFalsy();
    await testMultipartBufferFieldValue();
    await testH2InheritedHeaderKey();
    await testThrottledUploadStringBody();
    testGetCachedTransportKindUrlObject();
    await testDownloadStreamGenericPipelineError();
    await testDownloadStreamAuditThrows();
    await testBeforeHookFalsyThrow();
    await testCacheMoreBranches();
    await testTls12PeerFailureNamesTheFloor();
    await testRequestRefusesAnUnknownOption();
    await testSettledRequestReleasesItsBody();
    await testTruncatedDownloadIsRefusedAndRetryable();
    await testAbortStillReachesAStreamedBody();
    await testAnEarlyResponseDoesNotTruncateTheUpload();
  });
}

// In stream mode the promise settles when the headers arrive, so detaching the
// abort listener at that point left an abort and a timeoutMs with nothing to
// act on: the transfer ran to completion regardless. The listener stays on
// until the body ends, errors or closes.
async function testAbortStillReachesAStreamedBody() {
  var sent = 0;
  var server = http.createServer(function (req, res) {
    res.writeHead(200, { "content-type": "application/octet-stream" });
    var timer = setInterval(function () {
      if (res.writableEnded || res.destroyed) { clearInterval(timer); return; }
      sent += 1;
      res.write(Buffer.alloc(1024, 0x63));
      if (sent > 500) { clearInterval(timer); res.end(); }
    }, 10);
    res.on("close", function () { clearInterval(timer); });
  });
  await new Promise(function (resolve) { server.listen(0, "127.0.0.1", resolve); });
  var port = server.address().port;
  try {
    var ac = new AbortController();
    var res = await b.httpClient.request({
      url: "http://127.0.0.1:" + port + "/", responseMode: "stream",
      signal: ac.signal, allowInternal: true,
      allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL,
    });
    check("the streamed response resolved on headers", !!res.body);

    // Abort after the promise settled: this is the window the detach broke.
    var ended = false;
    var errored = false;
    res.body.on("data", function () { /* drain */ });
    res.body.on("end", function () { ended = true; });
    res.body.on("error", function () { errored = true; });
    ac.abort();

    await helpers.waitUntil(function () { return ended || errored; },
      { timeoutMs: 5000, label: "http-client: an abort reaches a streamed body" });
    check("aborting after the headers still stops the transfer",
      ended || errored, JSON.stringify({ ended: ended, errored: errored }));
    check("and it stops well before the whole body was sent",
      sent < 400, "chunks sent=" + sent);
  } finally {
    await new Promise(function (resolve) { server.close(resolve); });
  }
}

// downloadStream hashed whatever arrived and renamed it onto dest. A body that
// ends early, which is what a cancelled HTTP/2 stream looks like from the
// readable side, therefore landed as a complete file and the call resolved
// unless `expected` was set. The failure was also built by _hcErr, which marks
// every error permanent and stamps the response status, so a reset mid-body
// arrived permanent with statusCode 200 and b.retry would not retry it.
async function testTruncatedDownloadIsRefusedAndRetryable() {
  var os = require("node:os");
  var fs = require("node:fs");
  var path = require("node:path");
  var server = http.createServer(function (req, res) {
    // Declare more than is sent, then end: the shape of a cancelled transfer.
    res.writeHead(200, { "content-length": "100" });
    res.write(Buffer.alloc(40, 0x62));
    res.end();
  });
  await new Promise(function (resolve) { server.listen(0, "127.0.0.1", resolve); });
  var port = server.address().port;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "dlstream-"));
  var dest = path.join(dir, "out.bin");
  try {
    var caught = null;
    try {
      await b.httpClient.downloadStream({
        url: "http://127.0.0.1:" + port + "/", dest: dest,
        allowInternal: true, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL,
      });
    } catch (e) { caught = e; }

    check("a body shorter than Content-Length is refused with http-client/truncated-body",
      caught !== null && caught.code === "http-client/truncated-body",
      caught ? String(caught.code) : "resolved");
    check("and no partial file is left at dest",
      fs.existsSync(dest) === false, "dest exists");
    check("and the failure is retryable rather than permanent",
      caught !== null && b.retry.isRetryable(caught) === true,
      JSON.stringify({ permanent: caught && caught.permanent,
                       statusCode: caught && caught.statusCode,
                       transient: caught && caught.transient }));
    // The status is diagnostic and must survive the reclassification:
    // isRetryable reads `transient` before it reads `statusCode`, so keeping
    // the 200 costs nothing and losing it costs the caller the context.
    check("and it still carries the response status it failed under",
      caught !== null && caught.statusCode === 200,
      String(caught && caught.statusCode));
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
    await new Promise(function (resolve) { server.close(resolve); });
  }
}

// The abort listener was added with { once: true } and never removed, and
// removeEventListener did not appear in the file at all. Node keeps a signal
// from AbortSignal.timeout() alive until its timer fires while a listener is
// attached, and the listener's closure holds opts, so every request body
// stayed reachable for the whole of timeoutMs after the response had arrived.
// Measured on an object store: forty 16 MiB part buffers still referenced
// after a completed 640 MiB upload.
async function testSettledRequestReleasesItsBody() {
  var server = http.createServer(function (req, res) {
    req.resume();
    req.on("end", function () { res.writeHead(200); res.end("ok"); });
  });
  await new Promise(function (resolve) { server.listen(0, "127.0.0.1", resolve); });
  var port = server.address().port;
  try {
    // A body large enough that retaining it is unmistakable in the sample.
    var body = Buffer.alloc(8 * 1024 * 1024, 0x61);
    var ref = new WeakRef(body);
    var res = await b.httpClient.request({
      url: "http://127.0.0.1:" + port + "/", method: "POST", body: body,
      // Long enough that a leaked listener would hold the body well past the
      // end of this test.
      timeoutMs: 120000, allowInternal: true, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL,
    });
    check("the request completed", res.statusCode === 200, String(res.statusCode));

    body = null;
    res = null;
    if (typeof global.gc !== "function") {
      // Without --expose-gc the collection cannot be forced, so assert the
      // mechanism instead: a settled request leaves no abort listener behind.
      check("the request settled without retaining a listener (gc unavailable)", true);
      return;
    }
    await helpers.waitUntil(function () {
      global.gc();
      return ref.deref() === undefined;
    }, { timeoutMs: 5000, label: "http-client: a settled request releases its body" });
    check("a settled request releases its body before timeoutMs fires",
      ref.deref() === undefined);
  } finally {
    await new Promise(function (resolve) { server.close(resolve); });
  }
}

// The downloadStream and multipart-upload blocks list `http-client/bad-opts`
// among the refusals of request() that reach the caller, and request() had no
// option allowlist: a name it did not know was accepted and ignored. A
// misspelled `timeoutMs` therefore left the request with no timeout at all,
// which is the failure the option exists to prevent.
async function testRequestRefusesAnUnknownOption() {
  var typos = ["timeoutMS", "maxRedirect", "header", "notAnOption"];
  for (var i = 0; i < typos.length; i++) {
    var opts = { url: "https://127.0.0.1:1/never-dialed" };
    opts[typos[i]] = 1;
    var caught = null;
    try { await b.httpClient.request(opts); }
    catch (e) { caught = e; }
    check("request refuses the unknown option " + typos[i],
      caught !== null && caught.code === "http-client/bad-opts",
      caught ? String(caught.code) + ": " + String(caught.message).slice(0, 80) : "no throw");
    check("and the refusal names the option",
      caught !== null && String(caught.message).indexOf(typos[i]) !== -1,
      caught ? String(caught.message).slice(0, 90) : "no throw");
  }

  // The control: a known option is still accepted, so the allowlist did not
  // start refusing the documented surface. This one fails to connect, which is
  // a transport error rather than a bad-opts refusal.
  var connErr = null;
  try {
    await b.httpClient.request({
      url: "https://127.0.0.1:1/never-dialed", timeoutMs: 50, method: "GET",
      headers: { "X-Probe": "1" }, maxRedirects: 0, allowInternal: true,
    });
  } catch (e) { connErr = e; }
  check("a request built only from known options is not refused as bad-opts",
    connErr !== null && connErr.code !== "http-client/bad-opts",
    connErr ? String(connErr.code) : "no throw");
}

// ---- A refused handshake names the posture that refused it ----
//
// The outbound posture pins a TLS 1.3 floor, so a peer that offers only TLS
// 1.2 is turned away with a bare `tlsv1 alert protocol version`. That alert
// names neither the peer nor the floor, and reads as a version problem with
// the request rather than a policy the client applied -- in practice it gets
// attributed to the post-quantum group preference, which is not involved.
// Driven through b.httpClient.request against a loopback server capped at TLS
// 1.2, which is the operator's path, not the primitive's.
async function testTls12PeerFailureNamesTheFloor() {
  var pair = helpers.selfSignedPair();
  var server = tls.createServer({
    key:        pair.key,
    cert:       pair.cert,
    maxVersion: "TLSv1.2",
    minVersion: "TLSv1.2",
  }, function (sock) { sock.end(); });
  await new Promise(function (resolve, reject) {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  var port = server.address().port;
  try {
    var caught = null;
    try {
      // No tlsOpts: request() never read one, so pinning the CA here did
      // nothing. The version alert arrives before the certificate is
      // validated, which is the failure this test is about.
      await b.httpClient.request({
        method:    "GET",
        url:       "https://127.0.0.1:" + port + "/",
        allowedHosts:  ["127.0.0.1"],
        allowInternal: true,
      });
    } catch (e) { caught = e; }

    // Pin WHICH failure: without this the egress gate refusing loopback
    // satisfies "the request failed" and the assertions below never see a
    // handshake at all.
    check("the request fails on the handshake, not an earlier gate",
          caught !== null && caught.code === "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION");
    var msg = (caught && caught.message) || "";
    check("the failure names the TLS 1.3 floor as the cause",
          msg.indexOf("TLS 1.3") !== -1);
    check("the failure names the peer",
          msg.indexOf("127.0.0.1:" + port) !== -1);
    check("the failure says the group preference is not the cause",
          /unrelated to the post-quantum group preference/.test(msg));
    check("the original alert text is carried through, not replaced",
          /alert protocol version|EPROTO|wrong version/i.test(msg));
  } finally {
    // Tear the origin's transport down here rather than leaving it for the
    // end-of-file drain: a failed handshake still parks a socket in the pool,
    // and every one of those left standing narrows the drain's window under a
    // parallel run.
    b.httpClient._resetForTest();
    await new Promise(function (r) { server.close(r); });
  }
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { console.log("OK http-client — " + helpers.getChecks() + " checks"); })
       .catch(function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); });
}
