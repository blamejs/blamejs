// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.mail.server.managesieve — create() opts validation plus command-handler
 * and error-branch tests driven over a real localhost listener (RFC 5804):
 * the wire-protocol dispatch (CAPABILITY / NOOP / STARTTLS / LOGOUT /
 * AUTHENTICATE / HAVESPACE / PUTSCRIPT / LISTSCRIPTS / SETACTIVE / GETSCRIPT /
 * DELETESCRIPT / RENAMESCRIPT) plus its wrong-state / malformed / not-found /
 * backend-failure / rate-limit / idle-timeout branches. Every wire assertion
 * drives the public API over a socket; the STARTTLS upgrade trusts the test
 * CA via `ca:` (never rejectUnauthorized:false).
 *
 * Run standalone: node test/layer-0-primitives/mail-server-managesieve.test.js
 */

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;
var mailServerManageSieve = require("../../lib/mail-server-managesieve");

var nodeNet = require("node:net");
var nodeTls = require("node:tls");

function _stubMailStore() {
  return {
    sieveScripts: {
      put:       async function () { return; },
      list:      async function () { return []; },
      get:       async function () { return null; },
      setActive: async function () { return; },
      delete:    async function () { return; },
      rename:    async function () { return; },
      haveSpace: async function () { return { ok: true }; },
    },
  };
}

function testSurface() {
  check("namespace",   typeof mailServerManageSieve === "object");
  check("create fn",   typeof mailServerManageSieve.create === "function");
  check("error class",
    typeof mailServerManageSieve.MailServerManageSieveError === "function");
}

function testRequiresTlsContext() {
  var threw = null;
  try {
    mailServerManageSieve.create({ mailStore: _stubMailStore() });
  } catch (e) { threw = e; }
  check("create refuses missing tlsContext",
    threw && threw.code === "mail-server-managesieve/no-tls-context");
  check("error message points at b.mail.server.tls.context",
    threw && /b\.mail\.server\.tls\.context/.test(threw.message));
  check("error message names allowPlaintext opt-in",
    threw && /allowPlaintext/.test(threw.message));
}

function testAllowPlaintextOpt() {
  // Explicit allowPlaintext + no tlsContext is accepted (operator
  // opted into plaintext mode + audit emits warning at boot).
  var rv = null;
  try {
    rv = mailServerManageSieve.create({
      mailStore:      _stubMailStore(),
      allowPlaintext: true,
    });
  } catch (e) { rv = e; }
  check("create accepts allowPlaintext=true with no tlsContext",
    rv && typeof rv.listen === "function" && typeof rv.close === "function");
}

function testRequiresMailStore() {
  var threw = null;
  try { mailServerManageSieve.create({ tlsContext: {} }); }
  catch (e) { threw = e; }
  check("create refuses missing mailStore",
    threw && threw.code === "mail-server-managesieve/no-mail-store");
}

function testRequiresMailStoreSieveScripts() {
  var threw = null;
  try { mailServerManageSieve.create({ tlsContext: {}, mailStore: {} }); }
  catch (e) { threw = e; }
  check("create refuses mailStore without sieveScripts",
    threw && threw.code === "mail-server-managesieve/no-mail-store");

  // sieveScripts present but missing the `put` method.
  var threw2 = null;
  try {
    mailServerManageSieve.create({
      tlsContext: {},
      mailStore: { sieveScripts: { list: function () {} } },
    });
  } catch (e) { threw2 = e; }
  check("create refuses sieveScripts without put method",
    threw2 && threw2.code === "mail-server-managesieve/no-mail-store");
}

function testBadBoundsRefused() {
  function expectBad(label, opts) {
    var threw = null;
    try { mailServerManageSieve.create(opts); } catch (e) { threw = e; }
    check(label, threw && (threw.code || "").indexOf("mail-server-managesieve/") === 0);
  }
  expectBad("refuses negative maxLineBytes",
    { tlsContext: {}, mailStore: _stubMailStore(), maxLineBytes: -1 });
  expectBad("refuses Infinity idleTimeoutMs",
    { tlsContext: {}, mailStore: _stubMailStore(), idleTimeoutMs: Infinity });
  expectBad("refuses NaN maxLineBytes",
    { tlsContext: {}, mailStore: _stubMailStore(), maxLineBytes: NaN });
}

function testRefusesNonObjectOpts() {
  var threw = null;
  try { mailServerManageSieve.create(null); } catch (e) { threw = e; }
  check("create refuses null opts",
    threw && (threw.code || "").indexOf("mail-server-managesieve/") === 0);
}

function testHandleSurface() {
  var handle = mailServerManageSieve.create({
    tlsContext: {},
    mailStore:  _stubMailStore(),
  });
  check("handle.listen is a function",  typeof handle.listen === "function");
  check("handle.close is a function",   typeof handle.close === "function");
}

var NUL = String.fromCharCode(0);

// ---- socket read helpers -------------------------------------------------

// A ManageSieve response block ends with a line beginning OK / NO / BYE
// (RFC 5804 §1.2). Data lines (capability tuples, LISTSCRIPTS entries,
// GETSCRIPT literals) begin with `"` or `{`, so the terminal line is
// unambiguous for the fixtures this suite drives.
function _isTerminal(buf) {
  return /(?:^|\r\n)(?:OK|NO|BYE)(?: [^\r\n]*)?\r\n$/.test(buf);
}
function _read(sock) {
  return new Promise(function (resolve) {
    var buf = "";
    function onData(chunk) { buf += chunk.toString("utf8"); if (_isTerminal(buf)) done(); }
    function onClose() { done(); }
    function done() {
      sock.removeListener("data", onData);
      sock.removeListener("close", onClose);
      sock.removeListener("error", onClose);
      resolve(buf);
    }
    sock.on("data", onData);
    sock.once("close", onClose);
    sock.once("error", onClose);
  });
}
// Attach the reader BEFORE writing so no response bytes are missed.
function _cmd(sock, line) {
  var p = _read(sock);
  sock.write(line + "\r\n");
  return p;
}
function _connect(port) {
  var sock = nodeNet.connect(port, "127.0.0.1");
  sock.on("error", function () {});
  return sock;
}
function _b64(s) { return Buffer.from(s, "utf8").toString("base64"); }

// RFC 8314 §3 asks for implicit TLS in preference to the in-band upgrade.
// Without it the only arrangement available is a TLS terminator in front of
// 4190, and behind one the listener is handed a plaintext connection — so it
// cannot see the TLS it is not part of, and every mechanism is refused over
// what it reads as cleartext.
async function testImplicitTls() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "strict", mailStore: _richStore(),
    implicitTls: true,
    auth: {
      mechanisms: ["PLAIN"],
      verify: async function () {
        return { ok: true, actor: { username: "alice", tenantId: "t1" } };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = nodeTls.connect({ port: info.port, host: "127.0.0.1",
    ca: tls.caPem, servername: "localhost" });
  sock.on("error", function () {});
  await new Promise(function (r, j) { sock.once("secureConnect", r); sock.once("error", j); });
  try {
    var banner = await _read(sock);
    check("managesieve implicit TLS: the banner arrives over TLS",
      /"IMPLEMENTATION"/.test(banner), JSON.stringify(banner).slice(0, 200));
    check("managesieve implicit TLS: STARTTLS is not advertised on this port",
      !/"STARTTLS"/.test(banner), JSON.stringify(banner).slice(0, 200));
    check("managesieve implicit TLS: and the command is refused (RFC 8314 §3.3)",
      /^NO /.test(await _cmd(sock, "STARTTLS")));
    // The point of the mode: a mechanism is accepted under `strict`, which a
    // terminator in front of 4190 cannot achieve.
    check("managesieve implicit TLS: AUTHENTICATE succeeds on the implicit session",
      /OK "Authenticated"/.test(
        await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64("\0alice\0pw") + '"')));
  } finally { sock.destroy(); await srv.close(); }
}

// Asking for the mode without a context would serve plaintext on a port an
// operator believes is encrypted, which is the failure the mode exists to
// prevent, inverted.
async function testImplicitTlsRequiresAContext() {
  var threw = null;
  try {
    b.mail.server.managesieve.create({ profile: "permissive", mailStore: _richStore(),
      implicitTls: true, allowPlaintext: true });
  } catch (e) { threw = e; }
  check("managesieve implicit TLS: refused at construction without a tlsContext",
    threw !== null && /implicitTls requires tlsContext/.test(threw.message || ""),
    String(threw && threw.message));
}

// ---- TLS + store fixtures ------------------------------------------------

async function _makeTestTlsContext() {
  var ca = await b.mtlsEngine.generateCa({ name: "managesieve-test-ca" });
  var leaf = await b.mtlsEngine.signClientCert({
    cn: "managesieve.test", caCertPem: ca.caCertPem, caKeyPem: ca.caKeyPem,
    usage: "server", sans: ["DNS:localhost", "IP:127.0.0.1"], validityDays: 1,
  });
  return { ctx: nodeTls.createSecureContext({ key: leaf.key, cert: leaf.cert }), caPem: ca.caCertPem };
}

// A SASL verify that decodes a base64 PLAIN blob (authzid NUL authcid NUL
// passwd) and accepts passwd === "good"; EXTERNAL always succeeds; a
// username of "throw" makes verify reject (exercises the catch path).
function _verify(mech, creds) {
  if (mech === "EXTERNAL") return { ok: true, actor: { username: "ext", tenantId: "t-ext" } };
  var cr = creds.clientResponse;
  if (!cr) return { ok: false };
  var parts = Buffer.from(cr, "base64").toString("utf8").split(NUL);
  if (parts[1] === "throw") throw new Error("verify blew up");
  return parts[2] === "good"
    ? { ok: true, actor: { username: parts[1], tenantId: "t1" } }
    : { ok: false };
}

function _richStore() {
  var listCall = 0;
  return { sieveScripts: {
    put:       async function () { return; },
    list:      async function () {
      listCall += 1;
      // First call returns an array (with an ACTIVE entry + a name that
      // needs quote-escaping); second call returns a non-array to exercise
      // the `Array.isArray(...) ? ... : []` defensive branch.
      return listCall === 1
        ? [{ name: 'a"b', active: true }, { name: "two", active: false }]
        : null;
    },
    get:       async function (actor, name) {
      if (name === "exists") return { body: "keep;\r\n" };   // already CRLF-terminated
      if (name === "nocrlf") return { body: "keep;" };        // server must append CRLF
      return null;                                             // NONEXISTENT
    },
    setActive: async function () { return; },
    delete:    async function () { return; },
    rename:    async function () { return; },
    haveSpace: async function (actor, name) {
      if (name === "full")     return { ok: false, reason: "over quota" };
      if (name === "noreason") return { ok: false };                          // reason-less → "no space" fallback
      return { ok: true };
    },
  } };
}

function _rejectStore(error) {
  function boom() { return Promise.reject(error); }
  return { sieveScripts: {
    put: boom, list: boom, get: boom, setActive: boom, delete: boom, rename: boom, haveSpace: boom,
  } };
}

var VALID_SIEVE   = 'require ["fileinto"];\r\nkeep;\r\n';
var INVALID_SIEVE = 'require ["nope-cap"];\r\nkeep;\r\n';   // unknown capability → safeSieve rejects

// ==========================================================================
// 0. create() guard rails (drive the throw branches directly)
// ==========================================================================
function testCreateValidation() {
  function caught(fn) { try { fn(); return null; } catch (e) { return e; } }
  var e1 = caught(function () { b.mail.server.managesieve.create({ mailStore: _richStore() }); });
  check("create refuses missing tlsContext",   e1 && e1.code === "mail-server-managesieve/no-tls-context");
  var e2 = caught(function () { b.mail.server.managesieve.create({ allowPlaintext: true }); });
  check("create refuses missing mailStore",    e2 && e2.code === "mail-server-managesieve/no-mail-store");
}

// ==========================================================================
// 1. plaintext, no auth: dispatch + wrong-state + malformed + not-found
// ==========================================================================
async function testPlaintextNoAuth() {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    // no auth config → SASL "" advertised, AUTHENTICATE refused as not-configured
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    var greeting = await _read(sock);
    check("greeting emits capability banner", /"IMPLEMENTATION" "blamejs"/.test(greeting));
    check("greeting ends with OK ready",      /OK "blamejs ManageSieve ready"/.test(greeting));
    check("no-auth advertises empty SASL",     /"SASL" ""/.test(greeting));
    check("plaintext listener omits STARTTLS", !/"STARTTLS"/.test(greeting));

    check("CAPABILITY re-emits banner + OK",  /OK "Capability completed"/.test(await _cmd(sock, "CAPABILITY")));
    check("NOOP → OK",                        /OK "NOOP completed"/.test(await _cmd(sock, "NOOP")));
    check("NOOP with tag echoes TAG",         /OK \(TAG "hi"\) "NOOP completed"/.test(await _cmd(sock, 'NOOP "hi"')));
    check("STARTTLS unavailable w/o context", /NO "STARTTLS unavailable/.test(await _cmd(sock, "STARTTLS")));
    check("AUTHENTICATE not configured",      /NO "AUTHENTICATE not configured/.test(await _cmd(sock, 'AUTHENTICATE "EXTERNAL"')));
    check("HAVESPACE before auth refused",    /NO "AUTHENTICATE first"/.test(await _cmd(sock, 'HAVESPACE "s" 100')));
    // A synchronizing literal, because the refusal of a `{N+}` now consumes
    // the N octets RFC 5804 §4 says are already in flight, and this row sends
    // none: a client that announces LITERAL+ and then sends its next command
    // instead is the misbehaving case, not the one under test here.
    check("PUTSCRIPT before auth refused",    /NO "AUTHENTICATE first"/.test(await _cmd(sock, 'PUTSCRIPT "s" {5}')));
    check("unknown verb refused (guard)",     /NO "[^"]*unknown verb/.test(await _cmd(sock, "FLOOP")));
    check("empty command line refused",       /NO "[^"]*empty command line/.test(await _cmd(sock, "")));
    check("LOGOUT → OK + close",              /OK "Logout completed"/.test(await _cmd(sock, "LOGOUT")));
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// ==========================================================================
// Multi-step SASL — a challenge is a round trip, not an authentication failure
// ==========================================================================
//
// The verifier contract lets an operator mechanism ask for another round trip
// with { pending: true, challenge }. ManageSieve called verify once, passed no
// `step`, and dropped a pending verdict into the failure branch — which also
// SPENT the client's authentication-failure budget for a normal round trip.
//
// The `overrides` hook was not an escape either: an operator AUTHENTICATE
// handler that wrote its own challenge never saw the client's reply, because
// _handleLine ran the wire guard before dispatch and rejected the base64 line
// as an unknown verb.
async function testAuthenticateMultiStepChallenge() {
  var calls = [];
  var failures = 0;
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    rateLimit: _countingRateLimit(function () { failures += 1; }),
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        calls.push({ mech: mech, step: creds.step, clientResponse: creds.clientResponse });
        if (calls.length === 1) return { pending: true, challenge: _b64("nonce-42") };
        return creds.clientResponse === _b64("response")
          ? { ok: true, actor: { username: "alice", tenantId: "t1" } }
          : { ok: false };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                             // greeting
    var challenge = await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');
    check("managesieve: a pending verdict writes a challenge, not NO",
          !/^NO /.test(challenge), JSON.stringify(challenge));
    check("managesieve: the challenge is the verifier's, as an RFC 5804 literal",
          challenge.indexOf(_b64("nonce-42")) !== -1, JSON.stringify(challenge));

    var done = await _cmd(sock, '"' + _b64("response") + '"');
    check("managesieve: the client's reply completes the exchange",
          /OK "Authenticated"/.test(done), JSON.stringify(done));
    check("managesieve: verify saw two steps, numbered",
          calls.length === 2 && calls[0].step === 0 && calls[1].step === 1,
          JSON.stringify(calls));
    check("managesieve: the client's base64 reply reached the verifier",
          calls[1].clientResponse === _b64("response"), JSON.stringify(calls[1]));
    check("managesieve: a challenge round trip costs no auth-failure budget",
          failures === 0, String(failures));
    check("managesieve: authenticated after the exchange",
          /OK "Have space"/.test(await _cmd(sock, 'HAVESPACE "s" 100')));
  } finally { sock.destroy(); await srv.close(); }
}

// RFC 5804 §1.2 — a "string" is a quoted string OR a literal (`{N}` / `{N+}`
// followed by N bytes). The initial AUTHENTICATE response accepted both; the
// continuation response accepted only the quoted form, so a client answering a
// challenge with a literal had `{N+}` itself read as the response and its bytes
// read as another one. SASL responses are base64 and can be long, which is
// exactly when a client reaches for the literal form.
async function testAuthenticateContinuationAcceptsALiteralResponse() {
  var calls = [];
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        calls.push(creds.clientResponse);
        if (creds.step === 0) return { pending: true, challenge: _b64("nonce") };
        // The round takes time, as a real verifier does (a directory lookup, a
        // KDF). Without it the response round resolves in a microtask before
        // the literal's terminating CRLF is even delivered, so the terminator
        // is handled AFTER the exchange ended rather than during it — which is
        // why this passed on one machine and failed on another.
        await helpers.passiveObserve(120, "managesieve: literal response round in flight");
        return creds.clientResponse === _b64("response")
          ? { ok: true, actor: { username: "alice", tenantId: "t1" } }
          : { ok: false };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                             // greeting
    await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');

    // Non-synchronizing literal, with the marker and the payload arriving as
    // SEPARATE segments. Writing them back to back lets the kernel coalesce
    // them, and coalesced they took a different path through the drain loop —
    // the container run failed on exactly this while the host run passed. A
    // pause between the writes pins the split arrival rather than leaving it to
    // whichever buffering the machine happens to do.
    var resp = _b64("response");
    var p = _read(sock);
    sock.write("{" + Buffer.byteLength(resp, "utf8") + "+}\r\n");
    await helpers.passiveObserve(60, "managesieve: literal marker arrives alone");
    sock.write(resp);
    // The CRLF that ends the literal's line, in its own segment. This is the
    // arrival the container hit and the host did not: the terminator reaches
    // the drain loop as a line of its own, while the verifier round it belongs
    // to is still in flight. Read as a second response it fails the exchange.
    await helpers.passiveObserve(60, "managesieve: literal terminator arrives alone");
    sock.write("\r\n");
    var done = await p;
    check("managesieve: a LITERAL+ continuation response completes the exchange",
          /OK "Authenticated"/.test(done), JSON.stringify(done));
    check("managesieve: the verifier got the response, not the literal marker",
          calls[1] === resp, JSON.stringify(calls));
  } finally { sock.destroy(); await srv.close(); }
}

// The same terminator, on the other path that reads a literal. The SASL path
// consumes the CRLF that ends the line the literal sat on; PUTSCRIPT did not,
// so the next pass read it as an EMPTY line and refused it — after the script
// had already been accepted. Two replies to one command, and a client that
// reads one reply per command spends the rest of the session one reply behind,
// attributing every answer to the command before it.
//
// Both arrivals are driven: the terminator coalesced with the payload, and the
// terminator alone in a later segment. Which one happens is a property of the
// network, so a fix that handles only the buffered case leaves the other live.
//
// RFC 5804 §2.1 also allows the initial response inline. The listener took the
// literal form and silently discarded the quoted one, answering a conforming
// client as though it had said nothing.
// The sibling of the IMAP gap. This listener documents the same minimum body
// rate and builds the same limiter, and never asked it either — so a PUTSCRIPT
// literal trickled a byte at a time held a connection for as long as the peer
// liked, the idle timeout being reset by every byte that arrived. Slower to
// burn than the IMAP one because PUTSCRIPT requires authentication first, but
// the same shape.
//
// A limiter whose floor is unreachable in a fast test is substituted, so this
// does not spend the ten-second grace window to reach the branch. What is
// pinned is that the listener ASKS.
async function testPutscriptBelowTheByteRateFloorIsClosed() {
  var asked = [];
  var real = b.mail.server.rateLimit.create({});
  var starving = {};
  Object.keys(real).forEach(function (k) {
    starving[k] = typeof real[k] === "function"
      ? function () { return real[k].apply(real, arguments); }
      : real[k];
  });
  starving.bodyRateStarved = function (bytes, elapsedMs) {
    asked.push({ bytes: bytes, elapsedMs: elapsedMs });
    return true;
  };

  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: { mechanisms: ["PLAIN"], verify: _verify },
    rateLimit: starving,
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  // Read every byte directly rather than through the one-reply-per-command
  // helper: the interesting sequence has a command that draws NO reply (a
  // non-synchronizing opener) followed by an unsolicited refusal, which a
  // reader expecting one answer per command cannot line up.
  var said = "";
  sock.on("data", function (c) { said += c.toString("utf8"); });
  var closed = false;
  sock.on("close", function () { closed = true; });
  try {
    await helpers.passiveObserve(200, "managesieve: greeting settles");                                 // allow:raw-time-literal — let the capability banner land
    sock.write('AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"\r\n');
    await helpers.waitUntil(function () { return /OK "Authenticated"/.test(said); }, {
      timeoutMs: 5000, label: "managesieve: [setup] the probe connection authenticates",                // allow:raw-time-literal — test-only cap
    });

    // Control on the setup: a COMPLETE PUTSCRIPT must succeed here, or an
    // assertion about a partial one is measuring the wrong thing.
    said = "";
    sock.write('PUTSCRIPT "ok" {5+}\r\nkeep;\r\n');                                                     // allow:raw-byte-literal — 5-byte script
    await helpers.waitUntil(function () { return /OK "PUTSCRIPT completed"/.test(said); }, {
      timeoutMs: 5000, label: "managesieve: [setup] a complete PUTSCRIPT is accepted",                  // allow:raw-time-literal — test-only cap
    });

    // An opener whose payload never arrives, then one byte. What is pinned is
    // that the listener ASKS the limiter about the rate — it never did, which
    // is the whole defect — and that a starved verdict ends the connection
    // rather than being noted and ignored.
    said = "";
    sock.write('PUTSCRIPT "slow" {64+}\r\n');                                                           // allow:raw-byte-literal — 64-byte literal, none sent
    await helpers.passiveObserve(150, "managesieve: the literal window opens");                         // allow:raw-time-literal — let the opener be parsed
    sock.write("k");
    await helpers.waitUntil(function () { return asked.length >= 1; }, {
      timeoutMs: 5000, label: "managesieve byte-rate floor: the limiter is asked",                      // allow:raw-time-literal — test-only cap
    });
    check("managesieve: the listener asks the limiter about a literal's rate",
          asked.length >= 1, String(asked.length));
    check("managesieve: the bytes reported include the chunk under judgement",
          asked[0] && asked[0].bytes >= 1, JSON.stringify(asked[0]));
    await helpers.waitUntil(function () { return closed; }, {
      timeoutMs: 5000, label: "managesieve byte-rate floor: connection closed",                         // allow:raw-time-literal — test-only cap
    });
    check("managesieve: a literal below the rate floor closes the connection", closed);
    check("managesieve: and says why before closing",
          /below the minimum rate/.test(said), JSON.stringify(said.slice(0, 140)));

    // The PRE-AUTHENTICATION transfer, which is the one that matters most and
    // the one a guard watching only the script literal misses: an AUTHENTICATE
    // initial response is tracked on pendingAuth, not pendingLiteral, so it
    // could be trickled by a peer that has proved nothing.
    asked.length = 0;
    var sock2 = _connect(info.port);
    var closed2 = false;
    // A data listener, or the socket never flows and the close it is waiting
    // for cannot arrive.
    var said2 = "";
    sock2.on("data", function (c) { said2 += c.toString("utf8"); });
    sock2.on("close", function () { closed2 = true; });
    try {
      await helpers.passiveObserve(200, "managesieve: second greeting settles");                        // allow:raw-time-literal — let the banner land
      sock2.write('AUTHENTICATE "PLAIN" {64+}\r\n');                                                    // allow:raw-byte-literal — 64-byte initial response, none sent
      await helpers.passiveObserve(150, "managesieve: the auth literal window opens");                  // allow:raw-time-literal — let the opener be parsed
      sock2.write("z");
      await helpers.waitUntil(function () { return asked.length >= 1; }, {
        timeoutMs: 5000, label: "managesieve: the auth literal is rate-checked too",                    // allow:raw-time-literal — test-only cap
      });
      check("managesieve: an unauthenticated AUTHENTICATE literal is rate-checked",
            asked.length >= 1, String(asked.length));
      await helpers.waitUntil(function () { return closed2; }, {
        timeoutMs: 5000, label: "managesieve: the pre-auth trickle is closed",                          // allow:raw-time-literal — test-only cap
      });
      check("managesieve: and a peer that has proved nothing is disconnected", closed2);
      check("managesieve: the pre-auth refusal says why too",
            /below the minimum rate/.test(said2), JSON.stringify(said2.slice(0, 140)));
    } finally { try { sock2.destroy(); } catch (_e) { /* already gone */ } }
  } finally { try { sock.destroy(); } catch (_e) { /* already gone */ } await srv.close(); }
}

async function testPutscriptLiteralAnswersExactlyOnce() {
  var seen = [];
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["PLAIN"],
      // The shared PLAIN verifier, recorded rather than replaced. One that
      // accepted anything could not tell a delivered initial response from a
      // discarded one, and which of those happened is the whole question.
      verify: function (mech, creds) {
        seen.push(creds.clientResponse);
        return _verify(mech, creds);
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  // Every byte the server sends, so a SECOND reply to one command is visible.
  // Reading until the first terminal line cannot see it: the extra reply is
  // still in flight and gets attributed to whatever is read next, which is
  // exactly the damage.
  var all = "";
  sock.on("data", function (c) { all += c.toString("utf8"); });
  function repliesSince(mark) {
    return all.slice(mark).split("\r\n")
      .filter(function (l) { return /^(OK|NO|BYE)\b/.test(l); }).length;
  }
  try {
    await _read(sock);                                                              // greeting
    var ir = _b64(NUL + "alice" + NUL + "good");
    var authed = await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + ir + '"');
    check("managesieve: a QUOTED initial response authenticates",
          /OK "Authenticated"/.test(authed), JSON.stringify(authed));
    check("managesieve: the quoted initial response reached the verifier",
          seen.length === 1 && seen[0] === ir, JSON.stringify(seen));

    // The declared size counts the PAYLOAD only. The CRLF that follows ends
    // the line the literal sat on and is outside the count (RFC 5804 §4) —
    // declaring a size that includes it makes the listener consume the
    // terminator as payload and wait for more, which is a test that can never
    // see the defect it was written for.
    var body = "keep;";
    // Coalesced arrival: marker, payload and terminator in one write.
    var mark = all.length;
    var one = await _cmd(sock,
      'PUTSCRIPT "one" {' + Buffer.byteLength(body, "utf8") + '+}\r\n' + body);
    check("managesieve: PUTSCRIPT with a coalesced literal is accepted",
          /OK "PUTSCRIPT completed"/.test(one), JSON.stringify(one));
    await helpers.passiveObserve(150, "managesieve: no second reply to a coalesced PUTSCRIPT");
    check("managesieve: a coalesced PUTSCRIPT draws exactly one reply",
          repliesSince(mark) === 1, JSON.stringify(all.slice(mark)));

    // Split arrival: the terminator in its own segment.
    mark = all.length;
    var p = _read(sock);
    sock.write('PUTSCRIPT "two" {' + Buffer.byteLength(body, "utf8") + '+}\r\n');
    await helpers.passiveObserve(60, "managesieve: putscript literal marker arrives alone");
    sock.write(body);
    await helpers.passiveObserve(60, "managesieve: putscript literal terminator arrives alone");
    sock.write("\r\n");
    var two = await p;
    check("managesieve: PUTSCRIPT with a split literal is accepted",
          /OK "PUTSCRIPT completed"/.test(two), JSON.stringify(two));
    await helpers.passiveObserve(150, "managesieve: no second reply to a split PUTSCRIPT");
    check("managesieve: a split PUTSCRIPT draws exactly one reply",
          repliesSince(mark) === 1, JSON.stringify(all.slice(mark)));

    // The session is still aligned: a following command draws its own single
    // answer, which is the property an extra reply destroys.
    mark = all.length;
    await _cmd(sock, 'HAVESPACE "three" 10');
    await helpers.passiveObserve(150, "managesieve: the next command is answered once");
    check("managesieve: the session stays aligned for the next command",
          repliesSince(mark) === 1, JSON.stringify(all.slice(mark)));
  } finally { sock.destroy(); await srv.close(); }
}

// The backlog bound counts what is WAITING to be executed. A LITERAL+ payload
// is not waiting: it belongs to the command whose opener announced it, and the
// profile's own script cap is what says whether it is too big. Reading only
// `state.pendingLiteral` misses this, because a client that puts the opener
// and the payload in one write has not made the literal pending yet — so a
// script well inside the profile cap is refused for how the write was chunked,
// which is the difference between two clients sending identical bytes.
async function testCoalescedLiteralPlusIsNotChargedToTheBacklog() {
  var tls  = await _makeTestTlsContext();
  var put  = [];
  var store = _richStore();
  store.sieveScripts.put = async function (actor, name, bodyText) {
    put.push({ name: name, script: bodyText });
  };
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: store,
    // maxPipelinedBytes is (maxLineBytes + 2) * 8 = 8208, and the permissive
    // script cap is 1 MiB, so a 32 KiB script sits between the two: legal to
    // the guard, over the backlog bound if the bound charges it.
    maxLineBytes: 1024,
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                              // greeting
    await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"');

    var body = "";
    while (Buffer.byteLength(body, "utf8") < 32 * 1024) body += "keep;\r\n";
    var size = Buffer.byteLength(body, "utf8");
    check("managesieve: the fixture script is over the backlog bound",
          size > (1024 + 2) * 8, String(size));

    // One write: opener, payload and terminator together, which is what a
    // client sending a LITERAL+ without waiting actually produces.
    var reply = await _cmd(sock, 'PUTSCRIPT "big" {' + size + '+}\r\n' + body.slice(0, -2));
    check("managesieve: a coalesced LITERAL+ script inside the profile cap is accepted",
          /OK "PUTSCRIPT completed"/.test(reply), JSON.stringify(reply.slice(0, 120)));
    check("managesieve: the whole script reached the store",
          put.length === 1 && Buffer.byteLength(put[0].script, "utf8") === size,
          JSON.stringify(put.length && Buffer.byteLength(put[0].script, "utf8")));

    // The bound still holds for data that IS waiting: pipelined commands
    // behind the literal are charged, so the exemption covers the declared
    // payload and nothing else.
    var pad = "";
    while (Buffer.byteLength(pad, "utf8") < (1024 + 2) * 8) pad += 'HAVESPACE "x" 1\r\n';
    var refused = await _cmd(sock,
      'PUTSCRIPT "big2" {' + size + '+}\r\n' + body.slice(0, -2) + "\r\n" + pad.slice(0, -2));
    check("managesieve: commands pipelined behind a literal are still bounded",
          /NO "Too much pipelined data/.test(refused), JSON.stringify(refused.slice(0, 160)));
  } finally { sock.destroy(); await srv.close(); }
}

// A literal carries octets. Decoding one that is not UTF-8 substitutes a
// replacement character for each byte it cannot read, so the script that gets
// validated and stored is a repaired copy of the one that arrived -- longer
// than the announced count, under an OK reply, with nothing saying it changed.
async function testAScriptThatIsNotUtf8IsRefusedNotRepaired() {
  var tls = await _makeTestTlsContext();
  var put = [];
  var store = _richStore();
  store.sieveScripts.put = async function (actor, name, bodyText) {
    put.push({ name: name, script: bodyText });
  };
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: store,
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                              // greeting
    await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"');

    // A lone 0xFF inside a comment: valid Sieve once decoded, and not
    // decodable as UTF-8. Built as bytes so the file itself stays ASCII.
    var head = Buffer.from("# ", "utf8");
    var bad  = Buffer.from([0xFF]);
    var tail = Buffer.from("\r\nkeep;\r\n", "utf8");
    var body = Buffer.concat([head, bad, tail]);

    var p = _read(sock);
    sock.write('PUTSCRIPT "bad" {' + body.length + '+}\r\n');
    sock.write(body);
    sock.write("\r\n");
    var reply = await p;

    check("managesieve: a script that is not UTF-8 is refused",
          /NO /.test(reply) && !/PUTSCRIPT completed/.test(reply),
          JSON.stringify(reply.slice(0, 160)));
    check("managesieve: and no repaired copy reaches the store",
          put.length === 0, JSON.stringify(put.length));

    // The session is still usable: the refusal is this command's answer, not
    // the connection's.
    var ok = await _cmd(sock, 'PUTSCRIPT "good" {7+}\r\nkeep;\r\n');
    check("managesieve: a UTF-8 script after the refusal still stores",
          /OK "PUTSCRIPT completed"/.test(ok), JSON.stringify(ok.slice(0, 160)));
    check("managesieve: and it stores byte-for-byte what was sent",
          put.length === 1 && put[0].script === "keep;\r\n",
          JSON.stringify(put.length && put[0].script));
  } finally { sock.destroy(); await srv.close(); }
}

// The same decode on the other literal this listener takes. A SASL token is
// base64, which is ASCII, so the replacement character's own bytes fall outside
// the alphabet and are dropped when the token is decoded: a response carrying
// an undecodable byte reaches the verifier as the response without it. Two
// different things on the wire become one credential.
async function testASaslResponseThatIsNotUtf8IsRefused() {
  var tls = await _makeTestTlsContext();
  var seen = [];
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["PLAIN"],
      verify: function (mech, creds) { seen.push(creds.clientResponse); return _verify(mech, creds); },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                              // greeting
    var good = _b64(NUL + "alice" + NUL + "good");
    var token = Buffer.concat([
      Buffer.from(good, "utf8"),
      Buffer.from([0xFF]),                                                          // dropped by a base64 decode
    ]);

    var p = _read(sock);
    sock.write('AUTHENTICATE "PLAIN" {' + token.length + '+}\r\n');
    sock.write(token);
    sock.write("\r\n");
    var reply = await p;

    check("managesieve: a SASL response that is not UTF-8 is refused",
          /NO /.test(reply) && !/Authenticated/.test(reply), JSON.stringify(reply.slice(0, 160)));
    check("managesieve: and the repaired token never reaches the verifier",
          seen.length === 0, JSON.stringify(seen));
  } finally { sock.destroy(); await srv.close(); }
}

// The exemption is for a payload the listener would actually collect. Reading
// it off the `{N+}` a line ends with instead lets any line shaped like a
// command claim one, and the bound is then satisfied by bytes no handler will
// ever read: `BOGUS {N+}` is refused as an unknown verb, so its declared
// payload is queue like everything else.
async function testABogusOpenerBuysNoExemption() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    maxLineBytes: 1024,
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                              // greeting
    await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"');

    var junk = Buffer.alloc(32 * 1024, 0x61).toString("utf8");
    var reply = await _cmd(sock, "BOGUS {" + junk.length + "+}\r\n" + junk);
    check("managesieve: a payload behind an unknown verb is charged to the backlog",
          /NO "Too much pipelined data/.test(reply), JSON.stringify(reply.slice(0, 160)));
  } finally { sock.destroy(); await srv.close(); }
}

// The exemption does not ask whether the session is authenticated, because a
// peer may pipeline AUTHENTICATE and PUTSCRIPT in one write and the script
// would then be judged against the state as it stood before the login. It
// gives nothing away: a PUTSCRIPT the reader refuses never opens its literal,
// so the bytes queued behind it are charged on the next read.
async function testAPipelinedLoginCarriesTheLiteralBehindIt() {
  var tls = await _makeTestTlsContext();
  var put = [];
  var store = _richStore();
  store.sieveScripts.put = async function (actor, name, bodyText) {
    put.push({ name: name, script: bodyText });
  };
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: store,
    maxLineBytes: 1024,
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var sock2 = null;
  try {
    await _read(sock);                                                              // greeting
    var body = "";
    while (Buffer.byteLength(body, "utf8") < 32 * 1024) body += "keep;\r\n";
    var size = Buffer.byteLength(body, "utf8");

    var seen = "";
    sock.on("data", function (c) { seen += c.toString("utf8"); });
    sock.write('AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"\r\n' +
               'PUTSCRIPT "big" {' + size + '+}\r\n' + body.slice(0, -2) + "\r\n");
    await helpers.waitUntil(function () { return /PUTSCRIPT completed|NO /.test(seen); },
      { timeoutMs: 5000, label: "managesieve: pipelined login then literal answered" });
    check("managesieve: a script pipelined behind the login that authorizes it is not refused",
          /OK "PUTSCRIPT completed"/.test(seen) && !/Too much pipelined data/.test(seen),
          JSON.stringify(seen.slice(-200)));
    check("managesieve: and the whole script reached the store",
          put.length === 1 && Buffer.byteLength(put[0].script, "utf8") === size,
          JSON.stringify(put.length && Buffer.byteLength(put[0].script, "utf8")));

    // The same script with no login in front of it is refused, and its payload
    // is not collected.
    sock2 = _connect(info.port);
    await _read(sock2);                                                             // greeting
    var reply = await _cmd(sock2,
      'PUTSCRIPT "big" {' + size + '+}\r\n' + body.slice(0, -2));
    check("managesieve: an unauthenticated PUTSCRIPT is refused, not collected",
          /NO "AUTHENTICATE first"/.test(reply) && !/PUTSCRIPT completed/.test(reply),
          JSON.stringify(reply.slice(0, 160)));
    check("managesieve: and nothing more reached the store",
          put.length === 1, JSON.stringify(put.length));
    // The octets behind a refused `{N+}` opener are consumed as the literal
    // they were announced to be, and discarded. Leaving them in the queue is
    // what let them be parsed as commands, and the pipeline cap was the only
    // thing bounding them; the discard is bounded by the profile's literal
    // cap, the body-rate window and the literal deadline, and anything the
    // client sends beyond the announced count is charged as ordinary queue.
    check("managesieve: the payload behind a refused opener is consumed, not parsed",
          !/PUTSCRIPT completed/.test(reply) && put.length === 1,
          JSON.stringify(reply.slice(0, 240)));
  } finally { sock.destroy(); if (sock2) sock2.destroy(); await srv.close(); }
}

// A continuation literal declares its own size, and the client declaring it is
// unauthenticated. Without a bound, `{999999999+}` makes the listener collect
// attacker bytes toward a gigabyte per connection. The quoted form of the same
// response is already bound by maxLineBytes, so the literal form is bound by
// the same number: which representation the client picks must not change what
// it may cost.
async function testAuthenticateContinuationLiteralIsBounded() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    maxLineBytes: 4096,
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        if (creds.step === 0) return { pending: true, challenge: _b64("nonce") };
        return { ok: false };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');
    var refused = await _cmd(sock, "{999999999+}");
    check("managesieve: an oversize continuation literal is refused",
          /^NO /.test(refused), JSON.stringify(refused));
    check("managesieve: the refusal names the cap",
          /cap|too long/i.test(refused), JSON.stringify(refused));
    // One exchange, one bound: the continuation uses the same SASL-token cap
    // the guard applies to the initial response, not a second number.
    check("managesieve: the cap is the guard's SASL-token cap",
          refused.indexOf(String(
            require("../../lib/guard-managesieve-command.js").MAX_SASL_TOKEN_BYTES)) !== -1,
          JSON.stringify(refused));
  } finally { sock.destroy(); await srv.close(); }

  // Control: a literal within the cap still works, so the bound is a bound and
  // not a refusal of the literal form altogether.
  var srv2 = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    maxLineBytes: 4096,
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        if (creds.step === 0) return { pending: true, challenge: _b64("nonce") };
        return creds.clientResponse === _b64("response")
          ? { ok: true, actor: { username: "alice" } } : { ok: false };
      },
    },
  });
  var info2 = await srv2.listen({ port: 0, address: "127.0.0.1" });
  var sock2 = _connect(info2.port);
  try {
    await _read(sock2);
    await _cmdChallenge(sock2, 'AUTHENTICATE "CRAM-STYLE"');
    var resp = _b64("response");
    var p = _read(sock2);
    sock2.write("{" + Buffer.byteLength(resp, "utf8") + "+}\r\n");
    sock2.write(resp + "\r\n");
    check("managesieve control: a literal within the cap still authenticates",
          /OK "Authenticated"/.test(await p));
  } finally { sock2.destroy(); await srv2.close(); }
}

// A client can put several lines in one TCP segment. The drain loop dispatches
// them one after another without awaiting, so two SASL responses arriving
// together each started a verifier call at the SAME step: concurrent rounds,
// out-of-order results, and a later response able to complete authentication
// before the challenge for it had been issued.
async function testPipelinedSaslResponsesAreRefusedNotRaced() {
  var concurrent = 0;
  var maxConcurrent = 0;
  var steps = [];
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        steps.push(creds.step);
        concurrent += 1;
        if (concurrent > maxConcurrent) maxConcurrent = concurrent;
        // A verifier that takes time, as a real one does (a directory lookup, a
        // KDF). The race only exists while a round is in flight, so the delay
        // is the condition under test rather than a wait for one.
        await helpers.passiveObserve(40, "managesieve: SASL verifier round in flight");
        concurrent -= 1;
        if (creds.step === 0) return { pending: true, challenge: _b64("nonce") };
        return { ok: true, actor: { username: "alice" } };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');

    // Both responses in one write: the listener sees them in one chunk.
    var p = _read(sock);
    sock.write('"' + _b64("first") + '"\r\n"' + _b64("second") + '"\r\n');
    await p;
    await helpers.passiveObserve(200, "managesieve: pipelined SASL settles");

    check("managesieve: no two verifier rounds run at once",
          maxConcurrent === 1, "peak concurrency " + maxConcurrent);
    check("managesieve: no two rounds share a step number",
          steps.length === new Set(steps).size, JSON.stringify(steps));
  } finally { sock.destroy(); await srv.close(); }
}

// And the synchronizing form, where the server must invite the bytes first.
async function testAuthenticateContinuationAcceptsASynchronizingLiteral() {
  var calls = [];
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        calls.push(creds.clientResponse);
        if (creds.step === 0) return { pending: true, challenge: _b64("nonce") };
        return creds.clientResponse === _b64("response")
          ? { ok: true, actor: { username: "alice", tenantId: "t1" } }
          : { ok: false };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');

    var resp = _b64("response");
    var pCont = _read(sock);
    sock.write("{" + Buffer.byteLength(resp, "utf8") + "}\r\n");
    check("managesieve: a synchronizing continuation literal is invited with OK",
          /^OK\r\n$/.test(await pCont), JSON.stringify(await pCont));
    var pDone = _read(sock);
    sock.write(resp + "\r\n");
    var done = await pDone;
    check("managesieve: the invited bytes complete the exchange",
          /OK "Authenticated"/.test(done), JSON.stringify(done));
    check("managesieve: the verifier got the response bytes",
          calls[1] === resp, JSON.stringify(calls));
  } finally { sock.destroy(); await srv.close(); }
}

// The control: a genuinely failed multi-step exchange must still spend the
// budget, or "no failure counted" above would only mean the counter is dead.
async function testAuthenticateMultiStepFailureStillCounts() {
  var failures = 0;
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    rateLimit: _countingRateLimit(function () { failures += 1; }),
    auth: {
      mechanisms: ["CRAM-STYLE"],
      verify: async function (mech, creds) {
        if (creds.step === 0) return { pending: true, challenge: "" };
        return { ok: false };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    await _cmdChallenge(sock, 'AUTHENTICATE "CRAM-STYLE"');
    var bad = await _cmd(sock, '"' + _b64("wrong") + '"');
    check("managesieve: a wrong response to the challenge is NO",
          /NO "Authentication failed"/.test(bad), JSON.stringify(bad));
    check("managesieve: and it DOES spend the auth-failure budget",
          failures === 1, String(failures));
  } finally { sock.destroy(); await srv.close(); }
}

// A challenge composed from client input (as SCRAM and CRAM do with the
// client's nonce) must not be able to end the line it is written on.
async function testAuthenticateChallengeCannotInjectALine() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: _richStore(),
    auth: {
      mechanisms: ["EVIL"],
      verify: async function () {
        return { pending: true, challenge: 'abc\r\nOK "Authenticated"' };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    var reply = await _cmd(sock, 'AUTHENTICATE "EVIL"');
    check("managesieve: a challenge carrying CRLF is refused, not written",
          /^NO /.test(reply), JSON.stringify(reply));
    check("managesieve: the smuggled OK never reaches the client",
          reply.indexOf('OK "Authenticated"') === -1, JSON.stringify(reply));
    check("managesieve: the failed exchange releases the connection",
          /NO "AUTHENTICATE first"/.test(await _cmd(sock, 'HAVESPACE "s" 100')));
  } finally { sock.destroy(); await srv.close(); }
}

// _read resolves on an OK / NO / BYE line, and an RFC 5804 SASL challenge is
// neither: it is a literal, `{N}\r\n<N bytes>\r\n`. This reader resolves once
// that literal is complete, so a test can await the challenge itself.
function _readChallenge(sock) {
  return new Promise(function (resolve) {
    var buf = "";
    function complete() {
      var m = /^\{(\d+)\}\r\n/.exec(buf);                                          // allow:regex-no-length-cap — anchored count prefix on test-fixture input
      if (!m) return /^NO /.test(buf) && /\r\n$/.test(buf);                        // a refusal is also a complete answer
      return Buffer.byteLength(buf, "utf8") >= m[0].length + Number(m[1]) + 2;
    }
    function onData(chunk) { buf += chunk.toString("utf8"); if (complete()) done(); }
    function done() {
      sock.removeListener("data", onData);
      sock.removeListener("close", done);
      sock.removeListener("error", done);
      resolve(buf);
    }
    sock.on("data", onData);
    sock.once("close", done);
    sock.once("error", done);
  });
}
function _cmdChallenge(sock, line) {
  var p = _readChallenge(sock);
  sock.write(line + "\r\n");
  return p;
}

// The real rate limiter with noteAuthFailure counted — wrapping the shipped
// handle keeps every other method exactly as the listener meets it.
function _countingRateLimit(onFailure) {
  var real = b.mail.server.rateLimit.create({});
  var wrapper = {};
  Object.keys(real).forEach(function (k) {
    wrapper[k] = typeof real[k] === "function"
      ? function () { return real[k].apply(real, arguments); }
      : real[k];
  });
  wrapper.noteAuthFailure = function (ip) { onFailure(); return real.noteAuthFailure(ip); };
  return wrapper;
}

// ==========================================================================
// 2. STARTTLS upgrade + AUTHENTICATE state machine over TLS (strict)
// ==========================================================================
// A certificate renews every 60 to 90 days on any automated CA. The four
// sibling listeners read opts.tlsContext at the point they need it, so a
// consumer installing an accessor gets the renewed context on the next
// connection. This one captured it at create(), which called the accessor
// exactly once and then served the boot certificate for the life of the
// process — while the watcher fired and the context rebuilt, so every piece of
// surrounding evidence said rotation was working.
async function testTlsContextIsReadPerConnectionNotCaptured() {
  var first  = await _makeTestTlsContext();
  var second = await _makeTestTlsContext();
  var current = first;
  var reads = 0;

  async function _starttlsAgainst(port, caPem) {
    var sock = _connect(port);
    await _read(sock);
    await _cmd(sock, "STARTTLS");
    var tsock = nodeTls.connect({ socket: sock, ca: caPem, servername: "localhost" });
    tsock.on("error", function () {});
    var ok = await new Promise(function (resolve) {
      tsock.once("secureConnect", function () { resolve(true); });
      tsock.once("error", function () { resolve(false); });
    });
    try { tsock.destroy(); } catch (_e) { /* closing */ }
    try { sock.destroy(); } catch (_e) { /* closing */ }
    return ok;
  }

  var srv = b.mail.server.managesieve.create({
    get tlsContext() { reads += 1; return current.ctx; },
    profile: "strict", mailStore: _richStore(),
    auth: { mechanisms: ["PLAIN"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  try {
    check("managesieve: the boot certificate is served",
      (await _starttlsAgainst(info.port, first.caPem)) === true);

    // Rotate. Nothing is swapped on the listener and no reload hook runs — a
    // renewal only changes what the accessor returns.
    current = second;

    check("managesieve: a rotated certificate reaches the next connection",
      (await _starttlsAgainst(info.port, second.caPem)) === true);

    // Control. Without this the check above would pass on a listener still
    // serving the first certificate, since a client trusting the new CA and a
    // client trusting the old one are only distinguishable by which one FAILS.
    check("managesieve: and the superseded certificate is no longer accepted",
      (await _starttlsAgainst(info.port, first.caPem)) === false);

    check("managesieve: the context accessor is consulted per connection, not once",
      reads > 1, "accessor read " + reads + " time(s)");
  } finally {
    await srv.close();
  }
}

async function testStartTlsAndAuth() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "strict", mailStore: _richStore(),
    auth: { mechanisms: ["PLAIN", "EXTERNAL"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var tsock = null;
  try {
    var greeting = await _read(sock);
    check("strict+TLS advertises STARTTLS",   /"STARTTLS"/.test(greeting));
    check("advertises configured SASL mechs",  /"SASL" "PLAIN EXTERNAL"/.test(greeting));

    check("PLAIN pre-TLS refused (cleartext)", /NO "[^"]*cleartext/.test(await _cmd(sock, 'AUTHENTICATE "PLAIN"')));
    check("STARTTLS → begin negotiation",      /OK "Begin TLS negotiation now"/.test(await _cmd(sock, "STARTTLS")));

    tsock = nodeTls.connect({ socket: sock, ca: tls.caPem, servername: "localhost" });
    tsock.on("error", function () {});
    await new Promise(function (r, j) { tsock.once("secureConnect", r); tsock.once("error", j); });

    check("post-TLS re-emits caps + success",  /OK "TLS negotiation successful"/.test(await _read(tsock)));
    check("STARTTLS again refused (already)",   /NO "STARTTLS already negotiated"/.test(await _cmd(tsock, "STARTTLS")));
    check("mechanism not advertised refused",   /NO "Mechanism 'SCRAM-SHA-256' not advertised"/.test(await _cmd(tsock, 'AUTHENTICATE "SCRAM-SHA-256"')));
    check("PLAIN w/o initial-response fails",    /NO "Authentication failed"/.test(await _cmd(tsock, 'AUTHENTICATE "PLAIN"')));

    // Synchronizing literal IR (bad creds) — server sends a bare OK
    // continuation, then we stream the IR in two chunks to exercise the
    // partial-literal drain branch.
    var badIr = Buffer.from(_b64(NUL + "alice" + NUL + "bad"), "utf8");
    var pCont = _read(tsock);
    tsock.write('AUTHENTICATE "PLAIN" {' + badIr.length + '}\r\n');
    check("sync literal → OK continuation",     /^OK\r\n$/.test(await pCont));
    var pAuth = _read(tsock);
    tsock.write(badIr.subarray(0, 3));
    await helpers.passiveObserve(40, "managesieve: auth-IR partial drain");
    tsock.write(badIr.subarray(3));
    check("bad creds → Authentication failed",  /NO "Authentication failed"/.test(await pAuth));

    // Non-synchronizing literal IR (LITERAL+, good creds) → success.
    var goodIr = Buffer.from(_b64(NUL + "alice" + NUL + "good"), "utf8");
    var pOk = _read(tsock);
    tsock.write('AUTHENTICATE "PLAIN" {' + goodIr.length + '+}\r\n');
    tsock.write(goodIr);
    check("LITERAL+ good creds authenticates",  /OK "Authenticated"/.test(await pOk));

    check("AUTHENTICATE after auth refused",    /NO "[^"]*NOT-AUTHENTICATED"/.test(await _cmd(tsock, 'AUTHENTICATE "PLAIN"')));
    check("HAVESPACE over TLS → Have space",     /OK "Have space"/.test(await _cmd(tsock, 'HAVESPACE "s" 100')));
    check("post-auth CAPABILITY omits STARTTLS", !/"STARTTLS"/.test(await _cmd(tsock, "CAPABILITY")));
    check("LOGOUT over TLS → OK",                /OK "Logout completed"/.test(await _cmd(tsock, "LOGOUT")));
  } finally { if (tsock) tsock.destroy(); sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 2b. STARTTLS handshake failure → starttls_handshake_failed + close
// ==========================================================================
async function testStartTlsHandshakeFailure() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "strict", mailStore: _richStore(),
    auth: { mechanisms: ["PLAIN"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock); // greeting
    check("STARTTLS → begin negotiation",       /OK "Begin TLS negotiation now"/.test(await _cmd(sock, "STARTTLS")));
    var closed = false;
    sock.once("close", function () { closed = true; });
    // Feed bytes that are not a valid TLS ClientHello → the server's
    // TLSSocket handshake errors → onError → close.
    sock.write(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]));
    await helpers.waitUntil(function () { return closed; },
      { timeoutMs: 5000, label: "managesieve: STARTTLS handshake-failure closes connection" });
    check("handshake failure tears down socket", closed === true);
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 3. authenticated command handlers (happy + variants) over plaintext
// ==========================================================================
async function testAuthenticatedHandlers() {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    auth: { mechanisms: ["EXTERNAL"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock); // greeting
    check("EXTERNAL (no IR) authenticates",     /OK "Authenticated"/.test(await _cmd(sock, 'AUTHENTICATE "EXTERNAL"')));

    check("HAVESPACE ok:true → Have space",      /OK "Have space"/.test(await _cmd(sock, 'HAVESPACE "s" 100')));
    check("HAVESPACE ok:false → QUOTA/MAXSIZE",  /NO "\(QUOTA\/MAXSIZE\) over quota"/.test(await _cmd(sock, 'HAVESPACE "full" 100')));
    check("HAVESPACE reason-less → no space",    /NO "\(QUOTA\/MAXSIZE\) no space"/.test(await _cmd(sock, 'HAVESPACE "noreason" 100')));

    // PUTSCRIPT via synchronizing literal, body streamed in two chunks
    // (partial-literal drain branch), valid script → accepted.
    var body = Buffer.from(VALID_SIEVE, "utf8");
    var pCont = _read(sock);
    sock.write('PUTSCRIPT "v" {' + body.length + '}\r\n');
    check("PUTSCRIPT sync → OK continuation",    /^OK\r\n$/.test(await pCont));
    var pPut = _read(sock);
    sock.write(body.subarray(0, 6));
    await helpers.passiveObserve(40, "managesieve: putscript partial drain");
    sock.write(body.subarray(6));
    check("PUTSCRIPT valid script accepted",     /OK "PUTSCRIPT completed"/.test(await pPut));

    // PUTSCRIPT via LITERAL+ with an invalid script → refused.
    var bad = Buffer.from(INVALID_SIEVE, "utf8");
    var pBad = _read(sock);
    sock.write('PUTSCRIPT "bad" {' + bad.length + '+}\r\n');
    sock.write(bad);
    check("PUTSCRIPT invalid script refused",    /NO "Script validation failed/.test(await pBad));

    var listReply = await _cmd(sock, "LISTSCRIPTS");
    check("LISTSCRIPTS lists + ACTIVE flag",     /"a\\"b" ACTIVE\r\n"two"\r\nOK "LISTSCRIPTS completed"/.test(listReply));
    check("LISTSCRIPTS non-array → OK count-0",  /OK "LISTSCRIPTS completed"/.test(await _cmd(sock, "LISTSCRIPTS")));

    check("SETACTIVE name → OK",                 /OK "SETACTIVE completed"/.test(await _cmd(sock, 'SETACTIVE "s"')));
    check("SETACTIVE empty (deactivate) → OK",   /OK "SETACTIVE completed"/.test(await _cmd(sock, 'SETACTIVE ""')));

    // RFC 5804 §2.9: the literal's announced octets, then a CRLF, then the OK.
    // The client reads exactly the count it was given, so the CRLF that follows
    // is fixed by the framing -- a script already ending in CRLF gets one too,
    // and the reply carries both.
    var g1 = await _cmd(sock, 'GETSCRIPT "exists"');
    check("GETSCRIPT closes the literal it announced",
      /\{7\}\r\nkeep;\r\n\r\nOK "GETSCRIPT completed"/.test(g1), JSON.stringify(g1));
    var g2 = await _cmd(sock, 'GETSCRIPT "nocrlf"');
    check("GETSCRIPT closes a body that does not end with one",
      /\{5\}\r\nkeep;\r\nOK "GETSCRIPT completed"/.test(g2), JSON.stringify(g2));
    check("GETSCRIPT missing → NONEXISTENT",     /NO "\(NONEXISTENT\) Script not found"/.test(await _cmd(sock, 'GETSCRIPT "missing"')));

    check("DELETESCRIPT → OK",                   /OK "DELETESCRIPT completed"/.test(await _cmd(sock, 'DELETESCRIPT "s"')));
    check("RENAMESCRIPT → OK",                   /OK "RENAMESCRIPT completed"/.test(await _cmd(sock, 'RENAMESCRIPT "a" "bb"')));
    check("NOOP authenticated → OK",             /OK "NOOP completed"/.test(await _cmd(sock, "NOOP")));
    check("STARTTLS post-auth → pre-AUTH only",  /NO "STARTTLS only valid pre-AUTH/.test(await _cmd(sock, "STARTTLS")));
    check("LOGOUT → OK",                         /OK "Logout completed"/.test(await _cmd(sock, "LOGOUT")));
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 4. backend-failure branches — every handler's .catch → NO
// ==========================================================================
async function testBackendFailures() {
  await _backendFailure(new Error("backend down"), /NO "backend down"/);
  // An error that describes another server's answer is not sent to the client.
  await _backendFailure(Object.assign(new Error("private answer"), { upstream: true }),
    /NO "A request to another service failed\."/);
}

async function _backendFailure(error, reply) {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _rejectStore(error),
    auth: { mechanisms: ["EXTERNAL"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    await _cmd(sock, 'AUTHENTICATE "EXTERNAL"');
    check("HAVESPACE backend reject → NO",       reply.test(await _cmd(sock, 'HAVESPACE "s" 100')));

    var body = Buffer.from(VALID_SIEVE, "utf8");
    var pPut = _read(sock);
    sock.write('PUTSCRIPT "v" {' + body.length + '+}\r\n');
    sock.write(body);
    check("PUTSCRIPT put reject → NO",           reply.test(await pPut));

    check("LISTSCRIPTS backend reject → NO",     reply.test(await _cmd(sock, "LISTSCRIPTS")));
    check("SETACTIVE backend reject → NO",       reply.test(await _cmd(sock, 'SETACTIVE "s"')));
    check("GETSCRIPT backend reject → NO",       reply.test(await _cmd(sock, 'GETSCRIPT "s"')));
    check("DELETESCRIPT backend reject → NO",    reply.test(await _cmd(sock, 'DELETESCRIPT "s"')));
    check("RENAMESCRIPT backend reject → NO",    reply.test(await _cmd(sock, 'RENAMESCRIPT "a" "bb"')));
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 5. AUTH failure branch + verify-throw catch + AUTH-failure rate limit
// ==========================================================================
async function testAuthFailureRateLimit() {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    rateLimit: { authFailuresPerIpPer15Min: 2 },
    auth: { mechanisms: ["PLAIN"], verify: async function (m, c) { return _verify(m, c); } },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    async function authPlain(blob) {
      var ir = Buffer.from(_b64(blob), "utf8");
      var p = _read(sock);
      sock.write('AUTHENTICATE "PLAIN" {' + ir.length + '+}\r\n');
      sock.write(ir);
      return p;
    }
    check("bad creds → verify-fail branch",      /NO "Authentication failed"/.test(await authPlain(NUL + "u" + NUL + "bad")));
    check("verify throw → catch → failed",       /NO "Authentication failed"/.test(await authPlain(NUL + "throw" + NUL + "x")));
    check("AUTH-failure budget exhausted → NO",  /NO "Too many AUTH failures from your IP"/.test(await authPlain(NUL + "u" + NUL + "bad")));
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 6. per-IP concurrent-connection rate limit (admitConnection refusal)
// ==========================================================================
async function testConnectionRateLimit() {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    rateLimit: { maxConcurrentConnectionsPerIp: 1 },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var first = _connect(info.port);
  var second = null;
  try {
    await _read(first); // holds the single concurrent slot open
    second = _connect(info.port);
    check("2nd concurrent connection refused",   /NO "Too many connections from your IP"/.test(await _read(second)));
  } finally { first.destroy(); if (second) second.destroy(); await srv.close(); }
}

// ==========================================================================
// 7. line-too-long (no CRLF, exceeds cap) → NO + close
// ==========================================================================
async function testLineTooLong() {
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    maxLineBytes: b.constants.BYTES.bytes(64),
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    var p = _read(sock);
    sock.write(new Array(200).join("A"));   // 199 bytes, no CRLF → exceeds 64-byte cap
    check("overlong line (no CRLF) → NO",         /NO "Line too long/.test(await p));
  } finally { sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 8. idle timeout → BYE + close
// ==========================================================================
async function testIdleTimeout() {
  var srv = b.mail.server.managesieve.create({
    // profile omitted → exercises the `opts.profile || "strict"` default
    allowPlaintext: true, mailStore: _richStore(),
    idleTimeoutMs: b.constants.TIME.seconds(0.3),
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                        // greeting
    check("idle timeout emits BYE",               /BYE "Idle timeout"/.test(await _read(sock)));
  } finally { sock.destroy(); await srv.close(); }
}

// A post-STARTTLS idle session MUST still idle out — with an ENCRYPTED BYE.
// upgradeSocket strips the plain-socket idle handler, so managesieve must pass a
// TLS-aware onTimeout; without it the upgraded session has NO idle teardown and
// stays open indefinitely. Asserting only "closes" would pass on that regression,
// so require the decrypted BYE with no TLS error.
async function testStartTlsIdleTimeoutByeEncrypted() {
  var tls = await _makeTestTlsContext();
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "strict", mailStore: _richStore(),
    idleTimeoutMs: b.constants.TIME.seconds(0.3),
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var tsock = null;
  try {
    await _read(sock);                        // greeting
    await _cmd(sock, "STARTTLS");
    tsock = nodeTls.connect({ socket: sock, ca: tls.caPem, servername: "localhost" });
    tsock.on("error", function () {});
    await new Promise(function (r, j) { tsock.once("secureConnect", r); tsock.once("error", j); });
    await _read(tsock);                        // post-TLS capability banner + OK
    var got = "";
    var tlsErr = null;
    tsock.on("data", function (d) { got += d.toString("utf8"); });
    tsock.on("error", function (e) { tlsErr = e; });
    await helpers.waitUntil(function () { return /BYE "Idle timeout"/.test(got) || tlsErr !== null; },
      { timeoutMs: 5000, label: "managesieve post-STARTTLS idle BYE over TLS" });
    check("post-STARTTLS idle emits an ENCRYPTED BYE and closes the session",
      /BYE "Idle timeout"/.test(got) && tlsErr === null);
  } finally { if (tsock) tsock.destroy(); sock.destroy(); await srv.close(); }
}

// The reader takes the next command only while the session is open, and what
// tells it the session closed is the stage `_close` writes. A close given the
// socket alone tears the connection down without writing it, so a handler that
// was already running resumes into a reader that still believes the session is
// live and executes whatever the peer queued behind it. The post-STARTTLS
// timeout is a second close path, wired separately from the plaintext one.
async function testPostStartTlsTimeoutStopsTheReader() {
  var tls = await _makeTestTlsContext();
  var deleted = [];
  var releaseList = null;
  var store = _richStore();
  store.sieveScripts.list = function () {
    return new Promise(function (r) { releaseList = function () { r([]); }; });
  };
  store.sieveScripts.delete = async function (actor, name) { deleted.push(name); };
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: store,
    idleTimeoutMs: b.constants.TIME.seconds(0.3),
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var tsock = null;
  try {
    await _read(sock);                                                              // greeting
    await _cmd(sock, "STARTTLS");
    tsock = nodeTls.connect({ socket: sock, ca: tls.caPem, servername: "localhost" });
    tsock.on("error", function () {});
    await new Promise(function (r, j) { tsock.once("secureConnect", r); tsock.once("error", j); });
    await _read(tsock);                                                             // post-TLS banner
    await _cmd(tsock, 'AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"');

    var got = "";
    tsock.on("data", function (d) { got += d.toString("utf8"); });
    // One segment: the reader takes LISTSCRIPTS and waits on a store call that
    // does not resolve, so DELETESCRIPT is still queued when the timeout fires.
    tsock.write('LISTSCRIPTS\r\nDELETESCRIPT "victim"\r\n');
    await helpers.waitUntil(function () { return releaseList !== null; },
      { timeoutMs: 5000, label: "managesieve: LISTSCRIPTS reached the store" });
    await helpers.waitUntil(function () { return /BYE "Idle timeout"/.test(got); },
      { timeoutMs: 5000, label: "managesieve: post-STARTTLS idle BYE" });

    releaseList();
    await helpers.passiveObserve(300, "managesieve: the queued command does not run after teardown");
    check("a command queued behind a running handler does not run after a post-TLS timeout",
          deleted.length === 0, JSON.stringify(deleted));
  } finally { if (tsock) tsock.destroy(); sock.destroy(); await srv.close(); }
}

// A connection also ends without the listener deciding it: the peer hangs up,
// or the server destroys a lingering socket at shutdown. Neither runs a
// refusal, so nothing marked the session, and a reader waiting on a handler
// resumed when it settled and ran whatever the peer had already pipelined --
// a DELETESCRIPT reaching the store on a connection that no longer exists.
async function testAPeerHangUpStopsTheReader() {
  var tls = await _makeTestTlsContext();
  var deleted = [];
  var releaseList = null;
  var store = _richStore();
  store.sieveScripts.list = function () {
    return new Promise(function (r) { releaseList = function () { r([]); }; });
  };
  store.sieveScripts.delete = async function (actor, name) { deleted.push(name); };
  var srv = b.mail.server.managesieve.create({
    tlsContext: tls.ctx, profile: "permissive", mailStore: store,
    auth: { mechanisms: ["PLAIN"], verify: _verify },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);                                                              // greeting
    await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64(NUL + "alice" + NUL + "good") + '"');

    // One segment: the reader takes LISTSCRIPTS and waits on a store call that
    // does not resolve, so DELETESCRIPT is still queued when the peer goes.
    sock.write('LISTSCRIPTS\r\nDELETESCRIPT "victim"\r\n');
    await helpers.waitUntil(function () { return releaseList !== null; },
      { timeoutMs: 5000, label: "managesieve peer hang-up: LISTSCRIPTS reached the store" });

    sock.destroy();
    await helpers.passiveObserve(300, "managesieve peer hang-up: the close is delivered");
    releaseList();
    await helpers.passiveObserve(400, "managesieve peer hang-up: nothing resumes");
    check("a command queued behind a running handler does not run after the peer hangs up",
          deleted.length === 0, JSON.stringify(deleted));
  } finally { if (releaseList) releaseList(); sock.destroy(); await srv.close(); }
}

// ==========================================================================
// 9. handler faults — sync throw (handler_threw) + async reject
//    (handler_rejected) via operator overrides
// ==========================================================================
async function testHandlerFaults() {
  var budget = { maxHandlerBytes: b.constants.BYTES.kib(8), maxHandlerMs: b.constants.TIME.seconds(5) };
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    overrides: {
      NOOP:       { fn: function () { throw new Error("sync boom"); },
                    maxHandlerBytes: budget.maxHandlerBytes, maxHandlerMs: budget.maxHandlerMs },
      CAPABILITY: { fn: function () { return Promise.reject(new Error("async boom")); },
                    maxHandlerBytes: budget.maxHandlerBytes, maxHandlerMs: budget.maxHandlerMs },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  try {
    await _read(sock);
    check("handler sync-throw → Internal error",  /NO "Internal error"/.test(await _cmd(sock, "NOOP")));
    check("handler async-reject → Internal error",/NO "Internal error"/.test(await _cmd(sock, "CAPABILITY")));
  } finally { sock.destroy(); await srv.close(); }
}

async function testAHandlerPastItsBudgetEndsTheConnection() {
  // A handler the dispatcher answered for outrunning maxHandlerMs keeps running
  // and keeps the socket. RFC 5804 §1.2 gives a response no tag, so a line the
  // late handler writes is read as the answer to whatever the client sent next,
  // and the two disagree about every reply from then on. The command has
  // already failed, so the listener says BYE and closes.
  var late = { wrote: false };
  var srv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    overrides: {
      NOOP: {
        fn: function (_state, socket) {
          return new Promise(function (resolve) {
            setTimeout(function () {
              socket.write("OK \"NOOP completed\"\r\n");
              late.wrote = true;
              resolve();
            }, 400);                                                                                  // allow:raw-time-literal — test-only handler delay
          });
        },
        maxHandlerBytes: b.constants.BYTES.kib(8),
        maxHandlerMs:    60,                                                                          // allow:raw-time-literal — test-only handler budget
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var seen = "";
  var ended = false;
  try {
    await _read(sock);
    sock.on("data", function (chunk) { seen += chunk.toString("utf8"); });
    sock.on("close", function () { ended = true; });
    sock.write("NOOP\r\n");
    await helpers.waitUntil(function () { return ended; },
      { timeoutMs: 5000, label: "managesieve budget: the connection is closed" });                    // allow:raw-time-literal — test-only wait budget
    check("a handler past its budget is refused and the client told BYE",
          /^NO /m.test(seen) && /^BYE /m.test(seen), JSON.stringify(seen));
    await helpers.waitUntil(function () { return late.wrote; },
      { timeoutMs: 5000, label: "managesieve budget: the late handler finishes" });                   // allow:raw-time-literal — test-only wait budget
    await helpers.passiveObserve(200, "managesieve budget: the late write does not arrive");          // allow:raw-time-literal — test-only observation window
    check("and nothing it writes afterwards reaches the client",
          seen.indexOf("NOOP completed") === -1, JSON.stringify(seen));
  } finally { sock.destroy(); await srv.close(); }
}

async function testALineTheGuardRefusesDoesNotLetItsLiteralBecomeCommands() {
  // The same class the IMAP listener closed this release, on its sibling.
  // RFC 5804 §4 gives ManageSieve the non-synchronizing literal RFC 7888 gives
  // IMAP: `{N+}` needs no continuation, so the octets are already on the wire
  // when the line is read. Where `guardManageSieveCommand.validate` THROWS,
  // the listener answered `NO` and returned with nothing armed to read those
  // octets, so the script's own bytes were parsed as fresh commands and a
  // script beginning `DELETESCRIPT "victim"` ran even though the upload was
  // refused. A refusal means the line did not parse, so its announced size is
  // a number from an unparsed line: the connection is told BYE and closed
  // rather than resynchronized on it, which is the IMAP answer too.
  var deleted = [];
  var store = _richStore();
  store.sieveScripts.delete = async function (_actor, name) { deleted.push(name); };
  var srv = b.mail.server.managesieve.create({
    // Permissive so PLAIN is accepted over the plaintext port; the script-name
    // cap this drives is 512 bytes in every profile, so the refusal is the
    // same one under any of them.
    allowPlaintext: true, profile: "permissive", mailStore: store,
    auth: {
      mechanisms: ["PLAIN"],
      verify: async function () {
        return { ok: true, actor: { username: "alice", tenantId: "t1" } };
      },
    },
  });
  var info = await srv.listen({ port: 0, address: "127.0.0.1" });
  var sock = _connect(info.port);
  var wire = { seen: "", ended: false };
  try {
    await _read(sock);
    // Authenticated, so nothing but the desync itself stands between the
    // smuggled line and the store.
    check("[setup] the connection is authenticated",
          /OK "Authenticated"/.test(
            await _cmd(sock, 'AUTHENTICATE "PLAIN" "' + _b64("\0alice\0pw") + '"')));
    sock.on("data", function (chunk) { wire.seen += chunk.toString("utf8"); });
    sock.on("close", function () { wire.ended = true; });
    // The literal's own octets ARE the smuggled command, which is the shape
    // the finding describes. The opener is refused on its script NAME (over
    // the 512-byte cap), so `validate` throws with the payload already on the
    // wire, and the line stays well under the profile's line cap so nothing
    // else can refuse it first.
    var smuggled = "DELETESCRIPT \"victim\"\r\n";
    var longName = "n".repeat(600);                                                                   // allow:raw-byte-literal — test-only name over the 512-byte cap
    sock.write("PUTSCRIPT \"" + longName + "\" {" + smuggled.length + "+}\r\n" + smuggled);
    await helpers.waitUntil(function () { return /^(NO|BYE)/m.test(wire.seen) || wire.ended; },
      { timeoutMs: 5000, label: "managesieve refused literal: the opener is answered" });             // allow:raw-time-literal — test-only wait budget
    await helpers.passiveObserve(400, "managesieve refused literal: nothing further executes");       // allow:raw-time-literal — test-only observation window
    check("the oversize PUTSCRIPT is refused",
          /^NO /m.test(wire.seen) || /^BYE /m.test(wire.seen), JSON.stringify(wire.seen.slice(0, 200)));
    // The smuggled line names a script the store would be asked to remove,
    // and that call is the finding: a refusal that leaves the octets to the
    // line reader is a client deleting a script through a command the server
    // said no to.
    check("the script's own bytes never reach the store as a command",
          deleted.length === 0, JSON.stringify(deleted));
    // The refusal and the BYE, and nothing else: a third line would be the
    // reply to a command the payload became.
    check("nothing is answered beyond the refusal and the BYE",
          (wire.seen.match(/^(OK|NO|BYE) /mg) || []).join(",") === "NO ,BYE ",
          JSON.stringify(wire.seen.slice(0, 300)));
    check("the connection is ended rather than resynchronized on an unparsed size",
          wire.ended === true || /^BYE /m.test(wire.seen),
          JSON.stringify({ ended: wire.ended, seen: wire.seen.slice(0, 200) }));
  } finally { sock.destroy(); await srv.close(); }
}

async function testAHandlerThatFailsAfterWritingDoesNotDrawASecondResponse() {
  // A ManageSieve response carries no tag (RFC 5804 §1.2), so the client reads
  // responses in the order it sent commands. A handler that answered and then
  // rejected drew `NO "Internal error"` on top of its own answer, and the
  // client reads that as the reply to whatever it sent next: every reply from
  // there on is attributed to the wrong command. The listener cannot say which
  // of the two is the answer, so where the handler has already put bytes on
  // the wire it says BYE and closes instead of adding a second response.
  // A handler can fail either way: by rejecting a promise, or by throwing
  // where it stands. The registry rethrows a synchronous throw synchronously,
  // so that is a second path to the same place, and it had no check at all.
  var shapes = [
    ["a rejected promise", function (_state, _socket, parsed) {
      parsed.answer("OK \"NOOP completed\"");
      return new Promise(function (_resolve, reject) {
        setTimeout(function () { reject(new Error("index write failed")); }, 120);                    // allow:raw-time-literal — test-only delay
      });
    }],
    ["a synchronous throw", function (_state, _socket, parsed) {
      parsed.answer("OK \"NOOP completed\"");
      throw new Error("index write failed");
    }],
  ];
  // Each case runs in its own scope: `var` inside a loop is one binding, so a
  // listener left on the previous iteration's socket writes the flag the next
  // iteration reads.
  async function runShape(label, fn) {
    var srv = b.mail.server.managesieve.create({
      allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
      overrides: {
        NOOP: {
          fn: fn,
          maxHandlerBytes: b.constants.BYTES.kib(8),
          maxHandlerMs:    b.constants.TIME.seconds(5),
        },
      },
    });
    var info = await srv.listen({ port: 0, address: "127.0.0.1" });
    var sock = _connect(info.port);
    var wire = { seen: "", ended: false };
    try {
      await _read(sock);
      sock.on("data", function (chunk) { wire.seen += chunk.toString("utf8"); });
      sock.on("close", function () { wire.ended = true; });
      sock.write("NOOP\r\n");
      await helpers.waitUntil(function () { return /^OK "NOOP completed"/m.test(wire.seen); },
        { timeoutMs: 5000, label: "managesieve one response: the handler answers" });                 // allow:raw-time-literal — test-only wait budget
      await helpers.passiveObserve(400, "managesieve one response: nothing follows it");              // allow:raw-time-literal — test-only observation window
      check("the handler's own answer is the only response (" + label + ")",
            (wire.seen.match(/^(OK|NO|BYE) /mg) || []).length === 1 &&
            /^OK "NOOP completed"/m.test(wire.seen), JSON.stringify(wire.seen));
      check("and the session survives a per-command failure (" + label + ")",
            wire.ended === false, JSON.stringify(wire));
    } finally { sock.destroy(); await srv.close(); }
  }
  for (var i = 0; i < shapes.length; i += 1) {
    await runShape(shapes[i][0], shapes[i][1]);
  }

  // The other order. The handler fails BEFORE it answers, so the dispatcher
  // answers for it, and a callback the handler had already scheduled then
  // writes a second response on top of that one. The dispatcher's own answer
  // was not recorded anywhere, so `parsed.answer` still saw an unanswered
  // command and a client that had sent nothing since read the extra line as
  // the reply to its next command.
  async function runLateAnswer(label, fn) {
    var srv = b.mail.server.managesieve.create({
      allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
      overrides: {
        NOOP: {
          fn: fn,
          maxHandlerBytes: b.constants.BYTES.kib(8),
          maxHandlerMs:    b.constants.TIME.seconds(5),
        },
      },
    });
    var info = await srv.listen({ port: 0, address: "127.0.0.1" });
    var sock = _connect(info.port);
    var wire = { seen: "", ended: false };
    try {
      await _read(sock);
      sock.on("data", function (chunk) { wire.seen += chunk.toString("utf8"); });
      sock.on("close", function () { wire.ended = true; });
      sock.write("NOOP\r\n");
      await helpers.waitUntil(function () { return /^NO "Internal error"/m.test(wire.seen); },
        { timeoutMs: 5000, label: "managesieve late answer: the dispatcher answers" });                // allow:raw-time-literal — test-only wait budget
      await helpers.passiveObserve(400, "managesieve late answer: the scheduled answer is refused");   // allow:raw-time-literal — test-only observation window
      check("the dispatcher's answer is the only response (" + label + ")",
            (wire.seen.match(/^(OK|NO|BYE) /mg) || []).length === 1 &&
            /^NO "Internal error"/m.test(wire.seen), JSON.stringify(wire.seen));
      check("and the session survives it (" + label + ")",
            wire.ended === false, JSON.stringify(wire));
    } finally { sock.destroy(); await srv.close(); }
  }
  var lateShapes = [
    ["rejects, then answers late", function (_state, _socket, parsed) {
      setTimeout(function () { parsed.answer("OK \"NOOP completed\""); }, 120);                        // allow:raw-time-literal — test-only delay
      return Promise.reject(new Error("index write failed"));
    }],
    ["throws, then answers late", function (_state, _socket, parsed) {
      setTimeout(function () { parsed.answer("OK \"NOOP completed\""); }, 120);                        // allow:raw-time-literal — test-only delay
      throw new Error("index write failed");
    }],
  ];
  for (var j = 0; j < lateShapes.length; j += 1) {
    await runLateAnswer(lateShapes[j][0], lateShapes[j][1]);
  }

  // A ManageSieve reply is zero or more DATA lines and then one OK/NO/BYE
  // (RFC 5804 §2.7 shows it for LISTSCRIPTS, and the shipped handler writes a
  // line per script before its OK). Counting any byte the handler wrote as
  // "it answered" therefore misreads a listing that fails part-way, and the
  // client lost the whole connection where a NO would have kept it in step.
  var midFail = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    overrides: {
      LISTSCRIPTS: {
        fn: function (_state, socket) {
          socket.write("\"s1\" ACTIVE\r\n");
          return Promise.reject(new Error("store died mid-listing"));
        },
        maxHandlerBytes: b.constants.BYTES.kib(8),
        maxHandlerMs:    b.constants.TIME.seconds(5),
      },
    },
  });
  var midInfo = await midFail.listen({ port: 0, address: "127.0.0.1" });
  var midSock = _connect(midInfo.port);
  var midSeen = "";
  var midEnded = false;
  try {
    await _read(midSock);
    midSock.on("data", function (chunk) { midSeen += chunk.toString("utf8"); });
    midSock.on("close", function () { midEnded = true; });
    midSock.write("LISTSCRIPTS\r\n");
    await helpers.waitUntil(function () { return /^NO /m.test(midSeen); },
      { timeoutMs: 5000, label: "managesieve mid-listing failure: the command is refused" });         // allow:raw-time-literal — test-only wait budget
    check("a listing that fails after its data lines is refused, not disconnected",
          /^"s1" ACTIVE/m.test(midSeen) && /^NO "Internal error"/m.test(midSeen) &&
          midEnded === false, JSON.stringify({ ended: midEnded, seen: midSeen }));
  } finally { midSock.destroy(); await midFail.close(); }

  // A response carries no tag, so the client pairs replies with commands by
  // order alone: a line written once the command is over becomes the NEXT
  // command's answer and every reply after it is off by one. The IMAP side
  // refuses that call; this one has more riding on it, not less.
  var lateReturn = { value: null };
  var lateSrv = b.mail.server.managesieve.create({
    allowPlaintext: true, profile: "permissive", mailStore: _richStore(),
    overrides: {
      NOOP: {
        fn: function (_state, _socket, parsed) {
          setTimeout(function () {
            lateReturn.value = parsed.answer("OK \"late NOOP\"");
          }, 300);                                                                                   // allow:raw-time-literal — test-only delay
          return Promise.resolve();
        },
        maxHandlerBytes: b.constants.BYTES.kib(8),
        maxHandlerMs:    b.constants.TIME.seconds(5),
      },
    },
  });
  var lateInfo = await lateSrv.listen({ port: 0, address: "127.0.0.1" });
  var lateSock = _connect(lateInfo.port);
  var lateSeen = "";
  try {
    await _read(lateSock);
    lateSock.on("data", function (chunk) { lateSeen += chunk.toString("utf8"); });
    lateSock.write("NOOP\r\nCAPABILITY\r\n");
    await helpers.waitUntil(function () { return lateReturn.value !== null; },
      { timeoutMs: 5000, label: "managesieve late answer: the handler calls back" });                // allow:raw-time-literal — test-only wait budget
    await helpers.passiveObserve(300, "managesieve late answer: it writes nothing");                 // allow:raw-time-literal — test-only observation window
    check("an answer written after its command is over is refused",
          lateReturn.value === false && lateSeen.indexOf("late NOOP") === -1,
          JSON.stringify({ returned: lateReturn.value, seen: lateSeen }));
  } finally { lateSock.destroy(); await lateSrv.close(); }
}

async function run() {
  testSurface();
  testRequiresTlsContext();
  testAllowPlaintextOpt();
  testRequiresMailStore();
  testRequiresMailStoreSieveScripts();
  testBadBoundsRefused();
  testRefusesNonObjectOpts();
  testHandleSurface();
  testCreateValidation();
  await testPlaintextNoAuth();
  await testTlsContextIsReadPerConnectionNotCaptured();
  await testStartTlsAndAuth();
  await testAuthenticateMultiStepChallenge();
  await testAuthenticateContinuationAcceptsALiteralResponse();
  await testAuthenticateContinuationAcceptsASynchronizingLiteral();
  await testAuthenticateContinuationLiteralIsBounded();
  await testPutscriptBelowTheByteRateFloorIsClosed();
  await testPutscriptLiteralAnswersExactlyOnce();
  await testCoalescedLiteralPlusIsNotChargedToTheBacklog();
  await testAPipelinedLoginCarriesTheLiteralBehindIt();
  await testABogusOpenerBuysNoExemption();
  await testAScriptThatIsNotUtf8IsRefusedNotRepaired();
  await testASaslResponseThatIsNotUtf8IsRefused();
  await testPipelinedSaslResponsesAreRefusedNotRaced();
  await testAuthenticateMultiStepFailureStillCounts();
  await testAuthenticateChallengeCannotInjectALine();
  await testStartTlsHandshakeFailure();
  await testImplicitTls();
  await testImplicitTlsRequiresAContext();
  await testAuthenticatedHandlers();
  await testBackendFailures();
  await testAuthFailureRateLimit();
  await testConnectionRateLimit();
  await testLineTooLong();
  await testIdleTimeout();
  await testStartTlsIdleTimeoutByeEncrypted();
  await testPostStartTlsTimeoutStopsTheReader();
  await testAPeerHangUpStopsTheReader();
  await testHandlerFaults();
  await testAHandlerPastItsBudgetEndsTheConnection();
  await testALineTheGuardRefusesDoesNotLetItsLiteralBecomeCommands();
  await testAHandlerThatFailsAfterWritingDoesNotDrawASecondResponse();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[mail-server-managesieve] OK — " + helpers.getChecks() + " checks"); },
    function (e) { process.stderr.write("FAIL: " + (e && e.stack || e) + "\n"); process.exit(1); }
  );
}
