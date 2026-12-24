// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * A stream-mode response body must end with an error, never a clean `end`,
 * when the transfer stops before the response is complete.
 *
 * `request({ responseMode: "stream" })` resolves on the response headers and
 * hands back the body as a readable. When `timeoutMs` or `idleTimeoutMs`
 * fired after that point, the HTTP/2 path canceled the stream and the
 * readable side ended without an error, so a caller reading the body read a
 * truncated body as a complete one. The HTTP/1.1 path destroyed the socket
 * and the body errored with ECONNRESET "aborted", so neither transport
 * reported the timeout as ETIMEDOUT. An HTTP/2 stream the peer resets with
 * CANCEL, or ends short of the Content-Length it declared, also ended
 * cleanly.
 *
 * Each case is driven over HTTP/1.1 and over h2c (`preferH2`).
 */

var http  = require("node:http");
var http2 = require("node:http2");
var fs    = require("node:fs");
var os    = require("node:os");
var path  = require("node:path");

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var DECLARED = 10000000;

function _trickle(declare) {
  return function (req, res) {
    var h = {};
    if (declare) h["content-length"] = String(DECLARED);
    res.writeHead(200, h);
    var t = setInterval(function () {
      if (!res.destroyed && !res.writableEnded) res.write(Buffer.alloc(1000, 0x61));
    }, 40);
    res.on("close", function () { clearInterval(t); });
  };
}

function _stall(req, res) {
  res.writeHead(200, { "content-length": "100000" });
  res.write(Buffer.alloc(10, 0x62));
}

function _complete(req, res) {
  res.writeHead(200, { "content-length": "4096" });
  res.end(Buffer.alloc(4096, 0x63));
}

function _notModified(req, res) {
  res.writeHead(304, { "content-length": "100", etag: "\"v1\"" });
  res.end();
}

function _h2ResetCancel(req, res) {
  res.writeHead(200);
  res.write(Buffer.alloc(100, 0x64));
  setTimeout(function () { res.stream.close(http2.constants.NGHTTP2_CANCEL); }, 60);
}

function _h2Short(req, res) {
  res.writeHead(200, { "content-length": "100" });
  res.write(Buffer.alloc(10, 0x65));
  setTimeout(function () { res.stream.close(http2.constants.NGHTTP2_NO_ERROR); }, 60);
}

function _h2EndStreamShort(req, res) {
  res.stream.respond({ ":status": 200, "content-length": "100" });
  res.stream.end(Buffer.alloc(10, 0x66));
}

function _h1Short(req, res) {
  res.writeHead(200, { "content-length": "100" });
  res.write(Buffer.alloc(10, 0x67));
  setTimeout(function () { res.socket.destroy(); }, 60);
}

function _small(req, res) {
  res.writeHead(200, { "content-length": "50" });
  res.end(Buffer.alloc(50, 0x68));
}

async function _withServer(kind, handler, fn) {
  var server = kind === "h2" ? http2.createServer(handler) : http.createServer(handler);
  var sessions = [];
  if (kind === "h2") server.on("session", function (s) { sessions.push(s); });
  var port = await helpers.listenOnRandomPort(server, "127.0.0.1");
  try {
    return await fn("http://127.0.0.1:" + port + "/");
  } finally {
    sessions.forEach(function (s) { try { s.destroy(); } catch (_e) { /* already closed */ } });
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise(function (resolve) { server.close(function () { resolve(); }); });
    b.httpClient._resetForTest();
  }
}

async function _readBody(kind, url, extra) {
  var started = Date.now();
  var res = await b.httpClient.request(Object.assign({
    url: url, responseMode: "stream", allowInternal: true,
    allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL, preferH2: kind === "h2",
  }, extra || {}));
  var out = { statusCode: res.statusCode, bytes: 0, ended: false, error: null, ms: 0 };
  res.body.on("data", function (c) { out.bytes += c.length; });
  res.body.on("error", function (e) { out.error = e; out.ms = Date.now() - started; });
  res.body.on("end", function () { out.ended = true; out.ms = Date.now() - started; });
  await helpers.waitUntil(function () { return out.ended || out.error !== null; },
    { timeoutMs: 10000, label: "http-client stream: body settles (" + kind + ")" });
  return out;
}

function _describe(o) {
  return JSON.stringify({ bytes: o.bytes, ended: o.ended, ms: o.ms,
    code: o.error && o.error.code, permanent: o.error && o.error.permanent,
    transient: o.error && o.error.transient });
}

async function testWallClockTimeoutAfterHeaders() {
  var kinds = ["h1", "h2"];
  for (var i = 0; i < kinds.length; i += 1) {
    var kind = kinds[i];
    await _withServer(kind, _trickle(true), async function (url) {
      var o = await _readBody(kind, url, { timeoutMs: 600 });
      check(kind + ": timeoutMs after the headers ends the body with an error, not a clean end",
        o.error !== null && o.ended === false, _describe(o));
      check(kind + ": and the error is ETIMEDOUT", o.error !== null && o.error.code === "ETIMEDOUT", _describe(o));
      check(kind + ": and it is retryable", o.error !== null && b.retry.isRetryable(o.error) === true &&
        o.error.permanent === false && o.error.transient === true, _describe(o));
      check(kind + ": and it arrives at the timeout, well before the body is complete",
        o.bytes < DECLARED, _describe(o));
    });
  }
}

async function testIdleTimeoutAfterHeaders() {
  var kinds = ["h1", "h2"];
  for (var i = 0; i < kinds.length; i += 1) {
    var kind = kinds[i];
    await _withServer(kind, _stall, async function (url) {
      var o = await _readBody(kind, url, { idleTimeoutMs: 400 });
      check(kind + ": idleTimeoutMs after the headers ends the body with ETIMEDOUT",
        o.error !== null && o.error.code === "ETIMEDOUT" && o.ended === false, _describe(o));
      check(kind + ": and the idle timeout is retryable",
        o.error !== null && b.retry.isRetryable(o.error) === true, _describe(o));
    });
  }
}

async function testAbortAfterHeadersErrors() {
  var kinds = ["h1", "h2"];
  for (var i = 0; i < kinds.length; i += 1) {
    var kind = kinds[i];
    await _withServer(kind, _trickle(true), async function (url) {
      var ac = new AbortController();
      setTimeout(function () { ac.abort(); }, 300);
      var o = await _readBody(kind, url, { signal: ac.signal });
      check(kind + ": an abort after the headers ends the body with an ABORT error",
        o.error !== null && o.error.code === "ABORT" && o.ended === false, _describe(o));
    });
  }
}

async function testH2PeerResetEndsWithAnError() {
  await _withServer("h2", _h2ResetCancel, async function (url) {
    var o = await _readBody("h2", url, {});
    check("h2: a stream the peer resets with CANCEL before the body ends fails the body",
      o.error !== null && o.ended === false, _describe(o));
    check("h2: and the failure is http-client/truncated-body, retryable",
      o.error !== null && o.error.code === "http-client/truncated-body" &&
      b.retry.isRetryable(o.error) === true, _describe(o));
  });
}

async function testShortBodyEndsWithAnError() {
  await _withServer("h2", _h2Short, async function (url) {
    var o = await _readBody("h2", url, {});
    check("h2: a body that ends short of Content-Length fails the body",
      o.error !== null && o.ended === false, _describe(o));
    check("h2: and the failure is http-client/truncated-body, retryable",
      o.error !== null && o.error.code === "http-client/truncated-body" &&
      b.retry.isRetryable(o.error) === true, _describe(o));
  });
}

async function testEndStreamShortOfContentLength() {
  var shapes = [["h2", "END_STREAM short of Content-Length", _h2EndStreamShort],
                ["h1", "a connection closed short of Content-Length", _h1Short]];
  for (var i = 0; i < shapes.length; i += 1) {
    var kind = shapes[i][0];
    var label = shapes[i][1];
    await _withServer(kind, shapes[i][2], async function (url) {
      var o = await _readBody(kind, url, {});
      check(kind + " stream: " + label + " fails the body with http-client/truncated-body",
        o.error !== null && o.ended === false && o.error.code === "http-client/truncated-body", _describe(o));
      check(kind + " stream: " + label + " is retryable",
        o.error !== null && b.retry.isRetryable(o.error) === true &&
        o.error.permanent === false && o.error.transient === true, _describe(o));
    });
  }
}

async function testBufferedH2BodyCutShortRejects() {
  var handlers = [["h2", "a short body", _h2Short], ["h2", "a peer reset", _h2ResetCancel],
                  ["h2", "END_STREAM short of Content-Length", _h2EndStreamShort],
                  ["h1", "a connection closed short of Content-Length", _h1Short]];
  for (var i = 0; i < handlers.length; i += 1) {
    var kind = handlers[i][0];
    var label = handlers[i][1];
    await _withServer(kind, handlers[i][2], async function (url) {
      var caught = null;
      var res = null;
      try {
        res = await b.httpClient.request({ url: url, allowInternal: true,
          allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL, preferH2: kind === "h2" });
      } catch (e) { caught = e; }
      check(kind + " buffered: " + label + " rejects with http-client/truncated-body",
        caught !== null && caught.code === "http-client/truncated-body",
        caught ? String(caught.code) : "resolved with " + (res && res.body && res.body.length) + " bytes");
      check(kind + " buffered: " + label + " is retryable", caught !== null && b.retry.isRetryable(caught) === true,
        caught ? JSON.stringify({ permanent: caught.permanent, transient: caught.transient }) : "resolved");
    });
  }
}

async function _readLate(kind, url, extra, trigger) {
  var res = await b.httpClient.request(Object.assign({
    url: url, responseMode: "stream", allowInternal: true,
    allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL, preferH2: kind === "h2",
  }, extra));
  if (trigger) trigger();
  await helpers.passiveObserve(700, "http-client stream: consumer starts reading after the deadline (" + kind + ")");
  var out = { statusCode: res.statusCode, bytes: 0, ended: false, error: res.body.errored || null, ms: 0 };
  if (out.error !== null) return out;
  res.body.on("data", function (c) { out.bytes += c.length; });
  res.body.on("error", function (e) { out.error = e; });
  res.body.on("end", function () { out.ended = true; });
  await helpers.waitUntil(function () { return out.ended || out.error !== null; },
    { timeoutMs: 10000, label: "http-client stream: late-read body settles (" + kind + ")" });
  return out;
}

async function testBodyThatArrivedIsDeliveredToALateReader() {
  var kinds = ["h1", "h2"];
  for (var i = 0; i < kinds.length; i += 1) {
    var kind = kinds[i];
    await _withServer(kind, _small, async function (url) {
      var o = await _readLate(kind, url, { timeoutMs: 300 }, null);
      check(kind + ": a body that fully arrived is delivered whole when read after timeoutMs",
        o.ended === true && o.error === null && o.bytes === 50, _describe(o));
    });
    await _withServer(kind, _small, async function (url) {
      var o = await _readLate(kind, url, { idleTimeoutMs: 300 }, null);
      check(kind + ": a body that fully arrived is delivered whole when read after idleTimeoutMs",
        o.ended === true && o.error === null && o.bytes === 50, _describe(o));
    });
    await _withServer(kind, _small, async function (url) {
      var ac = new AbortController();
      var o = await _readLate(kind, url, { signal: ac.signal }, function () {
        setTimeout(function () { ac.abort(); }, 200);
      });
      check(kind + ": a body that fully arrived is delivered whole when signal aborts before the read",
        o.ended === true && o.error === null && o.bytes === 50, _describe(o));
    });
    await _withServer(kind, _stall, async function (url) {
      var o = await _readLate(kind, url, { timeoutMs: 300 }, null);
      check(kind + " control: a body still arriving at timeoutMs errors with ETIMEDOUT for a late reader",
        o.error !== null && o.error.code === "ETIMEDOUT" && o.ended === false, _describe(o));
    });
  }
}

// Runs fn against an h2c server and hands it the server's sessions.
async function _withH2Sessions(handler, fn) {
  var sessions = [];
  await _withServer("h2", function (req, res) {
    if (sessions.indexOf(req.stream.session) === -1) {
      sessions.push(req.stream.session);
      req.stream.session.on("error", function () { /* the test closes it */ });
    }
    req.stream.on("error", function () { /* the test closes it */ });
    handler(req, res);
  }, function (url) { return fn(url, sessions); });
}

function _h2Request(url, extra) {
  return b.httpClient.request(Object.assign({ url: url, preferH2: true, allowInternal: true,
    allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL }, extra));
}

// The client session of the next h2c request, recorded as it is opened.
async function _recordClientSession(fn) {
  var connect = http2.connect;
  var opened = [];
  http2.connect = function () {
    var session = connect.apply(http2, arguments);
    opened.push(session);
    return session;
  };
  try { return await fn(opened); }
  finally { http2.connect = connect; }
}

// Node emits only "close" for a stream that is destroyed while it still holds
// unread data.
async function testSessionLossWithUnreadDataErrors() {
  var SENT = 60000;
  for (var side of ["server", "client"]) {
    await _recordClientSession(async function (opened) {
      await _withH2Sessions(function (_req, res) {
        res.writeHead(200);
        res.write(Buffer.alloc(SENT, 0x66));
      }, async function (url, sessions) {
        var res = await _h2Request(url, { responseMode: "stream" });
        var error = null;
        res.body.on("error", function (e) { error = e; });
        await helpers.waitUntil(function () { return opened[0].socket && opened[0].socket.bytesRead > SENT; },
          { timeoutMs: 5000, label: "http-client stream: the body reaches the client unread" });
        if (side === "server") sessions[0].socket.destroy(); else opened[0].destroy();
        await helpers.waitUntil(function () { return error !== null; },
          { timeoutMs: 5000, label: "http-client stream: unread body errors after the " + side + " closes the session" });
        check("h2: a body with unread data errors when the " + side + " closes the session",
          error.code === "http-client/truncated-body" && error.transient === true, error.code + " " + error.message);
      });
    });
  }
}

async function testSessionLossBeforeHeadersIsRetryable() {
  var cases = [
    ["a lost connection", true, function (req) { req.stream.session.socket.destroy(); }],
    ["a session the server ends with an error", true, function (req) {
      req.stream.session.destroy(new Error("test"), http2.constants.NGHTTP2_INTERNAL_ERROR);
    }],
    ["REFUSED_STREAM", true, function (req) { req.stream.close(http2.constants.NGHTTP2_REFUSED_STREAM); }],
    ["CANCEL", true, function (req) { req.stream.close(http2.constants.NGHTTP2_CANCEL); }],
    ["PROTOCOL_ERROR", false, function (req) { req.stream.close(http2.constants.NGHTTP2_PROTOCOL_ERROR); }],
    ["a stream reset with INTERNAL_ERROR", false, function (req) { req.stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR); }],
  ].concat(["PROTOCOL_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED"].map(function (name) {
    return ["a session closed with " + name, false, function (req) {
      req.stream.session.goaway(http2.constants["NGHTTP2_" + name]);
    }];
  }));
  for (var item of cases) {
    await _withH2Sessions(item[2], async function (url) {
      var caught = null;
      try { await _h2Request(url, { timeoutMs: 5000 }); } catch (e) { caught = e; }
      check("h2: " + item[0] + " before the response headers is " + (item[1] ? "" : "not ") + "retryable",
        caught !== null && caught.code !== "ETIMEDOUT" && b.retry.isRetryable(caught) === item[1],
        caught && caught.code + " transient=" + caught.transient);
    });
  }

  // The server may have acted on a request it did not answer, so only a method that
  // is safe to repeat is retryable, unless the server refused the stream.
  var unanswered = {
    "a lost connection": function (req) { req.stream.session.socket.destroy(); },
    "CANCEL":            function (req) { req.stream.close(http2.constants.NGHTTP2_CANCEL); },
    "NO_ERROR":          function (req) { req.stream.close(http2.constants.NGHTTP2_NO_ERROR); },
    "a session error":   function (req) {
      req.stream.session.destroy(new Error("test"), http2.constants.NGHTTP2_INTERNAL_ERROR);
    },
    "REFUSED_STREAM":    function (req) { req.stream.close(http2.constants.NGHTTP2_REFUSED_STREAM); },
  };
  for (var how of Object.keys(unanswered)) {
    var refused = how === "REFUSED_STREAM";
    for (var method of ["POST", "PATCH", "post", "PUT", "DELETE"]) {
      var retryable = refused || method === "PUT" || method === "DELETE";
      await _withH2Sessions(unanswered[how], async function (url) {
        var caught = null;
        try { await _h2Request(url, { method: method, body: Buffer.from("{}"), timeoutMs: 5000 }); }
        catch (e) { caught = e; }
        check("h2: a " + method + " that ends with " + how + " is " + (retryable ? "" : "not ") + "retryable",
          caught !== null && caught.code !== "ETIMEDOUT" && b.retry.isRetryable(caught) === retryable,
          caught && caught.code + " transient=" + caught.transient + " " + caught.message);
      });
    }
  }

  // A socket error keeps its code, which is retryable for every method as over
  // HTTP/1.1. Webhook and log delivery repeat a POST on it.
  for (var netCode of ["ECONNRESET", "EPIPE", "ECONNABORTED"]) {
    for (var verb of ["POST", "PUT"]) {
      await _recordClientSession(async function (opened) {
        var driverError = Object.assign(new Error("socket failed"), { code: netCode });
        await _withH2Sessions(function () { opened[0].destroy(driverError); }, async function (url) {
          var caught = null;
          try { await _h2Request(url, { method: verb, body: Buffer.from("{}"), timeoutMs: 5000 }); }
          catch (e) { caught = e; }
          check("h2: a " + verb + " lost to " + netCode + " keeps the code and is retryable",
            caught !== null && caught.code === netCode && b.retry.isRetryable(caught) === true,
            caught && caught.code + " transient=" + caught.transient);
        });
      });
    }
  }

  // The server answers stream 1, then sends a GOAWAY that names it as the last one.
  await _withH2Sessions(function (req, res) {
    if (req.method === "GET") { res.end("ok"); return; }
    req.stream.session.goaway(http2.constants.NGHTTP2_NO_ERROR, 1);
  }, async function (url) {
    await _h2Request(url, { timeoutMs: 5000 });
    var caught = null;
    try { await _h2Request(url, { method: "POST", body: Buffer.from("{}"), timeoutMs: 5000 }); }
    catch (e) { caught = e; }
    check("h2: a POST above the last stream of a GOAWAY is retryable",
      caught !== null && caught.code !== "ETIMEDOUT" && b.retry.isRetryable(caught) === true,
      caught && caught.code + " transient=" + caught.transient + " " + caught.message);
  });

  // The pooled session ends just before the next request starts on it.
  for (var ending of ["destroy", "close"]) {
    await _recordClientSession(async function (opened) {
      await _withH2Sessions(function (_req, res) { res.end("ok"); }, async function (url) {
        await _h2Request(url, { timeoutMs: 5000 });
        var session = opened[0];
        var request = session.request;
        session.request = function () {
          delete session.request;
          session[ending]();
          return request.apply(session, arguments);
        };
        var caught = null;
        try { await _h2Request(url, { method: "POST", body: Buffer.from("{}"), timeoutMs: 5000 }); } catch (e) { caught = e; }
        check("h2: a POST that was never sent because of " + ending + "() is retryable",
          caught !== null && /^ERR_HTTP2_/.test(caught.code) && b.retry.isRetryable(caught) === true,
          caught && caught.code + " transient=" + caught.transient);
      });
    });
  }
}

// Webhook and log delivery may repeat a POST, so they retry one the server left
// unanswered. The senders have no preferH2 option, so the request adds it.
async function testDeliveryRetriesAnUnansweredPost() {
  var local = { allowInternal: true, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL };
  var retry = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 };
  var record = { ts: Date.now(), level: "info", message: "delivery" };
  function sink(name, extra) {
    return async function (url, retryOpts) {
      var dropped = [];
      var made = require("../../lib/log-stream-" + name).create(Object.assign({
        url: url, endpoint: url, batchSize: 1, maxBatchAgeMs: 50, retry: retryOpts,
        onDrop: function (d) { dropped.push(d); },
      }, local, extra));
      try { await made.emit(record); } catch (_e) { /* counted below */ }
      await made.close();
    };
  }
  var senders = {
    "b.webhook.signer().send": async function (url, retryOpts) {
      var signer = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: retryOpts, http: local });
      try { await signer.send({ url: url, body: "{}" }); } catch (_e) { /* counted below */ }
    },
    "the webhook log sink": sink("webhook", {}),
    "the OTLP log sink":    sink("otlp", {}),
    "the CloudWatch log sink": sink("cloudwatch", { region: "us-east-1", accessKeyId: "AKIATEST",
      secretAccessKey: "secret-test-key", logGroupName: "g", logStreamName: "s" }),
  };
  var request = b.httpClient.request;
  b.httpClient.request = function (opts) { return request(Object.assign({}, opts, { preferH2: true })); };
  try {
    for (var name of Object.keys(senders)) {
      for (var ending of ["loses the connection", "is reset with PROTOCOL_ERROR"]) {
        var seen = 0;
        await _withH2Sessions(function (req, res) {
          seen += 1;
          if (seen > 1) { res.end("{}"); return; }
          if (ending === "loses the connection") req.stream.session.socket.destroy();
          else req.stream.close(http2.constants.NGHTTP2_PROTOCOL_ERROR);
        }, function (url) { return senders[name](url, retry); });
        var expected = ending === "loses the connection" ? 2 : 1;
        check("h2: " + name + " sends " + expected + " time(s) when the first POST " + ending, seen === expected, seen);
      }
      var calls = 0;
      await _withH2Sessions(function (req) { calls += 1; req.stream.session.socket.destroy(); }, function (url) {
        return senders[name](url, Object.assign({ isRetryable: function () { return false; } }, retry));
      });
      check("h2: " + name + " uses the isRetryable it is given", calls === 1, calls);
    }
  } finally { b.httpClient.request = request; }
}

// configurePool retires the session. Its idle timer is fired by hand, and any
// interval the teardown starts runs every 20 ms.
async function testRetiredSessionWaitsForAQuietRequest() {
  var safeAsync = require("../../lib/safe-async");
  var repeating = safeAsync.repeating;
  await _recordClientSession(async function (opened) {
    var held = [];
    await _withH2Sessions(function (_req, res) { held.push(res); }, async function (url) {
      var pending = _h2Request(url, { timeoutMs: 20000 }).then(
        function (r) { return r.body.toString("latin1"); }, function (e) { return e.code; });
      await helpers.waitUntil(function () { return held.length === 1; },
        { timeoutMs: 5000, label: "http-client: the request reaches the server" });
      b.httpClient.configurePool({ maxSockets: 32 });
      safeAsync.repeating = function (fn, _ms, opts) { return repeating(fn, 20, opts); };
      try {
        opened[0].emit("timeout");
        await helpers.passiveObserve(300, "http-client: a retired session stays open for its quiet request");
      } finally { safeAsync.repeating = repeating; }
      check("h2: a retired session accepts no new stream", opened[0].closed === true);
      if (!held[0].stream.destroyed) held[0].end("late");
      var got = await pending;
      check("h2: a quiet request in flight when configurePool runs is answered", got === "late", got);
      await helpers.waitUntil(function () { return opened[0].destroyed; },
        { timeoutMs: 5000, label: "http-client: the retired session closes after its last request" });
    });
  });
}

async function testCompleteBodiesStillEnd() {
  var kinds = ["h1", "h2"];
  for (var i = 0; i < kinds.length; i += 1) {
    var kind = kinds[i];
    await _withServer(kind, _complete, async function (url) {
      var o = await _readBody(kind, url, { timeoutMs: 5000 });
      check(kind + " control: a complete body ends cleanly", o.ended === true && o.error === null &&
        o.bytes === 4096, _describe(o));
    });
    await _withServer(kind, _notModified, async function (url) {
      var o = await _readBody(kind, url, {});
      check(kind + " control: a 304 carrying the cached Content-Length is not read as a short body",
        o.ended === true && o.error === null && o.bytes === 0 && o.statusCode === 304, _describe(o));
    });
    await _withServer(kind, _complete, async function (url) {
      var o = await _readBody(kind, url, { method: "HEAD" });
      check(kind + " control: a HEAD response carrying Content-Length is not read as a short body",
        o.ended === true && o.error === null && o.bytes === 0, _describe(o));
    });
  }
}

async function testDownloadStreamReportsTheTimeout() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "dl-timeout-"));
  try {
    await _withServer("h1", _trickle(true), async function (url) {
      var caught = null;
      try {
        await b.httpClient.downloadStream({
          url: url, dest: path.join(dir, "out.bin"), timeoutMs: 600,
          allowInternal: true, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL,
        });
      } catch (e) { caught = e; }
      check("downloadStream: timeoutMs after the headers rejects with ETIMEDOUT",
        caught !== null && caught.code === "ETIMEDOUT", caught ? String(caught.code) : "resolved");
      check("downloadStream: and it is retryable", caught !== null && b.retry.isRetryable(caught) === true,
        caught ? JSON.stringify({ permanent: caught.permanent, transient: caught.transient }) : "resolved");
      check("downloadStream: and no partial file is left at dest", fs.existsSync(path.join(dir, "out.bin")) === false);
    });
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
  }
}

async function run() {
  await helpers.withDrain("http-client-stream-timeout", async function () {
    await testWallClockTimeoutAfterHeaders();
    await testIdleTimeoutAfterHeaders();
    await testAbortAfterHeadersErrors();
    await testH2PeerResetEndsWithAnError();
    await testShortBodyEndsWithAnError();
    await testEndStreamShortOfContentLength();
    await testBufferedH2BodyCutShortRejects();
    await testBodyThatArrivedIsDeliveredToALateReader();
    await testSessionLossWithUnreadDataErrors();
    await testSessionLossBeforeHeadersIsRetryable();
    await testDeliveryRetriesAnUnansweredPost();
    await testRetiredSessionWaitsForAQuietRequest();
    await testCompleteBodiesStillEnd();
    await testDownloadStreamReportsTheTimeout();
  });
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { console.log("OK", helpers.getChecks(), "checks"); })
       .catch(function (e) { console.error(e.stack || e); process.exit(1); });
}
