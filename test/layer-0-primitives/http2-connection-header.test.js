// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * HTTP/2 has no Connection header, and Node writes an UnsupportedWarning to
 * stderr when a handler sets one. Every reply that carries the header over
 * HTTP/1.1 is driven over HTTP/2, where it must be answered without a warning,
 * and over HTTP/1.1, where the header must still be sent.
 */

var http  = require("node:http");
var http2 = require("node:http2");
var net   = require("node:net");

var helpers = require("../helpers");
var tls     = require("../helpers/tls");
var b       = helpers.b;
var check   = helpers.check;

var LIMIT = 1024;

function _draining() {
  var orchestrator = b.appShutdown.create({ phases: [] });
  var guard = orchestrator.middleware();
  return orchestrator.shutdown().then(function () { return guard; });
}

async function _targets() {
  var jmap = b.mail.server.jmap.create({
    mailStore: { appendMessage: function () {}, subscribePush: async function () { return function () {}; } },
    accountsFor: async function () { return { accounts: {} }; }, methods: {},
  });
  var parser = b.middleware.bodyParser({ json: { limit: LIMIT } });
  var big = "x".repeat(LIMIT * 4);
  return [
    { name: "body parser, oversized", status: 413, connection: "close", body: big, handler: parser },
    { name: "mcp server, oversized", status: 413, connection: "close", body: big,
      headers: { accept: "application/json, text/event-stream" },
      handler: b.mcp.server.create({ name: "t", version: "1", audit: false, limits: { requestBytes: LIMIT }, tools: [] })
        .middleware({ public: true }) },
    { name: "shutdown guard", status: 503, connection: "close", handler: await _draining() },
    { name: "event stream middleware", status: 200, connection: "keep-alive",
      handler: b.middleware.sse(function (channel) { channel.close(); }) },
    { name: "jmap event source", status: 200, connection: "keep-alive", path: "/jmap/eventsource?types=Email&closeafter=no&ping=0",
      handler: function (req, res) { req.user = { id: "u1" }; jmap.eventSourceHandler(req, res); } },
  ];
}

function _withNext(handler) {
  return function (req, res) { handler(req, res, function () { res.end("next"); }); };
}

function _overHttp2(origin, target, connectOpts) {
  return new Promise(function (resolve, reject) {
    var client = http2.connect(origin, connectOpts);
    client.on("error", reject);
    var stream = client.request(Object.assign({
      ":method": target.method || (target.body ? "POST" : "GET"), ":path": target.path || "/",
    }, target.body ? { "content-type": "application/json" } : {}, target.headers));
    stream.on("error", function (e) { client.destroy(); reject(e); });
    stream.on("response", function (headers) {
      client.destroy();
      resolve(headers);
    });
    if (!target.endLater) { stream.end(target.body); return; }
    stream.on("ready", function () { setImmediate(function () { stream.end(); }); });
  });
}

function _overHttp1(port, target) {
  return new Promise(function (resolve, reject) {
    var req = http.request({ host: "127.0.0.1", port: port, path: target.path || "/", method: target.body ? "POST" : "GET",
      headers: Object.assign(target.body ? { "content-type": "application/json" } : {}, target.headers),
    }, function (res) {
      resolve(res);
      res.destroy();
    });
    req.on("error", reject);
    req.end(target.body);
  });
}

async function _served(server, fn) {
  var port = await b.testing.listenOnRandomPort(server);
  try { return await fn(port); }
  finally { await new Promise(function (resolve) { server.close(resolve); }); }
}

// An HTTP/2 request can carry a body without a Content-Length header.
async function testBodiesWithoutALength() {
  var parser = b.middleware.bodyParser({ json: { limit: LIMIT } });
  var seen = [];
  function handler(req, res) {
    parser(req, res, function () { seen.push(req.body); res.end("ok"); });
  }
  await _served(http2.createServer(handler), async function (port) {
    var origin = "http://127.0.0.1:" + port;
    var json = await _overHttp2(origin, { body: "{\"a\":1}" });
    check("http2: a JSON body without Content-Length is parsed", json[":status"] === 200 && seen[0] && seen[0].a === 1, seen[0]);
    var other = await _overHttp2(origin, { body: "x", headers: { "content-type": "application/x-unknown" } });
    check("http2: an unsupported type without Content-Length is refused with 415", other[":status"] === 415, other[":status"]);
    var none = await _overHttp2(origin, { method: "POST" });
    check("http2: a POST with no body is passed on", none[":status"] === 200 && seen.length === 2 && seen[1] === undefined, none[":status"]);
    var late = await _overHttp2(origin, { method: "POST", endLater: true, headers: { "content-type": "application/x-unknown" } });
    check("http2: a POST that ends after its headers with no body is passed on", late[":status"] === 200 && seen.length === 3, late[":status"]);
  });
}

// Middleware that runs first may already have read the request's end, or may
// have let part of the body collect on the request.
async function testEarlierMiddlewareWaited() {
  var parser = b.middleware.bodyParser({});
  for (var ended of ["seen", "pending"]) {
    await _served(http2.createServer(async function (req, res) {
      if (ended === "seen") { req.resume(); await new Promise(function (resolve) { req.on("end", resolve); }); }
      else {
        req.read(0);
        await helpers.waitUntil(function () { return req.stream.readableEnded; }, { timeoutMs: 5000, label: "http2: the stream has ended" });
      }
      var answered = false;
      parser(req, res, function () { answered = true; res.end("ok"); });
      setTimeout(function () { if (!answered) { res.statusCode = 500; res.end(); } }, 2000);
    }), async function (port) {
      var reply = await _overHttp2("http://127.0.0.1:" + port, { method: "POST", endLater: true, headers: { "content-type": "application/json" } });
      check("http2: an empty request whose end was " + ended + " before the parser ran is passed on", reply[":status"] === 200, reply[":status"]);
    });
  }

  var quota = b.middleware.dailyByteQuota({ bytesPerDay: LIMIT * 2, audit: false });
  await _served(http2.createServer(async function (req, res) {
    req.read(0);
    await helpers.waitUntil(function () { return req.readableLength > 0; }, { timeoutMs: 5000, label: "http2: the body is buffered on the request" });
    quota(req, res, function () { res.end("ok"); });
  }), async function (port) {
    var target = { body: "x".repeat(LIMIT * 4) };
    await _overHttp2("http://127.0.0.1:" + port, target);
    var second = await _overHttp2("http://127.0.0.1:" + port, target);
    check("quota: HTTP/2 body bytes buffered on the request are counted", second[":status"] === 429, second[":status"]);
  });
}

// Cancel an HTTP/2 upload after the server has part of its body.
async function _cancelUpload(handler, headers, body, arrived) {
  await _served(http2.createServer(handler), async function (port) {
    var client = http2.connect("http://127.0.0.1:" + port);
    client.on("error", function () {});
    var stream = client.request(Object.assign({ ":method": "POST", ":path": "/" }, headers));
    stream.on("error", function () {});
    try {
      stream.write(body);
      await helpers.waitUntil(arrived, { timeoutMs: 5000, label: "http2 cancel: part of the body arrived" });
      stream.close(http2.constants.NGHTTP2_CANCEL);
      await new Promise(function (resolve) { stream.on("close", resolve); });
    } finally { client.destroy(); }
  });
}

async function testCanceledUploads() {
  var multipart = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\npart";
  for (var item of [["application/json", "{\"a\":"], ["multipart/form-data; boundary=b", multipart]]) {
    var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
    var settled = null;
    var passed = false;
    var got = false;
    await _cancelUpload(function (req, res) {
      req.stream.once("readable", function () { got = true; });
      parser(req, res, function () { passed = true; }).then(function () { settled = "ok"; }, function (e) { settled = e; });
    }, { "content-type": item[0] }, item[1], function () { return got; });
    await helpers.waitUntil(function () { return settled !== null; },
      { timeoutMs: 8000, label: "http2 cancel: the parser settles for " + item[0] });
    check("http2: a canceled " + item[0] + " upload does not reach the handler", settled === "ok" && passed === false, settled);
  }

  var stored;
  var received = 0;
  var quota = b.middleware.dailyByteQuota({ bytesPerDay: LIMIT * 1024, audit: false, cache: {
    get: async function () { return stored; },
    update: async function (_key, change) { stored = change(stored).value; },
  } });
  await _cancelUpload(function (req, res) {
    quota(req, res, function () { req.on("data", function (c) { received += c.length; }); });
  }, { "content-type": "text/plain", "content-length": "1000000" }, "x".repeat(LIMIT), function () { return received === LIMIT; });
  await helpers.waitUntil(function () { return stored !== undefined; }, { timeoutMs: 5000, label: "quota: a canceled HTTP/2 upload is counted" });
  var used = stored.bins.reduce(function (sum, n) { return sum + n; }, 0);
  check("quota: a canceled HTTP/2 upload is charged for what arrived", used >= LIMIT && used < LIMIT * 2, used);
}

async function testQuotaCountsBodiesWithoutALength() {
  var parser = b.middleware.bodyParser({ json: { limit: LIMIT * 8 } });
  var body = JSON.stringify({ a: "x".repeat(LIMIT * 4) });
  function limited() {
    var quota = b.middleware.dailyByteQuota({ bytesPerDay: LIMIT * 2, audit: false });
    return function (req, res) { quota(req, res, function () { parser(req, res, function () { res.end("ok"); }); }); };
  }
  var target = { body: body, headers: {} };
  await _served(http2.createServer(limited()), async function (port) {
    await _overHttp2("http://127.0.0.1:" + port, target);
    var second = await _overHttp2("http://127.0.0.1:" + port, target);
    check("quota: an HTTP/2 body without Content-Length is counted", second[":status"] === 429, second[":status"]);
  });
  await _served(http.createServer(limited()), async function (port) {
    var chunked = { body: body, headers: { "transfer-encoding": "chunked" } };
    await _overHttp1(port, chunked);
    var second = await _overHttp1(port, chunked);
    check("quota: a chunked HTTP/1.1 body is counted", second.statusCode === 429, second.statusCode);
  });
}

// Node reads the rest of an HTTP/1.1 body after the reply without handing it to
// the request, and a client can also disconnect before any reply.
async function testQuotaCountsBodiesNobodyReads() {
  var filler = "x".repeat(0x1000);
  var chunk = "1000\r\n" + filler + "\r\n";
  async function counted(name, reply, finish, opts) {
    opts = opts || {};
    var used = 0;
    var requests = 0;
    // Node stops reading a connection once enough of the body is unread, so the
    // case where nothing reads it sends less.
    var blocks = opts.holdLookup ? 1 : 4;
    var lookups = 0;
    var release = null;
    var held = opts.holdLookup ? new Promise(function (resolve) { release = resolve; }) : null;
    var stored;
    var cache = {
      get:    async function (key) {
        if (key !== "byteQuota:/") return undefined;
        lookups += 1;
        if (held) await held;
        return stored;
      },
      update: async function (key, change) {
        if (key !== "byteQuota:/") return;
        stored = change(stored).value;
        used = stored.bins.reduce(function (sum, n) { return sum + n; }, 0);
      },
    };
    var quota = b.middleware.dailyByteQuota({ bytesPerDay: LIMIT * 1024, audit: false, cache: cache,
      getKey: function (req) { return req.url; } });
    var server = http.createServer(function (req, res) {
      quota(req, res, function () {
        requests += 1;
        if (reply === "partial") { req.resume(); res.write("early" + "y".repeat(4 * 0x1000)); }
        else if (reply) res.end("early");
        else req.resume();
      });
    });
    await _served(server, async function (port) {
      var socket = net.connect(port, "127.0.0.1");
      var received = "";
      var closed = false;
      socket.on("data", function (data) { received += data; });
      socket.on("error", function () { closed = true; });
      socket.on("close", function () { closed = true; });
      socket.write("POST / HTTP/1.1\r\nHost: localhost\r\n" +
        (opts.declared ? "Content-Length: " + opts.declared : "Transfer-Encoding: chunked") + "\r\n\r\n");
      await helpers.waitUntil(function () { return reply ? received.indexOf("early") !== -1 : (held ? lookups : requests) === 1; },
        { timeoutMs: 5000, label: "quota: " + name + ": the request reached the handler" });
      for (var i = 0; reply !== "partial" && i < blocks; i += 1) socket.write(opts.declared ? filler : chunk);
      finish(socket);
      try {
        await helpers.waitUntil(function () { return closed; }, { timeoutMs: 5000, label: "quota: " + name + ": the connection closed" });
        if (release) {
          check("quota: " + name + " waits for the lookup", used === 0, used);
          release();
        }
        await helpers.waitUntil(function () { return used >= blocks * 0x1000; },
          { timeoutMs: 5000, label: "quota: " + name + " is counted" });
      } finally {
        if (release) release();
        socket.destroy();
      }
    });
    check("quota: " + name + " is counted once", used < (blocks + 1) * 0x1000, used);
  }
  await counted("a body that arrives after the reply", true, function (socket) { socket.end("0\r\n\r\n"); });
  await counted("a body cut off before any reply", false, function (socket) { socket.end(); });
  await counted("a body followed by a pipelined request", true, function (socket) {
    socket.end("0\r\n\r\nGET /next HTTP/1.1\r\nHost: localhost\r\nX-Filler: " + filler + filler + "\r\n\r\n");
  });
  await counted("a declared body cut off before any reply", false, function (socket) { socket.end(); }, { declared: 1000000 });
  await counted("a body cut off during the quota lookup", false, function (socket) { socket.end(); }, { holdLookup: true });
  await counted("a response cut off before its end", "partial", function (socket) { socket.write("0\r\n\r\n", function () { socket.destroy(); }); });
}

async function run() {
  var warnings = [];
  function onWarning(w) { warnings.push(w.name + ": " + w.message); }
  function unsupported() { return warnings.filter(function (w) { return /^UnsupportedWarning/.test(w); }); }
  process.on("warning", onWarning);
  try {
    for (var target of await _targets()) {
      var handler = _withNext(target.handler);
      var over2 = await _served(http2.createServer(handler), function (port) {
        return _overHttp2("http://127.0.0.1:" + port, target);
      });
      check("http2: " + target.name + " is answered with " + target.status, over2[":status"] === target.status, over2[":status"]);
      var over1 = await _served(http.createServer(handler), function (port) { return _overHttp1(port, target); });
      check("http1: " + target.name + " sends Connection: " + target.connection,
        over1.statusCode === target.status && over1.headers.connection === target.connection,
        over1.statusCode + " " + over1.headers.connection);
    }

    var pair = tls.selfSignedPair();
    var router = new b.router.Router({ tls0Rtt: "refuse" });
    router.get("/", function (req, res) { res.end("ok"); });
    var server = router.listen(0, undefined, { key: pair.key, cert: pair.cert }, "127.0.0.1");
    try {
      await helpers.waitUntil(function () { return server.address() !== null; }, { timeoutMs: 5000, label: "http2 connection header: router listening" });
      var early = await _overHttp2("https://localhost:" + server.address().port, { headers: { "early-data": "1" } },
        { ca: [pair.cert], lookup: function (host, opts, cb) { cb(null, opts.all ? [{ address: "127.0.0.1", family: 4 }] : "127.0.0.1", 4); } });
      check("http2: a refused early-data request is answered with 425", early[":status"] === 425, early[":status"]);
    } finally { await new Promise(function (resolve) { server.close(resolve); }); }

    await new Promise(function (resolve) { setImmediate(resolve); });
    check("http2: no reply sets a header HTTP/2 does not allow", unsupported().length === 0, unsupported().join(" | "));

    // Node writes the warning once per process, so the control runs last.
    await _served(http2.createServer(function (req, res) { res.setHeader("Connection", "close"); res.end(); }), async function (port) {
      await _overHttp2("http://127.0.0.1:" + port, {});
    });
    await helpers.waitUntil(function () { return unsupported().length === 1; },
      { timeoutMs: 5000, label: "http2 connection header: the control handler causes a warning" });

    await testCanceledUploads();
    await testEarlierMiddlewareWaited();
    await testBodiesWithoutALength();
    await testQuotaCountsBodiesWithoutALength();
    await testQuotaCountsBodiesNobodyReads();
  } finally { process.removeListener("warning", onWarning); }
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[http2-connection-header] OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }
  );
}
