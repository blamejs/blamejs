// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * How often each sender that takes a `retry` option sends one message when the
 * first attempt fails, over HTTP/1.1 and over h2c. An outage is retried. An
 * answer that refuses the request is not.
 */

var fs      = require("node:fs");
var os      = require("node:os");
var path    = require("node:path");
var http    = require("node:http");
var http2   = require("node:http2");
var stream  = require("node:stream");
var C       = require("../../lib/constants");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var LOCAL = { allowInternal: true, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL };
var RETRY = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 };
var AWS   = { region: "us-east-1", accessKeyId: "AKIATEST", secretAccessKey: "secret-test-key" };

function _sink(name, extra) {
  return async function (url, retry) {
    var made = require("../../lib/log-stream-" + name).create(Object.assign({
      url: url, endpoint: url, batchSize: 1, maxBatchAgeMs: 50, retry: retry, onDrop: function () {},
    }, LOCAL, extra));
    try { await made.emit({ ts: Date.now(), level: "info", message: "delivery" }); }
    finally { await made.close(); }
  };
}

var SENDERS = {
  "b.webhook.signer().send": function (url, retry) {
    return b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: retry, http: LOCAL })
      .send({ url: url, body: "{}" });
  },
  "b.notify httpJson": function (url, retry) {
    var transport = b.notify.transports.httpJson({ url: url, allowHttp: true, allowInternal: true });
    return b.notify.create({ channels: { hook: { transport: transport, retry: retry } },
      auditSuccess: false, auditFailures: false })
      .send({ channel: "hook", message: { text: "delivery" } });
  },
  "the webhook log sink": _sink("webhook", {}),
  "the OTLP log sink":    _sink("otlp", {}),
  "the CloudWatch log sink": _sink("cloudwatch", Object.assign({ logGroupName: "g", logStreamName: "s" }, AWS)),
};

function _status(code) {
  return function (_req, res) { res.statusCode = code; res.end("no"); };
}
function _reset(name) {
  return function (req) { req.stream.close(http2.constants["NGHTTP2_" + name]); };
}

// [how the first attempt fails, the handler, the number of requests expected]
var H1 = [
  ["a 503",                 _status(503), 2],
  ["a 429",                 _status(429), 2],
  ["a lost connection",     function (req) { req.socket.destroy(); }, 2],
  ["a 400",                 _status(400), 1],
  ["a 401",                 _status(401), 1],
];
var H2 = [
  ["a 503",                 _status(503), 2],
  ["a lost connection",     function (req) { req.stream.session.socket.destroy(); }, 2],
  ["REFUSED_STREAM",        _reset("REFUSED_STREAM"), 2],
  ["CANCEL",                _reset("CANCEL"), 2],
  ["PROTOCOL_ERROR",        _reset("PROTOCOL_ERROR"), 1],
  ["a 400",                 _status(400), 1],
];

async function _count(kind, handler, send, retry) {
  var seen = 0;
  var error = null;
  function onRequest(req, res) {
    seen += 1;
    req.on("error", function () { /* the test ends it */ });
    res.on("error", function () { /* the test ends it */ });
    req.resume();
    if (seen === 1) handler(req, res); else res.end("{}");
  }
  var server = kind === "h2" ? http2.createServer(onRequest) : http.createServer(onRequest);
  var sessions = [];
  server.on("session", function (s) { sessions.push(s); s.on("error", function () { /* the test ends it */ }); });
  var port = await helpers.listenOnRandomPort(server, "127.0.0.1");
  try { await send("http://127.0.0.1:" + port + "/", retry); }
  catch (e) { error = e; }
  finally {
    sessions.forEach(function (s) { s.destroy(); });
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise(function (resolve) { server.close(resolve); });
    b.httpClient._resetForTest();
  }
  return { seen: seen, error: error };
}

// The senders have no preferH2 option, so the request adds it.
async function _over(kind, fn) {
  if (kind !== "h2") return await fn();
  var request = b.httpClient.request;
  b.httpClient.request = function (opts) { return request(Object.assign({}, opts, { preferH2: true })); };
  try { return await fn(); }
  finally { b.httpClient.request = request; }
}

async function testAttempts() {
  for (var kind of ["h1", "h2"]) {
    await _over(kind, async function () {
      for (var name of Object.keys(SENDERS)) {
        for (var row of kind === "h2" ? H2 : H1) {
          var got = await _count(kind, row[1], SENDERS[name], RETRY);
          check(kind + ": " + name + " sends " + row[2] + " time(s) after " + row[0], got.seen === row[2],
            got.seen + " " + (got.error && got.error.code + " " + got.error.message));
        }
        var never = Object.assign({ isRetryable: function () { return false; } }, RETRY);
        var once = await _count(kind, _status(503), SENDERS[name], never);
        check(kind + ": " + name + " uses the isRetryable it is given", once.seen === 1, once.seen);
      }
    });
  }
}

// The error keeps its class and gains the status, and a refusal stays permanent.
async function testErrorShape() {
  var classes = {
    "b.webhook.signer().send": [b.webhook.WebhookError, "WebhookError"],
    "b.notify httpJson":       [b.notify.NotifyError, "NotifyError"],
  };
  for (var name of Object.keys(classes)) {
    var one = Object.assign({}, RETRY, { maxAttempts: 1 });
    var outage = (await _count("h1", _status(503), SENDERS[name], one)).error;
    var refusal = (await _count("h1", _status(400), SENDERS[name], one)).error;
    check(name + ": the error keeps its class", outage instanceof classes[name][0] &&
      outage.name === classes[name][1] && outage["is" + classes[name][1]] === true, outage && outage.name);
    check(name + ": an outage is not permanent and carries the status",
      outage.permanent === false && outage.statusCode === 503, outage.permanent + " " + outage.statusCode);
    check(name + ": a 400 is permanent and carries the status",
      refusal.permanent === true && refusal.statusCode === 400, refusal.permanent + " " + refusal.statusCode);
  }
  var bad = null;
  try { b.webhook.signer({}); } catch (e) { bad = e; }
  check("b.webhook: a configuration error stays permanent", bad !== null && bad.permanent === true);
}

function _sqs(fn, extra) {
  return async function (url, retry) {
    b.queue._resetForTest();
    b.queue.init({ sweepIntervalMs: 0, backends: { main: Object.assign({
      protocol: "sqs", endpoint: url, accountId: "123456789012", retry: retry || RETRY,
    }, LOCAL, AWS, extra) } });
    try { await fn(); }
    finally { b.queue._resetForTest(); }
  };
}

async function testQueueSqs() {
  for (var kind of ["h1", "h2"]) {
    await _over(kind, async function () {
      for (var row of kind === "h2" ? H2 : H1) {
        var got = await _count(kind, row[1], _sqs(function () { return b.queue.size("jobs"); }), RETRY);
        check(kind + ": the SQS queue sends " + row[2] + " time(s) after " + row[0], got.seen === row[2],
          got.seen + " " + (got.error && got.error.code + " " + got.error.message));
      }
    });
  }
}

// A receiver that answers each request with the next handler, then with 200.
async function _receiver(handlers, fn) {
  var bodies = [];
  var server = http.createServer(function (req, res) {
    var chunks = [];
    req.on("error", function () { /* the test ends it */ });
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      bodies.push(Buffer.concat(chunks).toString("utf8"));
      var handler = handlers[Math.min(bodies.length, handlers.length) - 1];
      if (handler) handler(req, res, bodies[bodies.length - 1]); else res.end("{}");
    });
  });
  var port = await helpers.listenOnRandomPort(server, "127.0.0.1");
  var error = null;
  try { await fn("http://127.0.0.1:" + port + "/"); }
  catch (e) { error = e; }
  finally {
    server.closeAllConnections();
    await new Promise(function (resolve) { server.close(resolve); });
    b.httpClient._resetForTest();
  }
  return { bodies: bodies, error: error };
}

var PRIVATE = "db-password-in-a-stack-trace";
function _privateAnswer(code) {
  return function (_req, res) { res.statusCode = code; res.end(PRIVATE); };
}

function _errorPage(err) {
  var out = { status: 0, body: "" };
  var res = {
    headersSent: false, writableEnded: false, statusCode: 0,
    setHeader: function () {}, getHeader: function () {}, removeHeader: function () {},
    writeHead: function (s) { this.statusCode = s; return this; },
    write: function (c) { out.body += c; return true; },
    end: function (c) { out.body += c || ""; out.status = this.statusCode; this.writableEnded = true; },
  };
  var handler = b.errorPage.create({ mode: "prod", audit: false });
  handler(err, { method: "POST", url: "/", headers: { accept: "application/json" } }, res, function () {});
  return out;
}

// What a receiver answered stays out of the application's own answer.
async function testReceiverAnswerIsNotRelayed() {
  var sends = Object.assign({
    "b.httpClient.request": function (url) { return b.httpClient.request(Object.assign({ url: url }, LOCAL)); },
    "b.httpClient.request in stream mode": function (url) {
      return b.httpClient.request(Object.assign({ url: url, responseMode: "stream" }, LOCAL));
    },
    "a request with an AuthError class": function (url) {
      return b.httpClient.request(Object.assign({ url: url, errorClass: b.frameworkError.AuthError }, LOCAL));
    },
    "the SQS queue": _sqs(function () { return b.queue.size("jobs"); }),
  }, { "b.webhook.signer().send": SENDERS["b.webhook.signer().send"], "b.notify httpJson": SENDERS["b.notify httpJson"] });
  var once = Object.assign({}, RETRY, { maxAttempts: 1 });
  for (var name of Object.keys(sends)) {
    for (var code of [401, 503]) {
      var got = await _receiver([_privateAnswer(code)], function (url) { return sends[name](url, once); });
      check(name + ": the send failed on " + code, got.error !== null && got.bodies.length === 1);
      var page = _errorPage(got.error);
      check(name + ": the error page does not relay a " + code + " body", page.body.length > 0 &&
        page.body.indexOf(PRIVATE) === -1, page.body);
      var isAuth = name.indexOf("AuthError") !== -1;
      check(name + ": the error page answers " + (isAuth ? 401 : 500) + " for a receiver's " + code,
        page.status === (isAuth ? 401 : 500), page.status);
      var problem = b.problemDetails.fromError(got.error);
      check(name + ": problem details do not relay a " + code, problem.status === 500 &&
        JSON.stringify(problem).indexOf(PRIVATE) === -1, JSON.stringify(problem));
    }
  }
  var own = Object.assign(new Error("no such order"), { statusCode: 404, code: "shop/no-order" });
  var ownPage = _errorPage(own);
  check("an application's own statusCode still reaches the client", ownPage.status === 404 &&
    ownPage.body.indexOf("no such order") !== -1, ownPage.status + " " + ownPage.body);
  check("an application's own statusCode still reaches problem details",
    b.problemDetails.fromError(own).status === 404);
}

// The middlewares that write an implementation's error into their answer.
async function testMiddlewaresDoNotRelay() {
  var failed = await _receiver([_privateAnswer(403)], function (url) {
    return b.httpClient.request(Object.assign({ url: url }, LOCAL));
  });
  var fail = async function () { throw failed.error; };
  var users = { create: fail, read: fail, update: fail, patch: fail, remove: fail, list: fail };
  var store = { create: fail, head: fail, append: fail, terminate: fail };
  var scim = b.middleware.scimServer({ basePath: "/scim/v2", users: users, bulk: { maxOperations: 5 } });
  var tus = b.middleware.tusUpload({ mountPath: "/files", store: store });
  var working = b.middleware.tusUpload({ mountPath: "/partial", store: Object.assign({}, store, {
    create: async function () { return { id: "u1", offset: 0, length: 4, metadata: {} }; },
    head: async function () { return { id: "u1", offset: 0, length: 4, metadata: {} }; },
  }) });
  var server = http.createServer(function (req, res) {
    scim(req, res, function () { tus(req, res, function () { working(req, res, function () { res.end("next"); }); }); });
  });
  var port = await helpers.listenOnRandomPort(server, "127.0.0.1");
  var tusHeaders = { "Tus-Resumable": "1.0.0" };
  var chunk = { "Content-Type": "application/offset+octet-stream", "Upload-Offset": "0" };
  var requests = {
    "a SCIM read":   { path: "/scim/v2/Users/1", method: "GET" },
    "a SCIM bulk operation": { path: "/scim/v2/Bulk", method: "POST",
      headers: { "Content-Type": "application/scim+json" },
      body: JSON.stringify({ schemas: ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
        Operations: [{ method: "DELETE", path: "/Users/1" }] }) },
    "a tus create":  { path: "/files", method: "POST", headers: Object.assign({ "Upload-Length": "4" }, tusHeaders) },
    "a tus info":    { path: "/files/u1", method: "HEAD", headers: tusHeaders },
    "a tus append":  { path: "/partial/u1", method: "PATCH", headers: Object.assign({}, tusHeaders, chunk), body: "abcd" },
    "a tus create with a body": { path: "/partial", method: "POST", body: "abcd",
      headers: Object.assign({ "Upload-Length": "4" }, tusHeaders, chunk) },
  };
  try {
    for (var name of Object.keys(requests)) {
      var r = requests[name];
      var res = await b.httpClient.request(Object.assign({
        url: "http://127.0.0.1:" + port + r.path, method: r.method, headers: r.headers, body: r.body,
        responseMode: "always-resolve",
      }, LOCAL));
      var body = res.body.toString("utf8");
      check(name + ": the other server's answer is not relayed", body.indexOf(PRIVATE) === -1 &&
        body !== "next" && res.statusCode !== 403 && body.indexOf("\"403\"") === -1 &&
        (r.method === "HEAD" || /another service failed|store create failed|store append failed/.test(body)),
        res.statusCode + " " + body);
    }
  } finally {
    server.closeAllConnections();
    await new Promise(function (resolve) { server.close(resolve); });
    b.httpClient._resetForTest();
  }
}

async function testNotifyTimeout() {
  var channel = null;
  var got = await _receiver([function () { /* never answers */ }], function (url) {
    channel = b.notify.create({ auditSuccess: false, auditFailures: false, channels: { hook: {
      transport: b.notify.transports.httpJson({ url: url, allowHttp: true, allowInternal: true }),
      retry: RETRY, timeoutMs: 150, breaker: { failureThreshold: 2, cooldownMs: 60000 },
    } } });
    return channel.send({ channel: "hook", message: { text: "x" } });
  });
  check("b.notify retries a channel timeout", got.bodies.length === 3, got.bodies.length);
  check("b.notify reports a channel timeout as transient", got.error.code === "ETIMEDOUT" &&
    got.error.permanent === false && got.error.isNotifyError === true, got.error.code + " " + got.error.permanent);
}

// One send counts once, however many attempts it made.
async function testBreakerCountsSends() {
  var notify = null;
  var codes = [];
  var got = await _receiver([_status(503)], async function (url) {
    notify = b.notify.create({ auditSuccess: false, auditFailures: false, channels: { hook: {
      transport: b.notify.transports.httpJson({ url: url, allowHttp: true, allowInternal: true }),
      retry: RETRY, breaker: { failureThreshold: 2, cooldownMs: 60000 },
    } } });
    for (var i = 0; i < 3; i += 1) {
      try { await notify.send({ channel: "hook", message: { text: "x" } }); }
      catch (e) { codes.push(e.statusCode || (e.cause && e.cause.code)); }
    }
  });
  check("b.notify: the breaker opens after failureThreshold sends", got.bodies.length === 6 &&
    codes.join() === "503,503,CIRCUIT_OPEN", got.bodies.length + " " + codes.join());

  codes = [];
  got = await _receiver([_status(503)], _sqs(async function () {
    for (var j = 0; j < 3; j += 1) {
      try { await b.queue.size("jobs"); } catch (e) { codes.push(e.statusCode || e.code); }
    }
  }, { breaker: { failureThreshold: 2, cooldownMs: 60000 } }));
  check("the SQS queue: the breaker opens after failureThreshold calls", got.bodies.length === 6 &&
    codes.join() === "503,503,CIRCUIT_OPEN", got.bodies.length + " " + codes.join());
}

// The receiver accepts the first request and the connection drops before the
// answer, so its replay check refuses the repeat.
async function testReplayRefusalAfterAnUnknownOutcome() {
  var signing = function () { return b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" } }); };
  var sends = {
    "b.webhook.signer().send": SENDERS["b.webhook.signer().send"],
    "b.notify httpJson with signing": function (url, retry) {
      var transport = b.notify.transports.httpJson({
        url: url, allowHttp: true, allowInternal: true, signing: signing(),
      });
      return b.notify.create({ channels: { hook: { transport: transport, retry: retry } },
        auditSuccess: false, auditFailures: false }).send({ channel: "hook", message: { text: "x" } });
    },
  };
  for (var name of Object.keys(sends)) {
    var verifier = b.webhook.verifier({
      algo: "hmac-sha3-512", keys: { v1: "secret" }, nonceStore: b.nonceStore.create({ backend: "memory" }),
    });
    var accepted = 0;
    var refused = [];
    var handler = function (req, res, body) {
      verifier.verify({ body: body, headers: req.headers }).then(
        function () { accepted += 1; req.socket.destroy(); },
        function (e) { refused.push(e.code); res.statusCode = 401; res.end(e.code); });
    };
    var got = await _receiver([handler], function (url) { return sends[name](url, RETRY); });
    check(name + ": the receiver accepts the message once", accepted === 1 &&
      refused.join() === "webhook/replay", accepted + " " + refused.join());
    check(name + ": the lost connection is reported, not the refused repeat", got.error !== null &&
      got.error.permanent === false && got.error.statusCode === undefined &&
      got.error.repeatError && got.error.repeatError.statusCode === 401,
      got.error && got.error.message + " " + got.error.statusCode);
  }
  var plain = await _receiver([_status(401)], function (url) { return sends["b.webhook.signer().send"](url, RETRY); });
  check("a 401 to the first request is reported as it is", plain.error.statusCode === 401 &&
    plain.error.permanent === true && plain.bodies.length === 1);
}

function _dropped(req) { req.socket.destroy(); }

function _hook(url, extra) {
  return b.notify.transports.httpJson(Object.assign({ url: url, allowHttp: true, allowInternal: true }, extra));
}
function _notifier(transport, extra) {
  return b.notify.create({ auditSuccess: false, auditFailures: false,
    channels: { hook: Object.assign({ transport: transport, retry: RETRY }, extra) } });
}

// A verifier that has seen the id refuses the repeat, although the handler
// behind it answered 503 and did not handle the message.
async function testRepeatRefusedAfterABusyHandler() {
  for (var name of ["b.webhook.signer().send", "b.notify httpJson"]) {
    var verifier = b.webhook.verifier({ algo: "hmac-sha3-512", keys: { v1: "secret" },
      nonceStore: b.nonceStore.create({ backend: "memory" }) });
    var got = await _receiver([function (req, res, body) {
      verifier.verify({ body: body, headers: req.headers }).then(
        function () { res.statusCode = 503; res.end(); },
        function () { res.statusCode = 401; res.end(); });
    }], function (url) {
      var signer = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: RETRY, http: LOCAL });
      return name === "b.webhook.signer().send" ? signer.send({ url: url, body: "{}" })
        : _notifier(_hook(url, { signing: signer })).send({ channel: "hook", message: {} });
    });
    check(name + ": a replay refusal after a 503 does not tell the sender to give up", got.bodies.length === 2 &&
      got.error.permanent === false && got.error.statusCode === 503 && got.error.repeatError.statusCode === 401,
      got.bodies.length + " " + got.error.statusCode + " " + got.error.permanent);
  }
}

// An attempt that may have been accepted outranks the refusal after it. One
// that was answered with a retryable status outranks only a refusal that the
// repeat itself can cause.
async function testWhichErrorIsReported() {
  var plainClient = { request: async function (opts) {
    var res = await b.httpClient.request(Object.assign({}, opts, { responseMode: "always-resolve", errorClass: undefined }));
    return { statusCode: res.statusCode, body: res.body };
  } };
  var sends = {
    "b.webhook.signer().send": SENDERS["b.webhook.signer().send"],
    "b.notify httpJson":       SENDERS["b.notify httpJson"],
    "b.notify with a client that resolves on every status": function (url) {
      return _notifier(_hook(url, { httpClient: plainClient })).send({ channel: "hook", message: { text: "x" } });
    },
  };
  // [the answers, the status reported, whether the error is permanent, the status of the repeat]
  var rows = [
    [[_status(503), _status(410)],           410,       true,  undefined],
    [[_status(429), _status(400)],           400,       true,  undefined],
    [[_dropped, _status(410)],               undefined, false, 410],
    [[_dropped, _status(503), _status(401)], undefined, false, 401],
    [[_status(504), _status(401)],           504,       false, 401],
    [[_status(500), _status(401)],           500,       false, 401],
    [[_status(502), _status(409)],           502,       false, 409],
    [[_status(503), _status(401)],           503,       false, 401],
    [[_status(429), _status(409)],           429,       false, 409],
    [[_status(503), _status(429), _status(403)], 429,   false, 403],
  ];
  for (var name of Object.keys(sends)) {
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var got = await _receiver(row[0], function (url) { return sends[name](url, RETRY); });
      var repeat = got.error && got.error.repeatError;
      check(name + ": row " + i + " reports the right error", got.error !== null &&
        got.error.statusCode === row[1] && got.error.permanent === row[2] &&
        (repeat ? repeat.statusCode : undefined) === row[3] && got.bodies.length === row[0].length,
        got.error && [got.error.statusCode, got.error.permanent, repeat && repeat.statusCode, got.bodies.length].join());
    }
  }
  for (var code of ["ECONNREFUSED", "ENOTFOUND"]) {
    var calls = 0;
    var refused = null;
    try {
      await require("../../lib/retry")._withDeliveryRetry(async function () {
        calls += 1;
        throw calls === 1 ? Object.assign(new Error("not sent"), { code: code })
          : Object.assign(new Error("gone"), { statusCode: 410 });
      }, RETRY);
    } catch (e) { refused = e; }
    check("a refusal after " + code + " is reported as it is", refused.statusCode === 410 &&
      refused.repeatError === undefined, refused.message);
  }
  await _over("h2", async function () {
    var got = await _count("h2", _reset("REFUSED_STREAM"), SENDERS["b.webhook.signer().send"], { maxAttempts: 1 });
    check("a stream the server refused is reported as unprocessed", got.error.unprocessed === true &&
      got.error.unanswered === undefined, got.error.code);
  });
}

// A failure the sender may repeat is not reported as permanent.
async function testNotifyPermanence() {
  var codes = [];
  await _receiver([_status(503)], async function (url) {
    var notify = _notifier(_hook(url), { retry: { maxAttempts: 1 }, breaker: { failureThreshold: 1, cooldownMs: 60000 } });
    for (var i = 0; i < 2; i += 1) {
      try { await notify.send({ channel: "hook", message: { text: "x" } }); } catch (e) { codes.push(e); }
    }
  });
  check("b.notify: an open breaker is not a permanent failure", codes.length === 2 &&
    codes[1].cause && codes[1].cause.code === "CIRCUIT_OPEN" && codes[1].permanent === false,
    codes[1] && codes[1].permanent);
  var plain = { send: async function () { throw Object.assign(new Error("lost"), { unanswered: true }); } };
  var error = null;
  try { await _notifier(plain, { retry: { maxAttempts: 1 } }).send({ channel: "hook", message: {} }); }
  catch (e) { error = e; }
  check("b.notify: an unanswered request is not a permanent failure", error.permanent === false, error.permanent);
  var marked = { send: async function () { throw Object.assign(new Error(PRIVATE), { upstream: true }); } };
  try { await _notifier(marked, { retry: { maxAttempts: 1 } }).send({ channel: "hook", message: {} }); }
  catch (e) { error = e; }
  check("b.notify: a transport's upstream mark is kept without a status", error.upstream === true &&
    JSON.stringify(b.problemDetails.fromError(error)).indexOf(PRIVATE) === -1);
}

// The timeout cancels the attempt before the next one starts.
async function testNotifyTimeoutCancelsTheAttempt() {
  var closed = 0;
  var hang = function (req) { req.socket.once("close", function () { closed += 1; }); };
  var got = await _receiver([hang], async function (url) {
    var error = null;
    try { await _notifier(_hook(url), { timeoutMs: 150, serialize: true }).send({ channel: "hook", message: {} }); }
    catch (e) { error = e; }
    await helpers.waitUntil(function () { return closed === 3; }, { timeoutMs: 5000,
      label: "b.notify: every attempt that timed out closed its connection" });
    throw error;
  });
  check("b.notify: a timed-out request does not stay open", got.error.code === "ETIMEDOUT" && closed === 3, closed);

  var signals = [];
  var earlierAborted = [];
  var custom = { send: function (_message, _opts, delivery) {
    earlierAborted.push(signals.every(function (s) { return s.aborted; }));
    signals.push(delivery.signal);
    return new Promise(function () { /* never settles */ });
  } };
  try { await _notifier(custom, { timeoutMs: 20 }).send({ channel: "hook", message: {} }); } catch (_e) { /* times out */ }
  check("b.notify: the signal of an attempt fires before the next attempt", signals.length === 3 &&
    earlierAborted.join() === "true,true,true", earlierAborted.join());

  var late = 0;
  var refusal = Object.assign(new Error("refused"), { statusCode: 400, permanent: true });
  var slow = { send: function (_message, _opts, delivery) {
    late += 1;
    return new Promise(function (_resolve, reject) {
      delivery.signal.addEventListener("abort", function () { reject(refusal); });
    });
  } };
  var error = null;
  try { await _notifier(slow, { timeoutMs: 20 }).send({ channel: "hook", message: {} }); } catch (e) { error = e; }
  check("b.notify: a refusal that arrives with the timeout is not sent again", late === 1 &&
    error.statusCode === 400 && error.permanent === true, late + " " + error.message);
}

// One transport that calls two others: each keeps its own body and signature.
async function testFallbackTransportSignsItsOwnRequest() {
  var signedWith = [];
  function _signing(label) {
    return { sign: function (body) { signedWith.push(label); return { "x-signed": label + ":" + body }; } };
  }
  var headers = [];
  var refuse = function (req, res) { headers.push(req.headers["x-signed"]); res.statusCode = 503; res.end(); };
  await _receiver([refuse], async function (url) {
    var first = _hook(url, { signing: _signing("a") });
    var second = _hook(url, { signing: _signing("b"), bodyFormat: "form" });
    await _notifier({ send: async function (message, sendOpts, delivery) {
      try { return await first.send(message, sendOpts, delivery); }
      catch (_e) { return await second.send(message, sendOpts, delivery); }
    } }, { retry: Object.assign({}, RETRY, { maxAttempts: 2 }) }).send({ channel: "hook", message: { n: 1 } });
  });
  check("b.notify: two transports in one send sign their own bodies", headers.join(" ") ===
    'a:{"n":1} b:n=1 a:{"n":1} b:n=1', headers.join(" "));
  check("b.notify: each signs every attempt", signedWith.join() === "a,b,a,b", signedWith.join());
}

// Attempts that take longer than the receiver's tolerance are still accepted,
// and still have the id of the first.
async function testLaterAttemptsAreSignedAgain() {
  for (var name of ["webhook", "notify"]) {
    var clock = Date.UTC(2026, 0, 1);
    var signer = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: RETRY,
      now: function () { return clock; }, http: LOCAL });
    var verifier = b.webhook.verifier({ algo: "hmac-sha3-512", keys: { v1: "secret" }, now: function () { return clock; } });
    var ids = [];
    var got = await _receiver([function (req, res) {
      ids.push(/id=([^,]+)/.exec(req.headers["webhook-signature"])[1]);
      clock += C.TIME.minutes(6);
      res.statusCode = 503;
      res.end();
    }, function (req, res, body) {
      verifier.verify({ body: body, headers: req.headers }).then(
        function (ok) { ids.push(ok.id); res.end("ok"); },
        function (e) { res.statusCode = 401; res.end(e.code); });
    }], function (url) {
      return name === "webhook" ? signer.send({ url: url, body: "{}" })
        : _notifier(_hook(url, { signing: signer })).send({ channel: "hook", message: {} });
    });
    check(name + ": an attempt after the receiver's tolerance is accepted", got.error === null,
      got.error && got.error.message);
    check(name + ": the later attempt keeps the id", ids.length === 2 && ids[0] === ids[1], ids.join());
  }
  var strict = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" } });
  check("sign keeps the id it is given", strict.sign("{}", { id: "abc" }).id === "abc");
  var refused = null;
  try { strict.sign("{}", { id: "a,b" }); } catch (e) { refused = e; }
  check("sign refuses an id that would break the header", refused !== null && refused.code === "webhook/bad-opt" &&
    /sign: id must be/.test(refused.message), refused && refused.message);
}

// Two requests in one attempt are two messages; the next attempt repeats them.
async function testOneAttemptWithTwoRequests() {
  var signer = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" } });
  for (var recipients of [["a", "b"], ["same", "same"]]) {
    var seen = [];
    function _record(status) {
      return function (req, res) {
        seen.push([/id=([^,]+)/.exec(req.headers["webhook-signature"])[1], req.headers["x-recipient"]]);
        res.statusCode = status;
        res.end();
      };
    }
    var got = await _receiver([_record(200), _record(503), _record(200), _record(200)], function (url) {
      var hook = _hook(url, { signing: signer });
      return _notifier({ send: async function (message, _sendOpts, delivery) {
        for (var to of recipients) await hook.send(message, { headers: { "x-recipient": to } }, delivery);
      } }).send({ channel: "hook", message: {} });
    });
    check("b.notify: two requests of one attempt (" + recipients.join() + ") have two ids, kept by the next attempt",
      got.error === null && seen.length === 4 && seen[0][0] !== seen[1][0] && seen[0][0] === seen[2][0] &&
      seen[1][0] === seen[3][0], JSON.stringify(seen));
  }
}

async function testATransportsVerdictAfterTheTimeout() {
  function _stall(_req, res) { res.writeHead(200); res.write("{\"o"); }
  var got = await _receiver([_stall], function (url) {
    return _notifier({ send: async function (_message, _sendOpts, delivery) {
      try {
        await b.httpClient.request(Object.assign({ url: url, method: "POST", body: "{}", signal: delivery.signal }, LOCAL));
      } catch (e) {
        throw Object.assign(new Error("accepted", { cause: e }), { permanent: e.answeredStatus === 200 });
      }
    } }, { timeoutMs: 200 }).send({ channel: "hook", message: {} });
  });
  check("b.notify: a transport's permanent error after the channel timeout ends the send", got.bodies.length === 1 &&
    got.error.permanent === true, got.bodies.length + " " + got.error.permanent);
}

// A module that reports another server's answer in its own error marks it.
async function testModulesMarkAnotherServersAnswer() {
  var idp = { issuer: "https://idp.example", clientId: "c", clientSecret: "s".repeat(48), allowHttp: true, allowInternal: true };
  var key = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  var calls = {
    "b.auth.oauth registerClient": function (url) {
      return b.auth.oauth.create(Object.assign({ redirectUri: "https://rp.example/cb", isOidc: false,
        authorizationEndpoint: url, tokenEndpoint: url, registrationEndpoint: url,
        httpClient: { responseMode: "always-resolve" } }, idp))
        .registerClient({ redirect_uris: ["https://rp.example/cb"] });
    },
    "b.auth.oauth refreshAccessToken": function (url) {
      return b.auth.oauth.create(Object.assign({ redirectUri: "https://rp.example/cb", isOidc: false,
        authorizationEndpoint: url, tokenEndpoint: url, httpClient: { responseMode: "always-resolve" } }, idp))
        .refreshAccessToken("refresh");
    },
    "b.auth.ciba startAuthentication": function (url) {
      return b.auth.ciba.client.create(Object.assign({ deliveryMode: "poll", tokenEndpoint: url,
        backchannelAuthenticationEndpoint: url }, idp)).startAuthentication({ loginHint: "a@example.com", scope: ["openid"] });
    },
    "b.mail.transports.http": function (url) {
      return b.mail.create({ transport: b.mail.transports.http(Object.assign({
        name: "relay", endpoint: url, serialize: function () { return { body: "{}" }; },
      }, LOCAL)) }).send({ from: "a@example.com", to: "b@example.com", subject: "s", text: "t" });
    },
    "b.a2a.tasks.get": function (url) {
      return b.a2a.tasks.get({ peerUrl: url, taskId: "task-0123456789abcdef" });
    },
    "b.acme fetchDirectory": function (url) {
      return b.acme.create({ directory: url, accountKey: key }).fetchDirectory();
    },
  };
  Object.assign(calls, {
    "b.auth.jwt.verifyExternal": function (url) {
      var head = Buffer.from(JSON.stringify({ alg: "ES256", kid: "k" })).toString("base64url");
      return b.auth.jwt.verifyExternal(head + ".e30.AAAA", { jwksUri: url, algorithms: ["ES256"],
        issuer: "https://idp.example", audience: "c" });
    },
    "b.auth.openidFederation.buildTrustChain": function (url) {
      return b.auth.openidFederation.buildTrustChain({ leafEntityId: url, trustAnchors: { "https://anchor.example": { keys: [] } } });
    },
  });
  function _privateJson(_req, res) {
    res.statusCode = 400;
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ error: PRIVATE, error_description: PRIVATE }));
  }
  var real = b.httpClient.request;
  var cases = [];
  Object.keys(calls).forEach(function (name) {
    cases.push([name, _privateAnswer(400), " after a text answer"], [name, _privateJson, " after a JSON answer"]);
  });
  for (var row of cases) {
    var call = row[0];
    var name = call + row[2];
    var got = await _receiver([row[1]], async function (url) {
      var given = /acme|a2a|jwt|openid/.test(call) ? "https://peer.example/" : url;
      b.httpClient.request = function (opts) { return real(Object.assign({}, opts, LOCAL, { url: url })); };
      try { return await calls[call](given); }
      finally { b.httpClient.request = real; }
    });
    var err = got.error;
    check(name + ": the error is marked", err !== null && got.bodies.length === 1 && err.upstream === true,
      err && err.code + " " + err.message);
    check(name + ": the answer is not relayed", JSON.stringify(b.problemDetails.fromError(err)).indexOf(PRIVATE) === -1 &&
      _errorPage(err).body.indexOf(PRIVATE) === -1);
  }
}

function _cutShort(_req, res) {
  res.writeHead(200, { "Content-Length": "100" });
  res.write("{\"ok\":");
  setImmediate(function () { res.destroy(); });
}

// A status that is not an error status cannot be the status of an error answer.
async function testAcceptedThenCutShort() {
  var direct = {
    "b.httpClient.request": function (url) { return b.httpClient.request(Object.assign({ url: url }, LOCAL)); },
    "b.httpClient.request in stream mode": async function (url) {
      var res = await b.httpClient.request(Object.assign({ url: url, responseMode: "stream" }, LOCAL));
      for await (var _chunk of res.body) { void _chunk; }
    },
    "b.httpClient.downloadStream": async function (url) {
      var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-cut-short-"));
      try {
        await b.httpClient.downloadStream(Object.assign({ url: url, dest: path.join(dir, "f") }, LOCAL));
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    },
  };
  for (var name of Object.keys(direct)) {
    var got = await _receiver([_cutShort], direct[name]);
    check(name + ": a truncated 200 is an error", got.error !== null && got.error.statusCode === 200 &&
      got.error.answeredStatus === 200,
    got.error && got.error.code + " " + got.error.statusCode + " " + got.error.answeredStatus);
    check(name + ": the error page answers 500 for a truncated 200", _errorPage(got.error).status === 500,
      _errorPage(got.error).status);
    check(name + ": problem details answer 500 for a truncated 200",
      b.problemDetails.fromError(got.error).status === 500);
  }
  var own = Object.assign(new Error("odd"), { statusCode: 200 });
  check("the error page never answers an error with a 200", _errorPage(own).status === 500, _errorPage(own).status);
  check("problem details never describe an error as a 200", b.problemDetails.fromError(own).status === 500);

  for (var sender of ["b.webhook.signer().send", "b.notify httpJson"]) {
    var cut = await _receiver([_cutShort], function (url) { return SENDERS[sender](url, RETRY); });
    check(sender + ": a message the receiver accepted is not sent again", cut.bodies.length === 1, cut.bodies.length);
    check(sender + ": the error says it was accepted and must not be sent again", cut.error !== null &&
      cut.error.statusCode === 200 && cut.error.permanent === true,
    cut.error && cut.error.statusCode + " " + cut.error.permanent);
    for (var code of [301, 302, 501, 505]) {
      var refused = await _receiver([_status(code)], function (url) { return SENDERS[sender](url, RETRY); });
      check(sender + ": a " + code + " is sent once and is permanent", refused.bodies.length === 1 &&
        refused.error.statusCode === code && refused.error.permanent === true,
      refused.bodies.length + " " + refused.error.statusCode + " " + refused.error.permanent);
    }
    for (var later of [429, 500, 503]) {
      var outage = await _receiver([_status(later)], function (url) { return SENDERS[sender](url, RETRY); });
      check(sender + ": a " + later + " is not permanent", outage.bodies.length === 3 &&
        outage.error.permanent === false, outage.bodies.length + " " + outage.error.permanent);
    }
  }
  var sized = await _receiver([_cutShort, null],
    _sqs(function () { return b.queue.size("jobs"); }));
  check("the SQS queue asks again after a truncated answer to a read", sized.bodies.length === 2, sized.bodies.length);
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-sqs-cut-"));
  await helpers.setupVaultOnly(dir);
  try {
    var queued = await _receiver([_cutShort], _sqs(function () { return b.queue.enqueue("jobs", { n: 1 }); }));
    check("the SQS queue does not send a job again after a truncated 200", queued.bodies.length === 1, queued.bodies.length);
    check("the SQS queue tells the caller not to send that job again", queued.error !== null &&
      queued.error.permanent === true && b.retry.isRetryable(queued.error) === false,
    queued.error && queued.error.permanent);
    var stalled = await _receiver([function (_req, res) { res.writeHead(200); res.write("{\"o"); }],
      _sqs(function () { return b.queue.enqueue("jobs", { n: 1 }); }, { timeoutMs: 300 }));
    check("the SQS queue does not send a job again after a stalled 200", stalled.bodies.length === 1 &&
      stalled.error.answeredStatus === 200 && stalled.error.permanent === true, stalled.bodies.length);
    var page = _errorPage(stalled.error);
    check("a stalled queue server is not the client's bad request", page.status === 500 &&
      /upstream-error/.test(page.body) && page.body.indexOf(stalled.error.message) === -1, page.status + " " + page.body);
  } finally { helpers.teardownVaultOnly(dir); }
  for (var sink of ["webhook", "otlp", "cloudwatch"]) {
    var drops = [];
    var aws = sink === "cloudwatch" ? Object.assign({ logGroupName: "g", logStreamName: "s" }, AWS) : {};
    var logged = await _receiver([_cutShort], function (url) {
      return _sink(sink, Object.assign({ onDrop: function (d) { drops.push(d.reason); } }, aws))(url, RETRY);
    });
    check("the " + sink + " log sink sends a batch the collector accepted once and does not report it as dropped",
      logged.bodies.length === 1 && drops.length === 0, logged.bodies.length + " " + drops.join());
  }
  async function _export(url, extra) {
    var exporter = b.observability.otlpExporter.create(Object.assign({ endpoint: url, maxAttempts: 3,
      backoffInitialMs: 1, allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL }, extra));
    exporter.queue({ name: "s", traceId: "0".repeat(31) + "1", spanId: "0".repeat(15) + "1",
      startTimeUnixNano: "1", endTimeUnixNano: "2", attributes: {} });
    var result = await exporter.flush();
    await exporter.shutdown();
    return result;
  }
  var result = null;
  var spans = await _receiver([_cutShort], async function (url) { result = await _export(url); });
  check("the OTLP exporter sends spans the collector accepted once", spans.error === null &&
    spans.bodies.length === 1 && result.sent === 1, spans.bodies.length + " " + JSON.stringify(result));
  var silent = await _receiver([function () { /* never answers */ }], async function (url) {
    result = await _export(url, { timeoutMs: 100, maxAttempts: 2 });
  });
  check("the OTLP exporter's timeoutMs ends a request that gets no answer", silent.bodies.length === 2 &&
    result.dropped === 1, silent.bodies.length + " " + JSON.stringify(result));
}

// A 200 whose body does not arrive whole: with a Content-Length or without, on
// the first attempt or a repeat.
async function testAcceptedInEveryWay() {
  function _chunked(end) {
    return function (_req, res) { res.writeHead(200); res.write("{\"o"); setTimeout(end, 10, res); };
  }
  var bodies = {
    "cut short":         _cutShort,
    "chunked, closed":   _chunked(function (res) { res.destroy(); }),
    "chunked, reset":    _chunked(function (res) { res.socket.resetAndDestroy(); }),
    "chunked, stalled":  _chunked(function () { /* the rest never comes */ }),
  };
  for (var name of Object.keys(bodies)) {
    for (var before of [[], [_status(500)], [_dropped]]) {
      var label = name + (before.length === 0 ? "" : before[0] === _dropped ? " after a lost connection" : " after a 500");
      var handlers = before.concat([bodies[name]]);
      var sent = await _receiver(handlers, function (url) {
        return b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: RETRY,
          http: Object.assign({ idleTimeoutMs: 300 }, LOCAL) }).send({ url: url, body: "{}" });
      });
      check("a webhook answered with a 200, " + label + ": not sent again, and the error has the status",
        sent.bodies.length === handlers.length && sent.error.answeredStatus === 200 && sent.error.permanent === true,
        sent.bodies.length + " " + sent.error.answeredStatus + " " + sent.error.permanent + " " + sent.error.code);
      var notified = await _receiver(handlers, function (url) {
        return _notifier(_hook(url), { timeoutMs: 400 }).send({ channel: "hook", message: {} });
      });
      check("a notification answered with a 200, " + label + ": not sent again, and the error has the status",
        notified.bodies.length === handlers.length && notified.error.answeredStatus === 200 &&
        notified.error.permanent === true, notified.bodies.length + " " + notified.error.answeredStatus + " " +
        notified.error.permanent + " " + notified.error.code);
      var drops = [];
      var logged = await _receiver(handlers, function (url) {
        return _sink("webhook", { timeoutMs: 300, onDrop: function (d) { drops.push(d.reason); } })(url, RETRY);
      });
      check("a log batch answered with a 200, " + label + ": delivered once",
        logged.bodies.length === handlers.length && drops.length === 0, logged.bodies.length + " " + drops.join());
    }
    var read = null;
    await _receiver([bodies[name]], async function (url) {
      try { await b.httpClient.request(Object.assign({ url: url, idleTimeoutMs: 300 }, LOCAL)); } catch (e) { read = e; }
    });
    check("a GET answered with a 200, " + name + ": still retryable for b.retry", read !== null &&
      read.answeredStatus === 200 && b.retry.isRetryable(read) === true, read && read.code);
    var spans = null;
    var exported = await _receiver([bodies[name]], async function (url) {
      var exporter = b.observability.otlpExporter.create({ endpoint: url, timeoutMs: 300, backoffInitialMs: 1,
        allowedProtocols: b.safeUrl.ALLOW_HTTP_ALL });
      exporter.queue({ name: "s", traceId: "0".repeat(31) + "1", spanId: "0".repeat(15) + "1",
        startTimeUnixNano: "1", endTimeUnixNano: "2", attributes: {} });
      spans = await exporter.flush();
      await exporter.shutdown();
    });
    check("spans answered with a 200, " + name + ": exported once", exported.bodies.length === 1 && spans.sent === 1,
      exported.bodies.length + " " + JSON.stringify(spans));

    var scimStatus = null;
    var bulkStatus = null;
    var listed = null;
    var resolved = null;
    await _receiver([bodies[name]], async function (url) {
      async function _backend() { return b.httpClient.request(Object.assign({ url: url, idleTimeoutMs: 300 }, LOCAL)); }
      var scim = b.middleware.scimServer({ basePath: "/scim/v2", bulk: { maxOperations: 5 },
        users: { read: _backend, list: _backend, create: _backend, update: _backend, patch: _backend, remove: _backend } });
      var front = http.createServer(function (req, res) { scim(req, res, function () { res.end(); }); });
      var port = await helpers.listenOnRandomPort(front, "127.0.0.1");
      var base = { responseMode: "always-resolve" };
      scimStatus = (await b.httpClient.request(Object.assign({
        url: "http://127.0.0.1:" + port + "/scim/v2/Users/1" }, base, LOCAL))).statusCode;
      bulkStatus = JSON.parse((await b.httpClient.request(Object.assign({
        url: "http://127.0.0.1:" + port + "/scim/v2/Bulk", method: "POST",
        headers: { "Content-Type": "application/scim+json" },
        body: JSON.stringify({ schemas: ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
          Operations: [{ method: "DELETE", path: "/Users/1" }] }) }, base, LOCAL))).body.toString("utf8")).Operations[0].status;
      await new Promise(function (r) { front.closeAllConnections(); front.close(r); });
      try {
        await require("../../lib/object-store/azure-blob-bucket-ops").create(Object.assign({ accountName: "acct",
          accountKey: Buffer.from("k".repeat(32)).toString("base64"), endpoint: url.slice(0, -1), timeoutMs: 300 }, LOCAL)).list();
      } catch (e) { listed = e; }
      try {
        await b.network.dns.resolver.create({ transport: { lookup: _backend } }).query("example.com", "A");
      } catch (e) { resolved = e; }
    });
    check("a SCIM backend answered with a 200, " + name + ": the client gets a 500", scimStatus === 500 &&
      bulkStatus === "500", scimStatus + " " + bulkStatus);
    check("an Azure container list answered with a 200, " + name + ": an error, not an empty list", listed !== null &&
      listed.answeredStatus === 200, listed && listed.message);
    check("a DNS transport answered with a 200, " + name + ": a connection failure that can be retried", resolved !== null &&
      resolved.code === "resolver/upstream-connection-failed" && b.retry.isRetryable(resolved) === true,
    resolved && resolved.code + " " + resolved.message);
  }
  var gcsKey = require("node:crypto").generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey
    .export({ type: "pkcs8", format: "pem" });
  var emptied = await _receiver([_cutShort], function (url) {
    return require("../../lib/object-store/gcs-bucket-ops").create(Object.assign({ projectId: "p", endpoint: url.slice(0, -1),
      tokenEndpoint: url, serviceAccount: { type: "service_account", project_id: "p", client_email: "a@example.com",
        private_key: gcsKey } }, LOCAL)).list();
  });
  check("a GCS token answered with a 200 that is cut short: the network error", emptied.error !== null &&
    emptied.error.code === "http-client/truncated-body", emptied.error && emptied.error.code);
  await _over("h2", async function () {
    var got = await _count("h2", function (req, res) {
      res.writeHead(200);
      res.write("{\"o");
      setTimeout(function () { req.stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR); }, 10);
    }, SENDERS["b.webhook.signer().send"], RETRY);
    check("a webhook answered with a 200 over HTTP/2 whose stream is reset: not sent again", got.seen === 1 &&
      got.error.answeredStatus === 200, got.seen + " " + got.error.answeredStatus);
  });
}

// A mail provider that accepted the message and then stalled is not asked again.
async function testAcceptedMailSaysSo() {
  function _stall(_req, res) { res.writeHead(200); res.write("{\"o"); }
  function _send(transport) {
    return b.mail.create({ transport: transport, guardDomain: false, audit: false })
      .send({ to: "a@example.com", from: "f@example.com", subject: "s", text: "t" });
  }
  var got = await _receiver([_stall], function (url) {
    return _send(b.mail.transports.http(Object.assign({ name: "p", endpoint: url, timeoutMs: 300,
      serialize: function () { return { body: "{}" }; } }, LOCAL)));
  });
  check("b.mail.transports.http: an accepted mail is not reported as safe to repeat", got.bodies.length === 1 &&
    got.error !== null && got.error.answeredStatus === 200 && got.error.permanent === true,
  got.error && got.error.message + " " + got.error.answeredStatus + " " + got.error.permanent);

  var own = await _receiver([_stall], function (url) {
    return _send({ name: "own", send: function () { return _stalledToken(url); } });
  });
  check("a mail transport of one's own: a request before the delivery does not count as the delivery",
    own.error.permanent === false && own.error.answeredStatus === undefined && own.error.cause.answeredStatus === 200,
    own.error.permanent + " " + own.error.answeredStatus);
}

function _stalledToken(url) {
  return b.httpClient.request(Object.assign({ url: url, method: "POST", body: "{}", timeoutMs: 300 }, LOCAL));
}

// A 2xx answer to another request says nothing about the delivery itself.
async function testAnotherRequestsAnswerIsNotTheDelivery() {
  function _stall(_req, res) { res.writeHead(200); res.write("{\"o"); }
  var calls = 0;
  var token = await _receiver([_stall, _stall, _stall], function (url) {
    return _notifier({ send: async function () { calls += 1; await _stalledToken(url); } })
      .send({ channel: "hook", message: {} });
  });
  check("b.notify: a transport whose own token request stalls is tried again", calls === 3 &&
    token.error.permanent === false && token.error.answeredStatus === undefined,
    calls + " " + token.error.permanent + " " + token.error.answeredStatus);
  var wrapped = await _receiver([_cutShort], function (url) {
    var hook = _hook(url);
    return _notifier({ send: function (message, sendOpts, delivery) { return hook.send(message, sendOpts, delivery); } })
      .send({ channel: "hook", message: {} });
  });
  check("b.notify: a transport that calls httpJson keeps an accepted message from being sent again",
    wrapped.bodies.length === 1 && wrapped.error.permanent === true && wrapped.error.answeredStatus === 200,
    wrapped.bodies.length + " " + wrapped.error.permanent);
  var hooked = await _receiver([_stall], function (url) {
    return b.httpClient.request(Object.assign({ url: url, method: "POST", body: "{}",
      before: [function () { return _stalledToken(url); }] }, LOCAL));
  });
  check("b.httpClient: a before hook's own request does not give the error answeredStatus",
    hooked.error.code === "http-client/before-threw" && hooked.error.answeredStatus === undefined,
    hooked.error.code + " " + hooked.error.answeredStatus);
  var uploaded = await _receiver([_stall], async function (url) {
    var download = await b.httpClient.request(Object.assign({ url: url, timeoutMs: 300, responseMode: "stream" }, LOCAL));
    return b.httpClient.request(Object.assign({ url: url, method: "POST", body: download.body }, LOCAL));
  });
  check("b.httpClient: a stalled download used as an upload body does not give the error answeredStatus",
    uploaded.error.code === "http-client/req-body-error" && uploaded.error.answeredStatus === undefined,
    uploaded.error.code + " " + uploaded.error.answeredStatus);
}

async function testMoreRequestsBesideTheDelivery() {
  function _silent() { /* never answers */ }
  function _stall(_req, res) { res.writeHead(200); res.write("{\"o"); }
  function _redirect(_req, res) { res.writeHead(302, { Location: "/next" }); res.end(); }
  var redirected = await _receiver([_redirect, _stall], function (url) {
    return b.httpClient.request(Object.assign({ url: url, maxRedirects: 2,
      onRedirect: function () { return _stalledToken(url); } }, LOCAL));
  });
  check("b.httpClient: an onRedirect hook's own request does not give the error answeredStatus",
    redirected.error.code === "http-client/redirect-aborted" && redirected.error.answeredStatus === undefined,
    redirected.error.code + " " + redirected.error.answeredStatus);

  var calls = 0;
  var flushed = null;
  await _receiver([_stall, _stall, _stall], async function (url) {
    var exporter = b.observability.otlpExporter.create({ endpoint: "https://collector.example/v1/traces", maxAttempts: 3,
      backoffInitialMs: 1, backoffMaxMs: 2, audit: false,
      fetchImpl: async function () { calls += 1; await _stalledToken(url); } });
    exporter.queue({ name: "s", traceId: "0".repeat(31) + "1", spanId: "0".repeat(15) + "1",
      startTimeUnixNano: "1", endTimeUnixNano: "2" });
    flushed = await exporter.flush();
    await exporter.shutdown();
  });
  check("the OTLP exporter: a fetchImpl whose token request stalls has not delivered the spans",
    calls === 3 && flushed.sent !== 1, calls + " " + JSON.stringify(flushed));

  var timedOut = await _receiver([_silent, _silent, _silent], function (url) {
    return _notifier({ send: function (_message, _opts, delivery) {
      return b.httpClient.request(Object.assign({ url: url, method: "POST", body: "{}", signal: delivery.signal,
        errorClass: b.notify.NotifyError }, LOCAL));
    } }, { timeoutMs: 100 }).send({ channel: "hook", message: {} });
  });
  check("b.notify: a channel timeout is tried again when the transport's error class is permanent",
    timedOut.bodies.length === 3 && timedOut.error.permanent === false,
    timedOut.bodies.length + " " + timedOut.error.permanent + " " + timedOut.error.message);

  for (var row of [[502, 1], [503, 2]]) {
    var purged = await _receiver([_status(row[0]), null], _sqs(function () { return b.queue.purge("jobs"); }));
    check("b.queue.purge on SQS sends " + row[1] + " time(s) after a " + row[0], purged.bodies.length === row[1] &&
      (row[1] === 2 ? purged.error === null : purged.error.statusCode === row[0]), purged.bodies.length);
  }
}

async function testWebhookBeforeTheConnection() {
  function _signer(http) {
    return b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: RETRY, http: http });
  }
  var dns = require("node:dns");
  var original = dns.promises.lookup;
  var lookups = 0;
  var unresolved = null;
  dns.promises.lookup = async function () {
    lookups += 1;
    throw Object.assign(new Error("getaddrinfo EAI_AGAIN"), { code: "EAI_AGAIN" });
  };
  b.network.dns.useSystemResolver();
  try { await _signer({}).send({ url: "https://hooks.example/x", body: "{}" }); }
  catch (e) { unresolved = e; }
  finally {
    dns.promises.lookup = original;
    b.network.dns._resetForTest();
  }
  check("b.webhook.signer().send: a temporary DNS failure is tried again", lookups === 3 && unresolved.permanent === false,
    lookups + " " + unresolved.code + " " + unresolved.permanent);

  var server = http.createServer();
  await new Promise(function (resolve) { server.listen(0, "127.0.0.1", resolve); });
  var port = server.address().port;
  await new Promise(function (resolve) { server.close(resolve); });
  var refused = null;
  try { await _signer(LOCAL).send({ url: "http://127.0.0.1:" + port + "/x", body: "{}" }); } catch (e) { refused = e; }
  check("b.webhook.signer().send: a refused connection is reported as temporary",
    refused.code === "ECONNREFUSED" && refused.permanent === false, refused.code + " " + refused.permanent);
}

// A refusal is a refusal when its body is cut short, stalls or is too large.
async function testRefusedWithAFailingBody() {
  function _refuse(code, how) {
    return function (_req, res) {
      res.writeHead(code, { "Content-Length": how === "large" ? String(C.BYTES.mib(64)) : "100" });
      res.write(how === "large" ? Buffer.alloc(C.BYTES.mib(1)) : "no");
      if (how === "cut") setTimeout(function () { res.destroy(); }, 20);
      if (how === "large") for (var i = 1; i < 64; i += 1) res.write(Buffer.alloc(C.BYTES.mib(1)));
    };
  }
  for (var how of ["cut", "stalled", "large"]) {
    for (var name of ["b.webhook.signer().send", "b.notify httpJson"]) {
      var refused = await _receiver([_refuse(410, how)], function (url) {
        return name === "b.notify httpJson"
          ? _notifier(_hook(url), { timeoutMs: 400 }).send({ channel: "hook", message: {} })
          : b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, retry: RETRY,
            http: Object.assign({ timeoutMs: 400 }, LOCAL) }).send({ url: url, body: "{}" });
      });
      check(name + ": a 410 with a body that is " + how + " is sent once and is permanent", refused.bodies.length === 1 &&
        refused.error.statusCode === 410 && refused.error.permanent === true,
        refused.bodies.length + " " + refused.error.statusCode + " " + refused.error.permanent + " " + refused.error.code);
    }
  }
  var busy = await _receiver([_refuse(503, "cut"), null], SENDERS["b.webhook.signer().send"]);
  check("b.webhook.signer().send: a 503 with a body that is cut short is tried again", busy.error === null &&
    busy.bodies.length === 2, busy.bodies.length + " " + (busy.error && busy.error.message));
  for (var kind of ["h1", "h2"]) {
    await _over(kind, async function () {
      var got = await _count(kind, function (_req, res) { res.writeHead(400); res.write("no"); }, function (url) {
        return b.httpClient.request(Object.assign({ url: url, timeoutMs: 400 }, LOCAL));
      }, RETRY);
      check(kind + " b.httpClient: a 400 whose body stalls rejects with the status, and the cause", got.error !== null &&
        got.error.code === "http-client/http-error" && got.error.statusCode === 400 && got.error.upstream === true &&
        got.error.cause.code === "ETIMEDOUT", got.error && got.error.code + " " + got.error.message);
      var canceled = await _count(kind, function (_req, res) { res.writeHead(503); res.write("no"); }, function (url) {
        var canceler = new AbortController();
        return b.httpClient.request(Object.assign({ url: url, signal: canceler.signal,
          observer: function (event) { if (event === "response:headers") setImmediate(function () { canceler.abort(); }); } },
        LOCAL));
      }, RETRY);
      check(kind + " b.httpClient: a request canceled after a 503 is not retryable", canceled.error !== null &&
        canceled.error.code === "ABORT" && canceled.error.answeredStatus === 503 &&
        b.retry.isRetryable(canceled.error) === false,
      canceled.error && canceled.error.code + " " + canceled.error.statusCode + " " + canceled.error.answeredStatus);
    });
  }
}

async function testADiscoveredEndpointIsNotRelayed() {
  var got = await _receiver([function (req, res) {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ issuer: "http://" + req.headers.host, authorization_endpoint: "ftp://" + PRIVATE + ".example/x" }));
  }], function (url) {
    return b.auth.oauth.create({ issuer: url.slice(0, -1), clientId: "c", clientSecret: "s".repeat(48), allowHttp: true,
      allowInternal: true, redirectUri: "https://rp.example/cb" }).authorizationUrl();
  });
  check("b.auth.oauth: a refused discovered endpoint is not relayed", got.error !== null &&
    got.error.code === "auth-oauth/insecure-url" && got.error.upstream === true, got.error && got.error.message);
}

// A name that did not resolve was not a delivery, so the answer after it stands.
async function testRefusalAfterADnsFailure() {
  var original = b.network.dns.lookup;
  for (var row of [["b.webhook.signer().send", 410], ["b.notify httpJson", 410]]) {
    var lookups = 0;
    var got = await _receiver([_status(row[1])], async function (url) {
      b.network.dns.lookup = async function (host, opts) {
        lookups += 1;
        if (lookups === 1) throw new b.network.dns.DnsError("dns/server-failure", "the resolver did not answer");
        void host; void opts;
        return [{ address: "127.0.0.1", family: 4 }];
      };
      try { await SENDERS[row[0]](url.replace("127.0.0.1", "hook.example"), RETRY); }
      finally { b.network.dns.lookup = original; }
    });
    check(row[0] + ": a refusal after a failed name lookup is the error", lookups > 1 && got.bodies.length === 1 &&
      got.error.statusCode === row[1] && got.error.permanent === true,
      got.bodies.length + " " + got.error.code + " " + got.error.statusCode + " " + got.error.permanent);
  }
}

async function testUnreadableStoreAnswersAreNotRelayed() {
  var stores = {
    "S3 list":             [{ protocol: "sigv4", bucket: "b", pathStyle: true }, "<" + PRIVATE + "></b>"],
    "Azure list":          [{ protocol: "azure-blob", container: "c", accountName: "a", accountKey: "a2V5" },
      "<" + PRIVATE + "></b>"],
  };
  for (var name of Object.keys(stores)) {
    var got = await _receiver([function (_req, res) { res.end(stores[name][1]); }], function (url) {
      return b.objectStore.buildBackend(Object.assign({ name: "s", endpoint: url.slice(0, -1), retry: RETRY },
        LOCAL, AWS, stores[name][0])).list("");
    });
    check(name + ": an answer that cannot be parsed is not relayed", got.bodies.length === 1 &&
      got.error.message.indexOf(PRIVATE) !== -1 &&
      b.problemDetails.fromError(got.error).detail.indexOf(PRIVATE) === -1, got.error && got.error.message);
  }
  var gcsKey = require("node:crypto").generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey
    .export({ type: "pkcs8", format: "pem" });
  var token = await _receiver([function (_req, res) { res.end(PRIVATE); }], function (url) {
    return require("../../lib/object-store/gcs-bucket-ops").create(Object.assign({ projectId: "p", endpoint: url.slice(0, -1),
      tokenEndpoint: url, serviceAccount: { type: "service_account", project_id: "p", client_email: "a@example.com",
        private_key: gcsKey } }, LOCAL)).list();
  });
  check("a GCS token answer that cannot be parsed is marked", token.bodies.length === 1 && token.error.upstream === true,
    token.error && token.error.message);
}

async function testBadRedirectIsNotRelayed() {
  var got = await _receiver([function (_req, res) { res.writeHead(302, { Location: "http://[" + PRIVATE }); res.end(); }],
    function (url) { return b.httpClient.request(Object.assign({ url: url, maxRedirects: 2 }, LOCAL)); });
  check("b.httpClient: an invalid Location is not relayed", got.error.code === "http-client/bad-redirect" &&
    b.problemDetails.fromError(got.error).detail.indexOf(PRIVATE) === -1, got.error.code);
}

// An option that is present but undefined is the same as an absent one.
async function testUndefinedClassifierIsAbsent() {
  var retry = Object.assign({ isRetryable: undefined }, RETRY);
  for (var sender of ["b.webhook.signer().send", "b.notify httpJson"]) {
    var got = await _receiver([_cutShort], function (url) { return SENDERS[sender](url, retry); });
    check(sender + ": an undefined isRetryable keeps an accepted message from being sent again", got.bodies.length === 1,
      got.bodies.length);
  }
  for (var given of [b.retry.isRetryable, function () { return true; }]) {
    for (var name of Object.keys(SENDERS)) {
      if (name === "b.webhook.signer().send" || name === "b.notify httpJson") {
        var kept = await _receiver([_cutShort], function (url) {
          return SENDERS[name](url, Object.assign({}, RETRY, { isRetryable: given }));
        });
        check(name + ": an isRetryable of the caller's does not send an accepted message again", kept.bodies.length === 1,
          kept.bodies.length);
      }
    }
  }
  var refused = null;
  try { await b.retry._withDeliveryRetry(async function () { return 1; }, { isRetryable: "yes" }); }
  catch (e) { refused = e; }
  check("an isRetryable that is not a function is refused", refused instanceof TypeError &&
    /isRetryable must be a function/.test(refused.message), refused && refused.message);
  await _over("h2", async function () {
    var lost = await _count("h2", function (req) { req.stream.session.socket.destroy(); }, function (url, plain) {
      return b.objectStore.buildBackend(Object.assign({ protocol: "sigv4", name: "store", bucket: "b", endpoint: url,
        pathStyle: true, multipartThresholdBytes: 1, partSizeBytes: C.BYTES.mib(5),
        retry: Object.assign({ isRetryable: undefined }, plain) }, LOCAL, AWS)).put("key", Buffer.alloc(C.BYTES.mib(6)));
    }, RETRY);
    check("b.objectStore: an undefined isRetryable still repeats an unanswered request", lost.seen > 1,
      lost.seen + " " + (lost.error && lost.error.message));
  });
  for (var code of ["EAI_AGAIN", "EHOSTUNREACH"]) {
    var attempts = 0;
    var error = null;
    var transport = { send: async function () { attempts += 1; throw Object.assign(new Error(code), { code: code }); } };
    try { await _notifier(transport).send({ channel: "hook", message: {} }); } catch (e) { error = e; }
    check("b.notify: " + code + " is tried again and is not permanent", attempts === 3 && error.permanent === false,
      attempts + " " + error.permanent);
  }
}

// A transport of the application's own keeps the verdict it gave.
async function testATransportsOwnVerdictStands() {
  function _greylisted() {
    return Object.assign(new Error("451 try again later"), { code: "mail/smtp-failed", statusCode: 451, permanent: false });
  }
  for (var thrown of [_greylisted(), Object.freeze(_greylisted())]) {
    var error = null;
    var transport = { send: async function () { throw thrown; } };
    try { await _notifier(transport).send({ channel: "hook", message: {} }); } catch (e) { error = e; }
    check("b.notify keeps a transport's temporary failure" + (Object.isFrozen(thrown) ? " (frozen)" : ""),
      error.code === "notify/send-failed" && error.permanent === false && error.cause === thrown &&
      thrown.permanent === false, error.message + " " + error.permanent);
  }
}

// The log has the answer that a response leaves out.
async function testHiddenAnswersAreLogged() {
  var lines = [];
  var original = console.error;
  var hidden = Object.assign(new Error("HTTP 403: " + PRIVATE), { code: "http-client/http-error", upstream: true });
  console.error = function (line) { lines.push(String(line)); };
  try {
    b.problemDetails.fromError(hidden);
    var lro = b.lro.create({});
    var op = await lro.submit({ name: "operations/log", work: async function () { throw hidden; } });
    await helpers.waitUntil(function () { return lro.status(op.name).done; }, { label: "the operation ends" });
  } finally { console.error = original; }
  var found = lines.filter(function (l) { return l.indexOf(PRIVATE) !== -1 && l.indexOf("http-client/http-error") !== -1; });
  check("a hidden answer is logged with its code each time", found.length === 2, lines.join("\n"));

  var login = Object.assign(new Error("HTTP 503: " + PRIVATE), { code: "auth/idp", isAuthError: true, upstream: true });
  var logged = [];
  function _write(message, fields) { logged.push(message + JSON.stringify(fields)); }
  var res = { headersSent: false, writableEnded: false, setHeader: function () {}, getHeader: function () {},
    removeHeader: function () {}, writeHead: function () { return this; }, write: function () { return true; },
    end: function () { this.writableEnded = true; } };
  b.errorPage.create({ mode: "prod", audit: false, log: { debug: _write, info: _write, warn: _write, error: _write } })(
    login, { method: "GET", url: "/", headers: {} }, res, function () {});
  check("the error page logs why a login failed at the identity provider", logged.length === 1 &&
    logged[0].indexOf(PRIVATE) !== -1, logged.join("\n"));
}

// A verifier's store can fail with another service's error.
async function testVerifierHidesTheStoresCode() {
  var broken = new b.frameworkError.WebhookError("webhook/store-503-db7", PRIVATE);
  broken.upstream = true;
  var store = { checkAndInsert: async function () { throw broken; } };
  var body = "{}";
  var signer = b.webhook.signer({ algo: "hmac-sha3-512", keys: { v1: "secret" }, defaultKid: "v1" });
  var made = signer.sign(body);
  var middleware = b.webhook.verifier({ algo: "hmac-sha3-512", keys: { v1: "secret" }, nonceStore: store }).middleware();
  var headers = {};
  Object.keys(made.headers).forEach(function (k) { headers[k.toLowerCase()] = made.headers[k]; });
  var out = "";
  var res = { headersSent: false, writableEnded: false, setHeader: function () {}, getHeader: function () {},
    writeHead: function () { return this; }, write: function (c) { out += c; return true; },
    end: function (c) { out += c || ""; this.writableEnded = true; } };
  middleware({ method: "POST", url: "/", headers: headers, body: Buffer.from(body), bodyRaw: Buffer.from(body) }, res,
    function () { out = "accepted"; });
  await helpers.waitUntil(function () { return out !== ""; }, { label: "the verifier answers" });
  check("the webhook verifier hides the code and text of its store's error", /VERIFY_ERROR/.test(out) &&
    out.indexOf("db7") === -1 && out.indexOf(PRIVATE) === -1, out);
}

// CloudWatch auto-create asks again after a failure.
async function testAutoCreateRecovers() {
  var dropped = null;
  var targets = [];
  var drops = [];
  function answer(status) {
    return function (req, res) {
      targets.push(req.headers["x-amz-target"].split(".")[1]);
      res.statusCode = status;
      res.end("{}");
    };
  }
  await _receiver([answer(503), answer(200)], async function (url) {
    var made = require("../../lib/log-stream-cloudwatch").create(Object.assign({
      endpoint: url, batchSize: 1, maxBatchAgeMs: 20, autoCreate: true, retry: RETRY,
      logGroupName: "g", logStreamName: "s", onDrop: function (d) { drops.push(d.reason); dropped = d.error; },
    }, LOCAL, AWS));
    await made.emit({ ts: Date.now(), level: "info", message: "one" });
    await helpers.waitUntil(function () { return drops.length === 1; }, { label: "the first batch is dropped" });
    await made.emit({ ts: Date.now(), level: "info", message: "two" });
    await made.close();
  });
  check("the CloudWatch sink creates its log group after an earlier failure", targets.join() ===
    "CreateLogGroup,CreateLogGroup,CreateLogStream,PutLogEvents" && drops.length === 1,
  targets.join() + " " + drops.join());
  check("the CloudWatch sink marks a failed auto-create", !!dropped && dropped.upstream === true &&
    dropped.code === "log-stream-cloudwatch/autocreate-failed", dropped && dropped.code);
}

// The multipart start is a POST, and repeating the whole put is safe.
async function testObjectStoreRetriesAnUnansweredPost() {
  await _over("h2", async function () {
    var got = await _count("h2", function (req) { req.stream.session.socket.destroy(); }, function (url, retry) {
      return b.objectStore.buildBackend(Object.assign({ protocol: "sigv4", name: "store", bucket: "b", endpoint: url,
        pathStyle: true, multipartThresholdBytes: 1, partSizeBytes: C.BYTES.mib(5), retry: retry }, LOCAL, AWS))
        .put("key", Buffer.alloc(C.BYTES.mib(6)));
    }, RETRY);
    check("b.objectStore repeats a put whose HTTP/2 POST was not answered", got.seen > 1,
      got.seen + " " + (got.error && got.error.message));
  });
}

// An error built around a callback's error keeps the mark of the error inside.
async function testWrappersKeepTheMark() {
  var got = await _receiver([_privateAnswer(403)], function (url) {
    return b.httpClient.request(Object.assign({ url: url }, LOCAL));
  });
  var fail = function () { throw got.error; };
  var failLater = async function () { throw got.error; };
  var registry = b.mail.serverRegistry.create({ protocol: "jmap" });
  registry.register("Core/echo", { fn: fail, maxHandlerBytes: 1024, maxHandlerMs: 1000 });
  var saga = b.agent.saga.create({ name: "s", steps: [{ name: "one", run: async function () { return {}; },
    compensate: async function () { return {}; } }],
  stateStore: { saveStep: failLater, loadResumePoint: async function () { return null; } } });
  var wrappers = {
    "a mail method handler": async function () { return registry.dispatch("Core/echo", {}, {}); },
    "a spam scorer": function () {
      return b.mail.spamScore.create({ scorer: failLater }).score({ rawBytes: Buffer.from("body") });
    },
    "a mail transport": function () {
      return b.mail.create({ transport: failLater, guardDomain: false, audit: false })
        .send({ to: "a@example.com", from: "f@example.com", subject: "s", text: "t" });
    },
    "a before hook": function () {
      return b.httpClient.request({ url: "https://peer.example/", before: [fail] });
    },
    "a saga checkpoint": function () { return saga.run({}, {}); },
    "a DNS transport": function () {
      return b.network.dns.resolver.create({ transport: { lookup: failLater } }).query("example.com", "A");
    },
  };
  var plain = Object.assign(new Error(PRIVATE), { upstream: true });
  wrappers["a state machine guard"] = async function () {
    await b.fsm.define({ name: "door", initial: "shut", states: { shut: {}, open: {} },
      transitions: [{ on: "open", from: "shut", to: "open", guard: function () { throw plain; } }] })
      .create({}).transition("open");
  };
  wrappers["an ACME request"] = async function () {
    var original = b.httpClient.request;
    b.httpClient.request = async function () { throw plain; };
    try {
      await b.acme.create({ directory: "https://acme.example/dir",
        accountKey: require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey }).fetchDirectory();
    } finally { b.httpClient.request = original; }
  };
  var coded = Object.assign(new Error(PRIVATE), { upstream: true, code: "dns/server-failure" });
  [plain, coded].forEach(function (thrown) {
    wrappers["a DNS transport without a status " + (thrown.code || "")] = function () {
      return b.network.dns.resolver.create({ transport: { lookup: async function () { throw thrown; } } })
        .query("example.com", "A");
    };
  });
  for (var name of Object.keys(wrappers)) {
    var err = null;
    try { await wrappers[name](); } catch (e) { err = e; }
    check(name + ": the error is marked", err !== null && err !== got.error && err.upstream === true,
      err && err.code + " " + err.message);
    check(name + ": the answer is not relayed", _errorPage(err).body.indexOf(PRIVATE) === -1);
  }
  function _redirect(_req, res) { res.writeHead(302, { Location: "/next" }); res.end(); }
  var redirected = await _receiver([_redirect], function (url) {
    return b.httpClient.request(Object.assign({ url: url, maxRedirects: 2, onRedirect: fail }, LOCAL));
  });
  check("an onRedirect hook: the error is marked", redirected.error.code === "http-client/redirect-aborted" &&
    redirected.error.upstream === true, redirected.error.code);
  var sent = await _receiver([null], function (url) {
    var body = new stream.Readable({ read: function () { this.destroy(got.error); } });
    return b.httpClient.request(Object.assign({ url: url, method: "POST", body: body }, LOCAL));
  });
  check("a request body stream: the error is marked", sent.error.code === "http-client/req-body-error" &&
    sent.error.upstream === true, sent.error.code);
  function _part(value) { return Buffer.from(JSON.stringify(value)).toString("base64url"); }
  var vp = await b.auth.oid4vp.verifier.create({ clientId: "c", responseUri: "https://rp.example/cb",
    issuerKeyResolver: failLater }).verifyResponse({ nonce: "n",
    dcql: { credentials: [{ id: "card", format: "vc+sd-jwt" }] },
    vpToken: { card: _part({ alg: "ES256", typ: "vc+sd-jwt" }) + "." + _part({ iss: "i", vct: "v" }) + ".AAAA~" } });
  check("an OpenID4VP result does not relay another server's answer", vp.valid === false &&
    /another service failed/.test(vp.errors.join()) && vp.errors.join().indexOf(PRIVATE) === -1, vp.errors.join());
  var keys = require("node:crypto").generateKeyPairSync("ed25519");
  var message = { method: "GET", url: "https://api.example.com/p", headers: { host: "api.example.com" } };
  var signed = b.crypto.httpSig.sign(message, { keyid: "k", alg: "ed25519", covered: ["@method"],
    privateKey: keys.privateKey.export({ type: "pkcs8", format: "pem" }) });
  var verdict = b.crypto.httpSig.verify(Object.assign({}, message,
    { headers: Object.assign({}, message.headers, signed.headers) }), { keyResolver: fail });
  check("a message signature result does not relay another server's answer", verdict.reason === "key-resolver-threw" &&
    verdict.error === "A request to another service failed.", JSON.stringify(verdict));
  var lro = b.lro.create({});
  var op = await lro.submit({ name: "operations/peer", work: failLater });
  await helpers.waitUntil(function () { return lro.status(op.name).done; }, { label: "the operation ends" });
  var polled = lro.status(op.name);
  check("a polled operation does not relay another server's answer", polled.error.code === 13 &&
    JSON.stringify(polled).indexOf(PRIVATE) === -1 && polled.error.errorCode === undefined, JSON.stringify(polled));
}

async function testOtherRespondersDoNotRelay() {
  var got = await _receiver([_privateAnswer(403)], function (url) {
    return b.httpClient.request(Object.assign({ url: url }, LOCAL));
  });
  var failed = Object.assign(got.error, { rpcCode: -32050 });
  var fail = async function () { throw failed; };
  var health = b.middleware.health({ detailLevel: "detailed" });
  health.registerCheck("peer", fail);
  var upload = { id: "u1", offset: 0, length: null, deferLength: true, metadata: {} };
  var tus = b.middleware.tusUpload({ mountPath: "/files", store: {
    create: fail, head: async function () { return upload; }, append: fail, terminate: fail, setLength: fail,
  } });
  var tasks = b.a2a.middleware.tasks({ handler: fail, audit: false });
  var middleware = health.middleware();
  var server = http.createServer(function (req, res) {
    middleware(req, res, function () {
      tus(req, res, function () { tasks(req, res, function () { res.end("next"); }); });
    });
  });
  var port = await helpers.listenOnRandomPort(server, "127.0.0.1");
  var requests = {
    "the health detail": { path: "/readyz", method: "GET" },
    "a tus length": { path: "/files/u1", method: "PATCH", body: "abcd", headers: { "Tus-Resumable": "1.0.0",
      "Content-Type": "application/offset+octet-stream", "Upload-Offset": "0", "Upload-Length": "4" } },
    "an A2A task": { path: "/tasks", method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tasks/get", params: { taskId: "task-0123456789abcdef" } }) },
  };
  try {
    for (var name of Object.keys(requests)) {
      var r = requests[name];
      var res = await b.httpClient.request(Object.assign({ url: "http://127.0.0.1:" + port + r.path,
        method: r.method, headers: r.headers, body: r.body, responseMode: "always-resolve" }, LOCAL));
      var body = res.body.toString("utf8");
      check(name + ": the other server's answer is not relayed", body.indexOf(PRIVATE) === -1 &&
        body.indexOf("-32050") === -1 && body.indexOf("another service failed") !== -1, res.statusCode + " " + body);
    }
  } finally {
    server.closeAllConnections();
    await new Promise(function (resolve) { server.close(resolve); });
    b.httpClient._resetForTest();
  }
  var submit = b.mail.server.jmap.emailSubmissionSetHandler({
    deliver: fail,
    lookupEmail: async function () { return Buffer.from("From: ops@example.com\r\n\r\nbody"); },
    identities: function () { return [{ id: "I1", email: "ops@example.com" }]; },
  });
  var sent = await submit({}, { accountId: "A1", create: { c1: { identityId: "I1", emailId: "E1",
    envelope: { mailFrom: { email: "ops@example.com" }, rcptTo: [{ email: "a@example.com" }] } } } }, {});
  check("a JMAP submission: the other server's answer is not relayed", sent.notCreated.c1.type === "serverFail" &&
    sent.notCreated.c1.description === "A request to another service failed.", JSON.stringify(sent.notCreated));
  var ownHealth = b.middleware.health({ detailLevel: "detailed" });
  ownHealth.registerCheck("db", async function () { throw new Error("our own reason"); });
  ownHealth.registerCheck("bare", async function () { throw Object.create(null); });
  var result = await ownHealth.runChecks("readiness");
  check("the health detail reports a rejection that has no text", result.checks.bare.ok === false &&
    typeof result.checks.bare.error === "string", JSON.stringify(result));
  check("the health detail keeps an application's own message", result.checks.db.error === "our own reason",
    JSON.stringify(result));
}

async function testSqsEnqueueKeepsItsJobId() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-sqs-retry-"));
  await helpers.setupVaultOnly(dir);
  try {
    var enqueue = _sqs(async function () {
      await b.queue.enqueue("jobs", { n: 1 });
      await b.queue.enqueue("jobs", { n: 1 });
    });
    var got = await _receiver([_status(503), null], function (url) { return enqueue(url, RETRY); });
    check("the enqueue succeeded on its second attempt", got.error === null && got.bodies.length === 3,
      got.bodies.length + " " + (got.error && got.error.message));
    var ids = got.bodies.map(function (body) { return JSON.parse(JSON.parse(body).MessageBody)._id; });
    check("both attempts of one enqueue carry one job id", typeof ids[0] === "string" && ids[0] === ids[1],
      ids.join());
    check("a second enqueue has its own job id", ids[2] !== ids[0]);
  } finally { helpers.teardownVaultOnly(dir); }
}

async function run() {
  await helpers.withDrain("http-delivery-retry", async function () {
    await testReceiverAnswerIsNotRelayed();
    await testMiddlewaresDoNotRelay();
    await testNotifyTimeout();
    await testBreakerCountsSends();
    await testReplayRefusalAfterAnUnknownOutcome();
    await testWhichErrorIsReported();
    await testNotifyPermanence();
    await testNotifyTimeoutCancelsTheAttempt();
    await testFallbackTransportSignsItsOwnRequest();
    await testModulesMarkAnotherServersAnswer();
    await testAcceptedThenCutShort();
    await testLaterAttemptsAreSignedAgain();
    await testOneAttemptWithTwoRequests();
    await testATransportsVerdictAfterTheTimeout();
    await testAcceptedInEveryWay();
    await testAcceptedMailSaysSo();
    await testAnotherRequestsAnswerIsNotTheDelivery();
    await testMoreRequestsBesideTheDelivery();
    await testWebhookBeforeTheConnection();
    await testRepeatRefusedAfterABusyHandler();
    await testRefusedWithAFailingBody();
    await testADiscoveredEndpointIsNotRelayed();
    await testRefusalAfterADnsFailure();
    await testUnreadableStoreAnswersAreNotRelayed();
    await testBadRedirectIsNotRelayed();
    await testUndefinedClassifierIsAbsent();
    await testATransportsOwnVerdictStands();
    await testHiddenAnswersAreLogged();
    await testVerifierHidesTheStoresCode();
    await testAutoCreateRecovers();
    await testObjectStoreRetriesAnUnansweredPost();
    await testWrappersKeepTheMark();
    await testOtherRespondersDoNotRelay();
    await testSqsEnqueueKeepsItsJobId();
    await testAttempts();
    await testErrorShape();
    await testQueueSqs();
  });
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK " + helpers.getChecks() + " checks"); process.exit(0); },
    function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }
  );
}
