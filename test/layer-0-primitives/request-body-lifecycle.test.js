// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Reading and counting request bodies when the request is not in its initial
 * state: paused, already observed by other middleware, canceled before the
 * reader starts, or still arriving after the reply. Every case uses a real
 * node:http or node:http2 server and client.
 */

var http   = require("node:http");
var http2  = require("node:http2");
var net    = require("node:net");
var stream = require("node:stream");

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var SIZE = 150000;
var MULTIPART = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + "m".repeat(SIZE) + "\r\n--b--\r\n";

// Each framing opens a POST and returns { write, end, cancel, reply }.
function _http1(headers, path) {
  return function (port, type) {
    var req = http.request({ host: "127.0.0.1", port: port, method: "POST", agent: false, path: path || "/",
      headers: Object.assign({ "content-type": type }, headers) });
    var out = { reply: null };
    req.on("error", function () {});
    req.on("response", function (res) { out.reply = res.statusCode; res.resume(); });
    out.send = function (body) { req.end(body); };
    out.partial = function (body) { req.write(body); };
    out.cancel = function () { req.destroy(); };
    out.close = function () { req.destroy(); };
    return out;
  };
}

function _http2(headers, path) {
  return function (port, type) {
    var client = http2.connect("http://127.0.0.1:" + port);
    client.on("error", function () {});
    var req = client.request(Object.assign({ ":method": "POST", ":path": path || "/", "content-type": type }, headers));
    var out = { reply: null };
    req.on("error", function () {});
    req.on("response", function (h) { out.reply = h[":status"]; });
    req.resume();
    out.send = function (body) { req.end(body); };
    out.partial = function (body) { req.write(body); };
    out.cancel = function () { req.close(http2.constants.NGHTTP2_CANCEL); };
    out.close = function () { client.destroy(); };
    return out;
  };
}

function _framings(length) {
  var declared = { "content-length": String(length) };
  return [
    { name: "HTTP/1.1 chunked", server: http.createServer, open: _http1({ "transfer-encoding": "chunked" }) },
    { name: "HTTP/1.1 Content-Length", server: http.createServer, open: _http1(declared) },
    { name: "HTTP/2", server: http2.createServer, open: _http2({}) },
    { name: "HTTP/2 Content-Length", server: http2.createServer, open: _http2(declared) },
  ];
}

async function _served(server, fn) {
  var port = await b.testing.listenOnRandomPort(server);
  var sockets = new Set();
  server.on("connection", function (s) { sockets.add(s); });
  try { return await fn(port); }
  finally {
    sockets.forEach(function (s) { s.destroy(); });
    await new Promise(function (resolve) { server.close(resolve); });
  }
}

function _wait(predicate, label) { return helpers.waitUntil(predicate, { timeoutMs: 10000, label: label }); }

// The parser reads the whole body whatever earlier middleware did to the request.
async function testParserReadsTheWholeBody() {
  var states = {
    paused: function (req) { req.pause(); },
    tapped: function (req) { req.on("data", function () {}); },
    "listened to and released": async function (req) {
      function onReadable() {}
      req.on("readable", onReadable);
      await new Promise(function (resolve) { setImmediate(resolve); });
      req.removeListener("readable", onReadable);
    },
  };
  var bodies = [
    { type: "text/plain", body: "t".repeat(SIZE), read: function (req) { return req.body && req.body.length; } },
    { type: "application/octet-stream", body: "r".repeat(SIZE), read: function (req) { return req.body && req.body.length; } },
    { type: "multipart/form-data; boundary=b", body: MULTIPART, read: function (req) { return req.body && req.body.f && req.body.f.length; } },
  ];
  var runs = [];
  bodies.forEach(function (item) {
    _framings(item.body.length).forEach(function (framing) {
      Object.keys(states).forEach(function (state) {
        runs.push((async function () {
          var parser = b.middleware.bodyParser({ text: { limit: SIZE * 2 }, raw: { limit: SIZE * 2 },
            multipart: { storage: "memory", fieldSize: SIZE * 2 } });
          var seen = null;
          var label = framing.name + " " + item.type.split(";")[0] + " body on a request that was " + state;
          await _served(framing.server(async function (req, res) {
            var prepared = states[state](req);
            if (prepared) await prepared;
            parser(req, res, function () { seen = { length: item.read(req) }; res.end("ok"); });
          }), async function (port) {
            var client = framing.open(port, item.type);
            client.send(item.body);
            await _wait(function () { return client.reply !== null; }, label);
            client.close();
          });
          check("body parser: " + label + " is read whole", seen !== null && seen.length === SIZE, seen);
        })());
      });
    });
  });
  await Promise.all(runs);
}

// A client that leaves while earlier middleware waits must not leave a reader pending.
async function testReaderStartsAfterCancel() {
  var readers = {
    "body parser": function (type) {
      var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
      return function (req, res) { return parser(req, res, function () { throw new Error("the handler ran for " + type); }); };
    },
    collectStream: function () {
      return function (req) {
        return b.safeBuffer.collectStream(req, { maxBytes: SIZE }).then(function () { throw new Error("resolved"); },
          function (e) { if (e.code !== "buffer/stream-closed") throw e; });
      };
    },
    "mcp server": function () {
      return b.mcp.server.create({ name: "t", version: "1", audit: false, tools: [] }).middleware({ public: true });
    },
  };
  var runs = [];
  _framings(1000).forEach(function (framing) {
    Object.keys(readers).forEach(function (name) {
      (name === "body parser" ? ["application/json", "multipart/form-data; boundary=b", "application/x-unknown"] : ["application/json"])
        .forEach(function (type) {
          runs.push((async function () {
            var label = name + " after a canceled " + framing.name + " " + type.split(";")[0] + " request";
            var read = readers[name](type);
            var arrived = false;
            var ended = false;
            var outcome = null;
            await _served(framing.server(async function (req, res) {
              arrived = true;
              req.on("error", function () {});
              var end = res.end;
              res.end = function () { ended = true; return end.apply(res, arguments); };
              await new Promise(function (resolve) { res.on("close", resolve); });
              Promise.resolve(read(req, res)).then(function () { outcome = "settled"; }, function (e) { outcome = e; });
            }), async function (port) {
              var client = framing.open(port, type);
              client.partial("{\"a\":");
              await _wait(function () { return arrived; }, label + ": arrived");
              client.cancel();
              await _wait(function () { return outcome !== null && (ended || name === "collectStream"); }, label);
              client.close();
            });
            check(label + " settles", outcome === "settled", outcome);
            if (name !== "collectStream") check(label + " ends the response", ended);
          })());
        });
    });
  });
  await Promise.all(runs);
}

// Over HTTP/2 without Content-Length, only the bytes tell an empty request apart.
async function testHttp2BodyThatIsEmptyOrAlreadyRead() {
  var cases = [
    { name: "an empty multipart request with no boundary", type: "multipart/form-data", body: undefined, status: 200 },
    { name: "a multipart body with no boundary", type: "multipart/form-data", body: "x", status: 400 },
    { name: "an empty multipart request", type: "multipart/form-data; boundary=b", body: undefined, status: 200 },
    { name: "an empty form request", type: "application/x-www-form-urlencoded", body: undefined, status: 200 },
    { name: "a body that earlier middleware read", type: "application/json", body: "{\"a\":1}", readFirst: true, status: 400 },
  ];
  await Promise.all(cases.map(async function (item) {
    var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
    var body = "unset";
    await _served(http2.createServer(async function (req, res) {
      if (item.readFirst) { req.resume(); await new Promise(function (resolve) { req.on("end", resolve); }); }
      parser(req, res, function () { body = req.body; res.end("ok"); });
    }), async function (port) {
      var client = _http2({})(port, item.type);
      setImmediate(function () { client.send(item.body); });
      await _wait(function () { return client.reply !== null; }, "http2: " + item.name);
      check("http2: " + item.name + " is answered with " + item.status, client.reply === item.status, client.reply);
      if (item.status === 200) check("http2: " + item.name + " leaves req.body unset", body === undefined, body);
      client.close();
    });
  }));
}

// Every handler that reads the request itself answers a body the same way with
// and without the parser in front of it.
async function testTheReaderBehindTheParserGetsTheBody() {
  var unsubscribed = 0;
  var bounces = [];
  var stored = [];
  function pass(_req, res) { res.statusCode = 204; res.end(); }
  var users = {};
  ["create", "read", "update", "replace", "patch", "remove", "list", "search"].forEach(function (k) {
    users[k] = async function () { return {}; };
  });
  var jmap = b.mail.server.jmap.create({
    mailStore: { appendMessage: function () {}, uploadBlob: async function (_a, _id, _t, bytes) {
      stored.push(bytes.toString("utf8"));
      return { blobId: "b", size: bytes.length };
    } },
    accountsFor: async function () { return { primaryAccounts: { mail: "A1" }, accounts: { A1: { name: "one" } } }; },
    methods: {},
  });
  var guard = b.mcp.serverGuard({ requireBearer: false });
  var sdl = b.graphqlFederation.guardSdl({ routerToken: "a".repeat(64) });
  var mcp = b.mcp.server.create({ name: "t", version: "1", audit: false, tools: [] }).middleware({ public: true });
  var readers = [
    { name: "scimServer", url: "/scim/v2/Users", body: "{\"userName\":\"a\"}",
      handler: b.middleware.scimServer({ basePath: "/scim/v2", users: users }) },
    { name: "mcp.serverGuard", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", handler: guard },
    { name: "mcp.server", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", handler: mcp },
    { name: "graphqlFederation.guardSdl", body: "{\"query\":\"{ a }\"}", handler: sdl },
    { name: "jmap uploadHandler", url: "/jmap/upload/A1", type: "text/plain", body: "blob",
      handler: function (req, res) { req.user = { id: "actor1" }; jmap.uploadHandler(req, res); } },
    { name: "mailBounce.handler", body: "{\"RecordType\":\"Bounce\",\"Type\":\"HardBounce\",\"Email\":\"u@example.com\"}",
      handler: b.mailBounce.handler({ vendor: "postmark", onBounce: function (e) { bounces.push(e); },
        verify: function (_req, _body, raw) { return raw.length !== 1; } }) },
    { name: "mail.deploy.tlsRptIngestHttp", type: "application/tlsrpt+json", body: "{\"a\":1}",
      handler: b.mail.deploy.tlsRptIngestHttp({ audit: false }) },
    { name: "mail.unsubscribe.handler", type: "application/x-www-form-urlencoded", body: "List-Unsubscribe=One-Click",
      handler: b.mail.unsubscribe.handler({ onUnsubscribe: async function () { unsubscribed += 1; } }) },
    { name: "parsers.json", body: "{\"a\":1}", handler: function (req, res) {
      b.parsers.json(req).then(function (value) { res.statusCode = value === undefined ? 204 : 200; res.end(); },
        function () { res.statusCode = 500; res.end(); });
    } },
    { name: "a second bodyParser", body: "{\"a\":1}", handler: function (req, res) {
      b.middleware.bodyParser({})(req, res, function () { pass(req, res); });
    } },
    { name: "safeBuffer.collectStream", body: "[1,2]", handler: function (req, res) {
      b.safeBuffer.collectStream(req, { maxBytes: 10 }).then(
        function (bytes) { res.statusCode = 200 + bytes.length; res.end(); },
        function () { res.statusCode = 500; res.end(); });
    } },
    { name: "safeBuffer.collectStream over its limit", body: "[1,2,3,4,5,6]", handler: function (req, res) {
      b.safeBuffer.collectStream(req, { maxBytes: 10 }).then(
        function () { res.statusCode = 200; res.end(); },
        function (e) { res.statusCode = e.code === "buffer/too-large" ? 413 : 500; res.end(); });
    } },
  ];
  var runs = [];
  readers.forEach(function (item) { runs.push([item, undefined], [item, item.body]); });
  await Promise.all(runs.map(async function (pair) {
    var item = pair[0];
    var what = pair[1] === undefined ? "an empty body" : "a body";
    for (var framing of [["HTTP/2", http2.createServer, _http2], ["HTTP/1.1 chunked", http.createServer, _http1]]) {
      var replies = [];
      for (var parsed of [false, true]) {
        var parser = b.middleware.bodyParser({ raw: { contentTypes: ["application/tlsrpt+json"] } });
        await _served(framing[1](function (req, res) {
          function handle() { item.handler(req, res, function () { pass(req, res); }); }
          if (parsed) parser(req, res, handle); else handle();
        }), async function (port) {
          var headers = framing[0] === "HTTP/2" ? {} : { "transfer-encoding": "chunked" };
          var client = framing[2](headers, item.url)(port, item.type || "application/json");
          setImmediate(function () { client.send(pair[1]); });
          await _wait(function () { return client.reply !== null; },
            framing[0] + ": " + what + " to " + item.name + (parsed ? " behind" : " without") + " the parser");
          replies.push(client.reply);
          client.close();
        });
      }
      check(framing[0] + ": " + item.name + " answers " + what + " alike with and without the parser",
        replies[0] === replies[1] && replies[1] < 500, JSON.stringify(replies));
    }
  }));
  check("behind the parser: every one-click unsubscribe runs", unsubscribed === 4, unsubscribed);
  check("behind the parser: every bounce is delivered", bounces.length === 4, bounces.length);
  check("behind the parser: an upload is stored whole", stored.filter(function (s) { return s === "blob"; }).length === 4,
    JSON.stringify(stored));

  // The parser keeps no copy of a multipart body, so an upload cannot be read again.
  var before = stored.length;
  await _served(http2.createServer(function (req, res) {
    req.user = { id: "actor1" };
    b.middleware.bodyParser({ multipart: { storage: "memory" } })(req, res, function () { jmap.uploadHandler(req, res); });
  }), async function (port) {
    var client = _http2({}, "/jmap/upload/A1")(port, "multipart/form-data; boundary=b");
    client.send(MULTIPART);
    await _wait(function () { return client.reply !== null; }, "jmap: an upload whose body is gone");
    check("jmap uploadHandler: an upload whose body was already read is refused",
      client.reply === 400 && stored.length === before, client.reply + " " + (stored.length - before));
    client.close();
  });
  await _served(http2.createServer(function (req, res) {
    b.middleware.bodyParser({ multipart: { storage: "memory" } })(req, res, function () {
      b.safeBuffer.collectStream(req, { maxBytes: SIZE * 2 }).then(function () { res.statusCode = 200; res.end(); },
        function (e) { res.statusCode = e.code === "buffer/stream-closed" ? 409 : 500; res.end(); });
    });
  }), async function (port) {
    var client = _http2({}, "/")(port, "multipart/form-data; boundary=b");
    client.send(MULTIPART);
    await _wait(function () { return client.reply !== null; }, "collectStream after a multipart body");
    check("collectStream: a multipart body that was already read is refused, not returned empty",
      client.reply === 409, client.reply);
    client.close();
  });
}

async function testCollectStreamOnAFinishedStream() {
  var destroyed = new stream.PassThrough();
  destroyed.destroy();
  var failed = new stream.PassThrough();
  failed.on("error", function () {});
  failed.destroy(new Error("disk gone"));
  var read = new stream.PassThrough();
  read.end("x");
  read.resume();
  await new Promise(function (resolve) { read.on("end", resolve); });
  for (var item of [["destroyed", destroyed], ["failed", failed], ["already read", read]]) {
    var error = null;
    b.safeBuffer.collectStream(item[1], { maxBytes: 10 }).catch(function (e) { error = e; });
    await _wait(function () { return error !== null; }, "collectStream on a stream that was " + item[0]);
    check("collectStream: a stream that was " + item[0] + " rejects",
      item[0] === "failed" ? error.message === "disk gone" : error.code === "buffer/stream-closed", error);
  }
  var halfOpen = new stream.Duplex({ allowHalfOpen: true, autoDestroy: false, read: function () {}, write: function (_c, _e, cb) { cb(); } });
  halfOpen.push(null);
  halfOpen.resume();
  await new Promise(function (resolve) { halfOpen.on("end", resolve); });
  var refused = null;
  await b.safeBuffer.collectStream(halfOpen, { maxBytes: 10 }).catch(function (e) { refused = e.code; });
  check("collectStream: a duplex whose readable side ended stays writable",
    refused === "buffer/stream-closed" && halfOpen.destroyed === false && halfOpen.writable === true, refused);

  var session = b.mcp.server.create({ name: "t", version: "1", audit: false, tools: [] })
    .serveStdio({ stdin: failed, stdout: new stream.PassThrough() });
  check("mcp stdio: an input that had already failed ends with input-error", (await session.closed).reason === "input-error");
}

// The parser must not take the rest of a body for the whole of it.
async function testPartlyReadBodyIsRefused() {
  var types = [
    { type: "application/json", rest: "{\"a\":1}" },
    { type: "text/plain", rest: "rest" },
    { type: "multipart/form-data; boundary=b", rest: "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n" },
  ];
  var runs = [];
  types.forEach(function (item) {
    _framings(1000 + item.rest.length).forEach(function (framing) {
      runs.push((async function () {
        var label = framing.name + " " + item.type.split(";")[0] + " body that earlier middleware read in part";
        var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
        var reading = false;
        var handled = false;
        await _served(framing.server(async function (req, res) {
          for await (var first of req.iterator({ destroyOnReturn: false })) { reading = first.length > 0; break; }
          parser(req, res, function () { handled = true; res.end("ok"); });
        }), async function (port) {
          var client = framing.open(port, item.type);
          client.partial("x".repeat(1000));
          await _wait(function () { return reading; }, label + ": first block read");
          client.send(item.rest);
          await _wait(function () { return client.reply !== null; }, label);
          check("body parser: " + label + " is refused", client.reply === 400 && !handled, client.reply);
          client.close();
        });
      })());
    });
  });
  await Promise.all(runs);
}

// Middleware may read the start of a body and put it back. Content-Length shows
// whether the parser then received all of it; without one it cannot tell.
async function testBodyThatWasPutBackIsParsed() {
  var types = [
    { type: "application/json", body: "{\"a\":1}", want: "{\"a\":1}" },
    { type: "text/plain", body: "rest", want: "\"rest\"" },
    { type: "multipart/form-data; boundary=b", want: "{\"f\":\"v\"}",
      body: "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n" },
  ];
  var runs = [];
  types.forEach(function (item) {
    _framings(item.body.length).forEach(function (framing) {
      [true, false].forEach(function (putBack) {
        runs.push((async function () {
          var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
          var got = null;
          await _served(framing.server(function (req, res) {
            req.once("readable", function () {
              var first = req.read();
              if (first && putBack) req.unshift(first);
              else if (first) req.unshift(first.subarray(1));
              parser(req, res, function () { got = JSON.stringify(req.body); res.end("ok"); });
            });
          }), async function (port) {
            var client = framing.open(port, item.type);
            client.send(item.body);
            var label = framing.name + " " + item.type.split(";")[0] + (putBack ? " body put back whole" : " body put back short");
            await _wait(function () { return client.reply !== null; }, label);
            var whole = putBack && /Content-Length/.test(framing.name);
            check("body parser: " + label + (whole ? " is parsed" : " is refused"),
              whole ? got === item.want : client.reply === 400 && got === null, client.reply + " " + got);
            client.close();
          });
        })());
      });
    });
  });
  await Promise.all(runs);
}

// A handler may change the Buffer it was given. Later readers get the bytes
// that the client sent.
async function testKeptBodyIsNotTheHandlersBuffer() {
  await Promise.all([
    { type: "application/octet-stream", options: { raw: true }, field: "body" },
    { type: "application/json", options: { keepRawBody: true }, field: "bodyRaw" },
  ].map(async function (item) {
    var parser = b.middleware.bodyParser(item.options);
    var later = null;
    await _served(http.createServer(function (req, res) {
      parser(req, res, function () {
        req[item.field].fill(0x20);
        b.safeBuffer.collectStream(req, { maxBytes: 100 }).then(function (bytes) { later = bytes.toString(); res.end(); });
      });
    }), async function (port) {
      var client = _http1({})(port, item.type);
      client.send("{\"a\":1}");
      await _wait(function () { return client.reply !== null; }, "a changed " + item.field);
      check("collectStream: changing req." + item.field + " does not change the bytes read later", later === "{\"a\":1}", later);
      client.close();
    });
  }));
}

// RFC 8058 lets a client send the one-click field as multipart/form-data.
async function testOneClickUnsubscribeAsFormData() {
  function part(name, value) {
    return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n--b--\r\n";
  }
  var bodies = [
    [part("List-Unsubscribe", "One-Click"), 200],
    [part("List-Unsubscribe", "No"), 400],
    [part("Other", "One-Click"), 400],
    [part("List-Unsubscribe", "one-click"), 400],
    [part("List-Unsubscribe", "One-Click\r\nmore"), 400],
    [part("List-Unsubscribe\"; charset=\"utf-8", "One-Click"), 200],
  ];
  var runs = [];
  bodies.forEach(function (item) {
    [false, true].forEach(function (parsed) {
      runs.push((async function () {
        var calls = 0;
        var handler = b.mail.unsubscribe.handler({ onUnsubscribe: async function () { calls += 1; } });
        var parser = b.middleware.bodyParser({ multipart: { storage: "memory" } });
        await _served(http.createServer(function (req, res) {
          if (parsed) parser(req, res, function () { handler(req, res); }); else handler(req, res);
        }), async function (port) {
          var client = _http1({})(port, "multipart/form-data; boundary=b");
          client.send(item[0]);
          await _wait(function () { return client.reply !== null; }, "one-click form data");
          check("mail.unsubscribe.handler: form data " + (parsed ? "behind" : "without") + " the parser answers " + item[1],
            client.reply === item[1] && calls === (item[1] === 200 ? 1 : 0), client.reply + " " + calls);
          client.close();
        });
      })());
    });
  });
  runs.push(_served(http.createServer(b.mail.unsubscribe.handler({ onUnsubscribe: async function () {} })), async function (port) {
    var client = _http1({})(port, "multipart/form-data; boundary=b");
    client.send(part("List-Unsubscribe", "x".repeat(5000)));
    await _wait(function () { return client.reply !== null; }, "oversized one-click form data");
    check("mail.unsubscribe.handler: form data over maxBodyBytes answers 413", client.reply === 413, client.reply);
    client.close();
  }));
  await Promise.all(runs);
  [0, -1, 1.5, Infinity, "4096"].forEach(function (value) {
    var thrown = null;
    try { b.mail.unsubscribe.handler({ onUnsubscribe: function () {}, maxBodyBytes: value }); } catch (e) { thrown = e; }
    check("mail.unsubscribe.handler: maxBodyBytes " + JSON.stringify(value) + " (" + typeof value + ") is refused when the handler is built",
      thrown !== null && thrown.code === "mailunsubscribe/bad-opt", thrown && thrown.code);
  });
}

// setEncoding() makes the request emit strings, which a multipart body cannot be read from.
async function testMultipartAfterSetEncoding() {
  var failure = null;
  await _served(http.createServer(function (req, res) {
    req.setEncoding("utf8");
    b.parsers.multipart(req, { storage: "memory" }).then(function () { res.end(); },
      function (e) { failure = e.code; res.statusCode = 500; res.end(); });
  }), async function (port) {
    var client = _http1({})(port, "multipart/form-data; boundary=b");
    client.send("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n");
    await _wait(function () { return client.reply !== null; }, "multipart after setEncoding");
    check("parsers.multipart: a request read as strings rejects", failure === "body-parser/multipart-internal", failure);
    client.close();
  });
}

// The bytes are charged only once the lookup has let the request through.
async function testQuotaChargesAfterTheLookup() {
  await Promise.all([
    { name: "over the quota", total: 1e13, charged: false },
    { name: "failing", total: null, charged: false },
    { name: "within the quota", total: 0, charged: true },
  ].map(async function (item) {
    var release;
    var held = new Promise(function (resolve) { release = resolve; });
    var updates = 0;
    var arrived = false;
    var closed = false;
    var finished = false;
    var quota = b.middleware.dailyByteQuota({ bytesPerDay: 1e12, audit: false, getKey: function () { return "k"; }, cache: {
      get: async function () {
        await held;
        if (item.total === null) throw new Error("cache down");
        var bins = new Array(24).fill(0);
        bins[23] = item.total;
        return { bins: bins, startHour: 0 };
      },
      update: async function (_key, change) { updates += 1; change(undefined); },
    } });
    await _served(http.createServer(function (req, res) {
      res.on("close", function () { closed = true; });
      arrived = true;
      Promise.resolve(quota(req, res, function () {})).then(function () { finished = true; });
    }), async function (port) {
      var socket = net.connect(port, "127.0.0.1");
      socket.on("error", function () {});
      socket.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      await _wait(function () { return arrived; }, "quota lookup " + item.name + ": request arrived");
      socket.destroy();
      await _wait(function () { return closed; }, "quota lookup " + item.name + ": client left");
      check("quota: a request is not charged while its lookup is pending (" + item.name + ")", updates === 0, updates);
      release();
      await _wait(function () { return finished; }, "quota lookup " + item.name + ": lookup settled");
      await new Promise(function (resolve) { setImmediate(resolve); });
    });
    check("quota: a request whose lookup is " + item.name + " is " + (item.charged ? "" : "not ") + "charged",
      (updates === 1) === item.charged, updates);
  }));
}

function testSseBehindAResponseWrapper() {
  function headersFor(version) {
    var set = {};
    var wrapper = new stream.PassThrough();
    wrapper.setHeader = function (name, value) { set[name.toLowerCase()] = value; };
    wrapper.getHeader = function (name) { return set[name.toLowerCase()]; };
    var channel = b.sse.create({ httpVersionMajor: version, headers: {}, on: function () {} }, wrapper, { audit: false });
    channel.close();
    return set;
  }
  check("sse: a wrapped HTTP/2 response gets no Connection header", headersFor(2).connection === undefined);
  check("sse: a wrapped HTTP/1.1 response gets one", headersFor(1).connection === "keep-alive");
}

// A client that leaves while the body is being read gets one code on every protocol.
async function testCancelWhileReading() {
  var readers = [
    { name: "collectStream", type: "text/plain", code: "buffer/stream-closed",
      read: function (req) { return b.safeBuffer.collectStream(req, { maxBytes: SIZE }); } },
    { name: "json parser", type: "application/json", code: "body-parser/request-closed",
      read: function (req) { return b.parsers.json(req, {}); } },
    { name: "multipart parser", type: "multipart/form-data; boundary=b", code: "body-parser/request-closed",
      read: function (req) { return b.parsers.multipart(req, { storage: "memory" }); } },
  ];
  var runs = [];
  _framings(1000).forEach(function (framing) {
    readers.forEach(function (reader) {
      runs.push((async function () {
        var label = reader.name + " over " + framing.name;
        var reading = false;
        var code = null;
        await _served(framing.server(function (req) {
          reader.read(req).then(function () { code = "resolved"; }, function (e) { code = e.code || String(e); });
          req.once("data", function () { reading = true; });
        }), async function (port) {
          var client = framing.open(port, reader.type);
          client.partial("--b\r\n");
          await _wait(function () { return reading; }, label + ": reading");
          client.cancel();
          await _wait(function () { return code !== null; }, label + ": settled");
          client.close();
        });
        check(label + ": an upload canceled while it is read rejects with " + reader.code, code === reader.code, code);
      })());
    });
  });
  await Promise.all(runs);

  var disk = new stream.PassThrough();
  var failed = b.safeBuffer.collectStream(disk, { maxBytes: 10 }).catch(function (e) { return e.code; });
  disk.destroy(Object.assign(new Error("reset"), { code: "ECONNRESET" }));
  check("collectStream: a stream that is not a request keeps its own error", (await failed) === "ECONNRESET");
}

async function testCspReportCancel() {
  var rejected = [];
  var csp = b.middleware.cspReport({ audit: false, onReject: function (_req, _res, info) { rejected.push(info); } });
  await Promise.all(_framings(1000).map(async function (framing) {
    var before = false;
    await _served(framing.server(function (req, res) { before = true; csp(req, res); }), async function (port) {
      var client = framing.open(port, "application/csp-report");
      client.partial("{");
      await _wait(function () { return before; }, "csp report arrived over " + framing.name);
      client.cancel();
      await _wait(function () { return rejected.length > 0; }, "csp report canceled over " + framing.name);
      client.close();
    });
  }));
  await _wait(function () { return rejected.length === 4; }, "csp report: four rejections");
  check("csp report: a canceled upload is not reported as too large",
    rejected.every(function (r) { return r.status === 400 && r.reason === "request-closed"; }), rejected);
}

function _meteredQuota() {
  var stored;
  var meter = { used: 0 };
  meter.quota = b.middleware.dailyByteQuota({ bytesPerDay: 1e12, audit: false, getKey: function () { return "k"; }, cache: {
    get:    async function () { return stored; },
    update: async function (_key, change) {
      stored = change(stored).value;
      meter.used = stored.bins.reduce(function (sum, n) { return sum + n; }, 0);
    },
  } });
  return meter;
}

function _between(n, low) { return n >= low && n < low + 2000; }

async function testQuotaCountsRepliesOnce() {
  var payload = "p".repeat(SIZE);
  var cases = [
    { name: "end(chunk)", low: SIZE, reply: function (res) { res.end(payload); } },
    { name: "write then end", low: SIZE * 2, reply: function (res) { res.write(payload); res.end(Buffer.from(payload)); } },
    { name: "end(chunk, callback)", low: SIZE, reply: function (res) { res.end(payload, function () {}); } },
    { name: "a refused write after the end", low: 2, reply: function (res) {
      res.on("error", function () {});
      res.end("ok");
      try { res.write(payload); } catch (_e) { /* HTTP/2 throws */ }
      try { res.end(payload); } catch (_e) { /* HTTP/2 throws */ }
    } },
    { name: "304", low: 0, reply: function (res) { res.statusCode = 304; res.end(payload); } },
  ];
  var runs = [];
  _framings(1).forEach(function (framing) {
    cases.forEach(function (item) {
      runs.push((async function () {
        var meter = _meteredQuota();
        var closed = false;
        await _served(framing.server(function (req, res) {
          res.on("close", function () { closed = true; });
          req.resume();
          meter.quota(req, res, function () { item.reply(res); });
        }), async function (port) {
          var client = framing.open(port, "text/plain");
          client.send("x");
          await _wait(function () { return closed && meter.used > 0; }, "quota: " + item.name + " over " + framing.name);
          await new Promise(function (resolve) { setImmediate(resolve); });
          client.close();
        });
        check("quota: " + item.name + " over " + framing.name + " is charged once", _between(meter.used, item.low), meter.used);
      })());
    });
  });
  await Promise.all(runs);
}

// A raw HTTP/1.1 client, so that the upload can stop at an exact point.
async function _rawUpload(name, framingHeader, blocks, low) {
  var meter = _meteredQuota();
  await _served(http.createServer(function (req, res) {
    meter.quota(req, res, function () { res.end("early"); });
  }), async function (port) {
    var socket = net.connect(port, "127.0.0.1");
    var received = "";
    socket.on("error", function () {});
    socket.on("data", function (d) { received += d; });
    socket.write("POST / HTTP/1.1\r\nHost: localhost\r\n" + framingHeader + "\r\n\r\n");
    await _wait(function () { return received.indexOf("early") !== -1; }, name + ": the reply arrived");
    for (var block of blocks) await new Promise(function (resolve) { socket.write(block, resolve); });
    socket.end();
    await _wait(function () { return meter.used >= low; }, name + ": the upload is counted");
    socket.destroy();
  });
  check("quota: " + name + " is charged for what arrived", _between(meter.used, low), meter.used);
}

async function testQuotaUploadCutOffAfterTheReply() {
  var filler = "u".repeat(50000);
  await Promise.all([
    _rawUpload("a chunked upload cut off after the reply", "Transfer-Encoding: chunked",
      ["c350\r\n" + filler + "\r\n", "c350\r\n" + filler + "\r\n"], 100000),
    _rawUpload("a declared upload cut off after the reply", "Content-Length: 3000000000", [filler, filler], 100000),
    _rawUpload("a declared upload that sent nothing", "Content-Length: 3000000000", [], 1),
  ]);
}

// Node does not close a request whose body the handler started and never read,
// so the bytes are charged when the body is complete, not when the socket ends.
async function testQuotaOnAKeepAliveConnection() {
  var meter = _meteredQuota();
  var seen = null;
  await _served(http.createServer(function (req, res) {
    seen = req;
    meter.quota(req, res, function () { req.read(0); res.end("early"); });
  }), async function (port) {
    var socket = net.connect(port, "127.0.0.1");
    var received = "";
    socket.on("error", function () {});
    socket.on("data", function (d) { received += d; });
    var listeners = null;
    for (var i = 1; i <= 3; i += 1) {
      received = "";
      socket.write("POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n");
      await _wait(function () { return received.indexOf("early") !== -1; }, "quota: keep-alive reply " + i);
      socket.write("3e8\r\n" + "k".repeat(1000) + "\r\n0\r\n\r\n");
      await _wait(function () { return meter.used >= i * 1000; }, "quota: keep-alive upload " + i + " is counted");
      if (listeners === null) listeners = seen.socket.listenerCount("close");
    }
    check("quota: uploads on an open connection are charged as they complete", meter.used < 4000, meter.used);
    check("quota: finished requests leave no listener on the connection", seen.socket.listenerCount("close") === listeners,
      seen.socket.listenerCount("close") + " vs " + listeners);
    socket.destroy();
  });
}

// A response the client stops reading is charged for the writes that completed.
async function testQuotaLeavesOutUnsentBytes() {
  var big = Buffer.alloc(b.constants.BYTES.mib(32));
  await Promise.all([http.createServer, http2.createServer].map(async function (createServer, i) {
    var name = i === 0 ? "HTTP/1.1" : "HTTP/2";
    var meter = _meteredQuota();
    var writing = false;
    var completed = 0;
    var called = 0;
    await _served(createServer(function (req, res) {
      res.on("error", function () {});
      meter.quota(req, res, function () {
        ["small", big].forEach(function (chunk) {
          res.write(chunk, function (err) { called += 1; if (!err) completed += chunk.length; });
        });
        writing = true;
      });
    }), async function (port) {
      var socket = net.connect(port, "127.0.0.1");
      var client = null;
      socket.on("error", function () {});
      if (i === 0) { socket.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); socket.pause(); }
      else {
        client = http2.connect("http://127.0.0.1:" + port, { createConnection: function () { return socket; } });
        client.on("error", function () {});
        client.request({ ":path": "/" }).on("error", function () {});
      }
      await _wait(function () { return writing; }, "quota: " + name + " response is being written");
      if (client) client.destroy(); else socket.destroy();
      await _wait(function () { return meter.used > 0 && called === 2; }, "quota: a cut-off " + name + " response is counted");
    });
    // The operating system may accept a whole HTTP/1.1 write at once, so that
    // charge is compared with the writes that Node reported as completed. Node
    // reports an HTTP/2 write as completed when the stream is torn down.
    check("quota: a cut-off " + name + " response is not charged for unsent bytes",
      _between(meter.used, i === 0 ? completed : 0), { used: meter.used, completed: completed });
  }));
}

// Counting must not take data from a handler that reads on after its reply.
async function testQuotaLeavesTheBodyToTheHandler() {
  var starts = {
    "reads a block": async function (req) {
      for await (var first of req.iterator({ destroyOnReturn: false })) return first.length;
      return 0;
    },
    "only calls read(0)": async function (req) { req.read(0); return 0; },
  };
  await Promise.all([true, false].flatMap(function (metered) {
    return Object.keys(starts).map(function (start) { return [metered, start]; });
  }).map(async function (item) {
    var metered = item[0];
    var got = 0;
    var finished = false;
    var replied = false;
    var meter = _meteredQuota();
    async function handler(req, res) {
      got += await starts[item[1]](req);
      res.end("accepted");
      replied = true;
      await _wait(function () { return req.socket.bytesRead > 10000; }, "quota: the rest of the body arrived while the handler was not reading");
      for await (var chunk of req) got += chunk.length;
      finished = true;
    }
    await _served(http.createServer(function (req, res) {
      if (metered) meter.quota(req, res, function () { return handler(req, res); });
      else handler(req, res);
    }), async function (port) {
      var block = "3e8\r\n" + "a".repeat(1000) + "\r\n";
      var socket = net.connect(port, "127.0.0.1");
      socket.on("error", function () {});
      socket.resume();
      socket.write("POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n" + block);
      await _wait(function () { return replied; }, "quota: the handler replied");
      for (var i = 0; i < 9; i += 1) socket.write(block);
      socket.write("0\r\n\r\n");
      await _wait(function () { return finished; }, "quota: the handler read to the end");
      socket.destroy();
    });
    check("quota: a handler " + (metered ? "behind the quota" : "on its own") + " that " + item[1] +
      " before replying gets the rest afterwards", got === 10000, got);
  }));
}

async function run() {
  await testCollectStreamOnAFinishedStream();
  await Promise.all([
    testParserReadsTheWholeBody(),
    testReaderStartsAfterCancel(),
    testHttp2BodyThatIsEmptyOrAlreadyRead(),
    testTheReaderBehindTheParserGetsTheBody(),
    testCancelWhileReading(),
    testPartlyReadBodyIsRefused(),
    testBodyThatWasPutBackIsParsed(),
    testKeptBodyIsNotTheHandlersBuffer(),
    testOneClickUnsubscribeAsFormData(),
    testMultipartAfterSetEncoding(),
    testQuotaChargesAfterTheLookup(),
    testSseBehindAResponseWrapper(),
    testCspReportCancel(),
    testQuotaOnAKeepAliveConnection(),
    testQuotaLeavesOutUnsentBytes(),
    testQuotaCountsRepliesOnce(),
    testQuotaUploadCutOffAfterTheReply(),
    testQuotaLeavesTheBodyToTheHandler(),
  ]);
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[request-body-lifecycle] OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }
  );
}
