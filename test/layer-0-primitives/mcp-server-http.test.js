// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.mcp.server middleware — Streamable HTTP over a real listener: mount-time
 * refusals, Origin and bearer checks, header agreement, body bounds, JSON and
 * event-stream responses, cancellation by disconnect, and subscriptions.
 */

var http    = require("node:http");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var MODERN = "2026-07-28";
var VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
var CAPS_KEY    = "io.modelcontextprotocol/clientCapabilities";
var METADATA    = "https://api.example.com/.well-known/oauth-protected-resource";

function codeOf(fn) {
  try { fn(); return null; }
  catch (e) { return (e && e.code) || String(e); }
}

function text(value) { return { content: [{ type: "text", text: value }] }; }

var state = { aborted: 0, started: 0, ran: 0 };

function tools() {
  var readOnly = { readOnlyHint: true };
  var object = { type: "object" };
  return [
    { name: "echo", description: "Echo.", annotations: readOnly, handler: function (a) { state.ran += 1; return text(String(a.s)); },
      inputSchema: { type: "object", properties: {
        s: { type: "string", "x-mcp-header": "Text" },
        n: { type: "integer", "x-mcp-header": "Count" },
        o: { type: "object", properties: { flag: { type: "boolean", "x-mcp-header": "Flag" } } },
      } } },
    { name: "steps", description: "Progress.", annotations: readOnly, inputSchema: object,
      handler: function (a, ctx) { ctx.reportProgress(1, 2); ctx.reportProgress(2, 2); return text("done"); } },
    { name: "wait", description: "Waits.", annotations: readOnly, inputSchema: object, handler: function (a, ctx) {
      state.started += 1;
      ctx.signal.addEventListener("abort", function () { state.aborted += 1; });
      return new Promise(function () {});
    } },
  ];
}

function server(extra) {
  return b.mcp.server.create(Object.assign({ name: "t", version: "1", audit: false, tools: tools(),
    resources: [{ uri: "docs://a", name: "a", read: function () { return "alpha"; } }] }, extra || {}));
}

function meta(extra) {
  var m = {};
  m[VERSION_KEY] = MODERN;
  m[CAPS_KEY] = {};
  return Object.assign(m, extra || {});
}

function body(method, params, extraMeta) {
  return { jsonrpc: "2.0", id: 7, method: method, params: Object.assign({ _meta: meta(extraMeta) }, params || {}) };
}

function headersFor(message, extra) {
  var h = { "content-type": "application/json", accept: "application/json, text/event-stream",
    "mcp-protocol-version": MODERN, "mcp-method": message.method };
  var params = message.params || {};
  if (message.method === "tools/call" || message.method === "prompts/get") h["mcp-name"] = params.name;
  if (message.method === "resources/read") h["mcp-name"] = params.uri;
  Object.keys(extra || {}).forEach(function (k) {
    if (extra[k] === null) delete h[k]; else h[k] = extra[k];
  });
  return h;
}

async function listen(handler, fn) {
  var app = http.createServer(handler);
  var port = await b.testing.listenOnRandomPort(app);
  function open(method, headers, payload, onResponse) {
    var req = http.request({ host: "127.0.0.1", port: port, path: "/mcp", method: method, headers: headers, agent: false }, onResponse);
    req.on("error", function () { /* a client that disconnects sees its own reset */ });
    req.end(payload);
    return req;
  }
  function send(method, headers, payload) {
    return new Promise(function (resolve, reject) {
      var req = open(method, headers, payload, function (res) {
        var chunks = [];
        res.on("data", function (c) { chunks.push(c); });
        res.on("end", function () {
          var raw = Buffer.concat(chunks).toString("utf8");
          var json = null;
          try { json = JSON.parse(raw); } catch (_e) { json = null; }
          resolve({ status: res.statusCode, headers: res.headers, raw: raw, json: json });
        });
      });
      req.on("error", reject);
    });
  }
  function post(message, extraHeaders) {
    return send("POST", headersFor(message, extraHeaders), JSON.stringify(message));
  }
  try { await fn({ open: open, send: send, post: post, port: port }); }
  finally {
    app.closeAllConnections();
    await new Promise(function (resolve) { app.close(resolve); });
  }
}

function events(raw) {
  return raw.split("\n").filter(function (l) { return l.indexOf("data:") === 0; })
    .map(function (l) { return JSON.parse(l.slice(5)); });
}

function testMount() {
  function code(opts, extra) { return codeOf(function () { server(extra).middleware(opts); }); }
  var verify = function () { return {}; };
  check("mount: no options refused", code() === "mcp/bad-opts");
  check("mount: verifyBearer without resourceMetadataUrl refused", code({ verifyBearer: verify }) === "mcp/bad-opts");
  check("mount: resourceMetadataUrl without verifyBearer refused", code({ resourceMetadataUrl: METADATA }) === "mcp/bad-opts");
  check("mount: public: \"true\" refused", code({ public: "true" }) === "mcp/bad-opts");
  check("mount: public: false alone refused", code({ public: false }) === "mcp/bad-opts");
  check("mount: public with verifyBearer refused", code({ public: true, verifyBearer: verify }) === "mcp/bad-opts");
  check("mount: an http metadata url refused",
    code({ verifyBearer: verify, resourceMetadataUrl: "http://api.example.com/x" }) === "mcp/bad-opts");
  check("mount: an unknown option refused", code({ public: true, origins: [] }) === "mcp/bad-opts");
  check("mount: public with a tool that is not read-only refused", code({ public: true }, { tools: [
    { name: "w", description: "d", inputSchema: { type: "object" }, handler: function () {} }] }) === "mcp/bad-opts");
  check("mount: public with a scoped tool refused", code({ public: true }, { tools: [
    { name: "w", description: "d", inputSchema: { type: "object" }, annotations: { readOnlyHint: true }, scopes: ["a"], handler: function () {} }] }) === "mcp/bad-opts");
  check("mount: public with a scoped resource refused", code({ public: true }, { resources: [
    { uri: "docs://a", name: "a", scopes: ["a"], read: function () {} }] }) === "mcp/bad-opts");
  check("mount: public read-only server accepted", code({ public: true }) === null);
  var writing = { name: "w", description: "d", inputSchema: { type: "object" }, handler: function () {} };
  var remounted = server();
  [{ public: true, siteOrigin: "not an origin" }, { public: true, allowedOrigins: ["not an origin"] }].forEach(function (opts) {
    check("mount: a public mount with an unusable origin refused",
      codeOf(function () { remounted.middleware(opts); }) === "mcp/bad-opts");
  });
  remounted.middleware({ verifyBearer: verify, resourceMetadataUrl: METADATA });
  check("mount: a refused public mount does not restrict the tools of a later one",
    codeOf(function () { remounted.notifyToolsChanged([writing]); }) === null);
  var s = server();
  s.middleware({ public: true });
  check("mount: a public server cannot be given a writing tool later", codeOf(function () {
    s.notifyToolsChanged([{ name: "w", description: "d", inputSchema: { type: "object" }, handler: function () {} }]);
  }) === "mcp/bad-opts");
}

async function testPublic() {
  var base = { started: state.started, aborted: state.aborted };
  var s = server({ limits: { requestBytes: 4096, handlerTimeoutMs: 5000, subscriptions: 1, concurrency: 1 } });
  await listen(s.middleware({ public: true, allowedOrigins: ["https://app.example.com"] }), async function (c) {
    var hello = body("server/discover");
    var ok = await c.post(hello);
    check("http: a request is answered as JSON", ok.status === 200 && ok.json.id === 7 && ok.json.result.supportedVersions[0] === MODERN &&
      ok.headers["cache-control"] === "no-store");
    var get = await c.send("GET", { accept: "text/event-stream" });
    check("http: GET is 405 with Allow", get.status === 405 && get.headers.allow === "POST");
    check("http: DELETE is 405", (await c.send("DELETE", {})).status === 405);
    check("http: a foreign Origin is 403", (await c.post(hello, { origin: "https://evil.example" })).status === 403);
    check("http: a null Origin is 403", (await c.post(hello, { origin: "null" })).status === 403);
    check("http: a rebound Host is 403",
      (await c.post(hello, { host: "evil.example:80", origin: "http://evil.example:80" })).status === 403);
    check("http: an allowed Origin is served", (await c.post(hello, { origin: "https://app.example.com" })).status === 200);
    var preflight = await c.send("OPTIONS", { origin: "https://app.example.com", "access-control-request-method": "POST",
      "access-control-request-headers": "content-type,mcp-method,mcp-param-text" });
    check("http: preflight allows the MCP headers and declared Mcp-Param headers",
      preflight.status < 300 && /mcp-param-text/i.test(preflight.headers["access-control-allow-headers"] || ""));
    check("http: another Content-Type is 415", (await c.post(hello, { "content-type": "text/plain" })).status === 415);
    check("http: an Accept without a usable type is 406", (await c.post(hello, { accept: "text/html" })).status === 406);
    check("http: an oversized body is 413",
      (await c.send("POST", headersFor(hello), "x".repeat(5000))).status === 413);
    var chunked = headersFor(hello, { "transfer-encoding": "chunked" });
    var big = null;
    try { big = (await c.send("POST", chunked, "x".repeat(5000))).status; } catch (e) { big = e.code; }
    check("http: an oversized chunked body is 413", big === 413, String(big));
    var badJson = await c.send("POST", headersFor(hello), "{nope");
    check("http: malformed JSON is 400 and -32700", badJson.status === 400 && badJson.json.error.code === -32700);
    var badUtf8 = await c.send("POST", headersFor(hello), Buffer.from([0x22, 0xff, 0x22]));
    check("http: a body that is not UTF-8 is 400 and -32700", badUtf8.status === 400 && badUtf8.json.error.code === -32700);

    async function refusal(message, headers) {
      var r = await c.post(message, headers);
      return r.status + " " + (r.json && r.json.error && r.json.error.code);
    }
    check("http: a missing version header is -32020", await refusal(hello, { "mcp-protocol-version": null }) === "400 -32020");
    check("http: a version header that disagrees is -32020", await refusal(hello, { "mcp-protocol-version": "2025-11-25" }) === "400 -32020");
    check("http: a missing Mcp-Method is -32020", await refusal(hello, { "mcp-method": null }) === "400 -32020");
    check("http: a disagreeing Mcp-Method is -32020", await refusal(hello, { "mcp-method": "tools/list" }) === "400 -32020");
    var future = body("server/discover");
    future.params._meta[VERSION_KEY] = "2099-01-01";
    check("http: an unknown version is -32022", await refusal(future, { "mcp-protocol-version": "2099-01-01" }) === "400 -32022");
    var bare = { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} };
    check("http: a request without _meta is -32602", await refusal(bare) === "400 -32602");
    check("http: an unknown method is 404", await refusal(body("nope")) === "404 -32601");

    var read = body("resources/read", { uri: "docs://a" });
    check("http: resources/read checks Mcp-Name", (await c.post(read)).status === 200 &&
      await refusal(read, { "mcp-name": "docs://b" }) === "400 -32020");
    var encoded = "=?base64?" + Buffer.from("docs://a").toString("base64") + "?=";
    check("http: an encoded Mcp-Name is decoded", (await c.post(read, { "mcp-name": encoded })).status === 200);

    var call = body("tools/call", { name: "echo", arguments: { s: "h\u00e9", n: 42, o: { flag: true } } });
    var params = { "mcp-param-text": "=?base64?" + Buffer.from("h\u00e9").toString("base64") + "?=",
      "mcp-param-count": "42", "mcp-param-flag": "true" };
    check("http: matching Mcp-Param headers are accepted", (await c.post(call, params)).json.result.content[0].text === "h\u00e9");
    var before = state.ran;
    check("http: a missing Mcp-Param header is -32020", await refusal(call, Object.assign({}, params, { "mcp-param-count": null })) === "400 -32020");
    check("http: a disagreeing Mcp-Param header is -32020", await refusal(call, Object.assign({}, params, { "mcp-param-count": "43" })) === "400 -32020");
    check("http: a non-decimal integer header is -32020", await refusal(call, Object.assign({}, params, { "mcp-param-count": "0x2A" })) === "400 -32020");
    check("http: malformed base64 is -32020", await refusal(call, Object.assign({}, params, { "mcp-param-text": "=?base64?%%?=" })) === "400 -32020");
    for (var unmarked of ["=?base64?draft", "=?base64?", "=?base64?=", "x=?base64?YQ==?="]) {
      var literal = await c.post(body("tools/call", { name: "echo", arguments: { s: unmarked, n: 42, o: { flag: true } } }),
        Object.assign({}, params, { "mcp-param-text": unmarked }));
      check("http: '" + unmarked + "' has no complete base64 marker and is compared as written",
        literal.status === 200 && literal.json.result.content[0].text === unmarked, literal.status);
    }
    before = state.ran;
    var noArg = body("tools/call", { name: "echo", arguments: { s: null } });
    check("http: a header for an absent argument is -32020", await refusal(noArg, { "mcp-param-text": "x" }) === "400 -32020");
    check("http: a refused header never reaches the handler", state.ran === before);

    var note = await c.post({ jsonrpc: "2.0", method: "notifications/initialized" });
    check("http: a notification is 202 without a body", note.status === 202 && note.raw === "");
    function noteDeclaring(version) {
      return { jsonrpc: "2.0", method: "notifications/initialized",
        params: { _meta: { "io.modelcontextprotocol/protocolVersion": version } } };
    }
    check("http: a notification whose body names the header's version is 202",
      (await c.post(noteDeclaring("2026-07-28"), { "mcp-protocol-version": "2026-07-28" })).status === 202);
    for (var pair of [["2026-07-28", "2025-11-25"], ["2025-11-25", "2026-07-28"], ["2026-07-28", "2099-01-01"]]) {
      var split = await c.post(noteDeclaring(pair[1]), { "mcp-protocol-version": pair[0] });
      check("http: a notification with header " + pair[0] + " and body " + pair[1] + " is 400 -32020 without an id",
        split.status === 400 && split.json.error.code === -32020 && !("id" in split.json), split.status + " " + split.raw);
    }
    check("http: a JSON-RPC response is 400", (await c.post({ jsonrpc: "2.0", id: 1, result: {} }, { "mcp-method": null })).status === 400);

    var steps = body("tools/call", { name: "steps" }, { progressToken: 9 });
    var streamed = await c.post(steps);
    var seen = events(streamed.raw);
    check("http: progress switches the response to an event stream",
      /^text\/event-stream/.test(streamed.headers["content-type"]) && streamed.headers["x-accel-buffering"] === "no" &&
      seen.length === 3 && seen[0].params.progress === 1 && seen[2].id === 7 && seen[2].result.content[0].text === "done");
    var plain = await c.post(steps, { accept: "application/json" });
    check("http: a client that accepts only JSON gets JSON", plain.json.result.content[0].text === "done");
    var sseOnly = await c.post(body("server/discover"), { accept: "text/event-stream" });
    var sseSeen = events(sseOnly.raw);
    check("http: a client that accepts only event streams gets the result as one event",
      sseOnly.status === 200 && /^text\/event-stream/.test(sseOnly.headers["content-type"]) &&
      sseSeen.length === 1 && Array.isArray(sseSeen[0].result.supportedVersions), sseOnly.raw);
    var noJson = await c.post(body("server/discover"), { accept: "application/json;q=0, */*;q=1" });
    check("http: JSON excluded with q=0 is not sent because of a wildcard",
      /^text\/event-stream/.test(noJson.headers["content-type"]) && events(noJson.raw).length === 1, noJson.raw);
    var neither = await c.post(body("server/discover"),
      { accept: "application/json;q=0, text/event-stream;q=0, */*;q=1" });
    check("http: excluding both response types is 406", neither.status === 406, neither.status);
    var sseError = await c.post(body("tools/call", { name: "missing" }), { accept: "text/event-stream" });
    check("http: an event-stream client gets an error as an event or with an error status",
      sseError.status >= 400 || events(sseError.raw)[0].error.code === -32602, sseError.raw);

    var wait = body("tools/call", { name: "wait" });
    var hung = c.open("POST", headersFor(wait), JSON.stringify(wait), function () {});
    await helpers.waitUntil(function () { return state.started === base.started + 1; }, { timeoutMs: 5000, label: "mcp http: wait started" });
    var busy = await c.post(steps);
    check("http: over the concurrency limit is 503 with Retry-After", busy.status === 503 && busy.headers["retry-after"] === "1");
    hung.destroy();
    await helpers.waitUntil(function () { return state.aborted === base.aborted + 1; }, { timeoutMs: 5000, label: "mcp http: disconnect aborts the handler" });
    check("http: a disconnect fires the handler's signal", state.aborted === base.aborted + 1);

    var sub = body("subscriptions/listen", { notifications: { toolsListChanged: true, resourceSubscriptions: ["docs://a"] } });
    check("http: listen without text/event-stream is 406", (await c.post(sub, { accept: "application/json" })).status === 406);
    var buffered = "";
    var ended = false;
    function onStream(res) {
      res.on("data", function (d) { buffered += d; });
      res.on("end", function () { ended = true; });
    }
    var first = c.open("POST", headersFor(sub), JSON.stringify(sub), onStream);
    await helpers.waitUntil(function () { return events(buffered).length === 1; }, { timeoutMs: 5000, label: "mcp http: acknowledged" });
    check("http: a second stream over the limit is 503", (await c.post(sub)).status === 503);
    first.destroy();
    await helpers.waitUntil(function () { return s.notifyResourceUpdated("docs://a") === 0; },
      { timeoutMs: 5000, label: "mcp http: a disconnected subscriber is dropped" });
    buffered = "";
    c.open("POST", headersFor(sub), JSON.stringify(sub), onStream);
    await helpers.waitUntil(function () { return events(buffered).length === 1; }, { timeoutMs: 5000, label: "mcp http: reconnected" });
    check("http: a change reaches the subscriber", s.notifyToolsChanged() === 1);
    await s.close();
    await helpers.waitUntil(function () { return ended; }, { timeoutMs: 5000, label: "mcp http: stream ended by close" });
    var all = events(buffered);
    check("http: close ends the stream with the result",
      all[1].method === "notifications/tools/list_changed" && all[2].id === 7 && all[2].result.resultType === "complete");
    check("http: a closed server answers 503", (await c.post(hello)).status === 503);
  });
}

async function testIdleSubscription() {
  var s = server({ limits: { subscriptionIdleMs: 400 } });
  await listen(s.middleware({ public: true }), async function (c) {
    var sub = body("subscriptions/listen", { notifications: { resourceSubscriptions: ["docs://a"] } });
    var done = null;
    c.post(sub).then(function (r) { done = r; });
    await helpers.waitUntil(function () { return s.notifyResourceUpdated("docs://a") === 1; },
      { timeoutMs: 5000, label: "mcp http: idle subscription open" });
    await helpers.waitUntil(function () { return done !== null; }, { timeoutMs: 5000, label: "mcp http: idle subscription ends" });
    var seen = events(done.raw);
    check("http: an idle subscription ends with its result",
      seen[1].method === "notifications/resources/updated" && seen[2].id === 7 && seen[2].result.resultType === "complete");
  });
}

// A timer cannot wait longer than 2^31 - 1 ms, so a later expiry takes several.
async function testSubscriptionWithADistantExpiry() {
  var longest = 0x7FFFFFFF;
  var realSetTimeout = global.setTimeout;
  var capped = [];
  var s = server();
  var mw = s.middleware({ resourceMetadataUrl: "https://example.com/.well-known/oauth-protected-resource",
    verifyBearer: async function () { return { sub: "u", exp: Date.now() / 1000 + 60 * 86400 }; } });
  global.setTimeout = function (fn, ms) {
    if (ms !== longest) return realSetTimeout.apply(global, arguments);
    capped.push(fn);
    return { unref: function () {}, refresh: function () {} };
  };
  try {
    await listen(mw, async function (c) {
      var sub = body("subscriptions/listen", { notifications: { resourceSubscriptions: ["docs://a"] } });
      c.open("POST", Object.assign(headersFor(sub), { authorization: "Bearer t" }), JSON.stringify(sub), function (res) { res.resume(); });
      await helpers.waitUntil(function () { return s.notifyResourceUpdated("docs://a") === 1; },
        { timeoutMs: 5000, label: "mcp http: subscription with a distant expiry open" });
      check("http: a distant expiry uses the longest timer", capped.length === 1, capped.length);
      capped[0]();
      check("http: a subscription outlives the longest timer while its token is valid",
        s.notifyResourceUpdated("docs://a") === 1 && capped.length === 2, capped.length);
      await s.close();
    });
  } finally { global.setTimeout = realSetTimeout; }
}

// Whatever the client sent must come back in a reply that the client can read.
async function testLongIdentifiers() {
  await listen(server().middleware({ public: true }), async function (c) {
    var huge = "i".repeat(900 * 1024);
    var control = "\u0001".repeat(2000);
    var cases = [
      { name: "id", message: body("resources/read", { uri: "docs://a" }), id: huge },
      { name: "id of control characters", message: body("resources/read", { uri: "docs://a" }), id: control },
      { name: "progress token", message: body("resources/read", { uri: "docs://a" }, { progressToken: huge }) },
      { name: "uri", message: body("resources/read", { uri: "docs://" + huge }) },
    ];
    for (var item of cases) {
      if (item.id) item.message.id = item.id;
      for (var accept of ["application/json", "text/event-stream"]) {
        var headers = Object.assign(headersFor(item.message), { accept: accept });
        Object.keys(headers).forEach(function (name) { if (String(headers[name]).length > 8000) headers[name] = "docs://a"; });
        var r = await c.post(item.message, headers);
        var reply = null;
        try { reply = r.raw.charAt(0) === "{" ? JSON.parse(r.raw) : events(r.raw)[0]; } catch (_e) { reply = null; }
        check("http: an oversized " + item.name + " is refused with a readable error over " + accept,
          reply !== null && !!reply.error, r.status + " " + r.raw.slice(0, 100));
      }
    }
  });
}

async function testLegacyHttp() {
  await listen(server().middleware({ public: true }), async function (c) {
    var init = { jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "c", version: "1" } } };
    var bare = { "mcp-protocol-version": null, "mcp-method": null };
    var r = await c.post(init, bare);
    check("legacy http: initialize needs no version header and starts no session",
      r.status === 200 && r.json.result.protocolVersion === "2025-11-25" && r.headers["mcp-session-id"] === undefined);
    check("legacy http: listChanged is not advertised", r.json.result.capabilities.tools.listChanged === undefined &&
      r.json.result.capabilities.resources.subscribe === undefined);
    var legacy = { "mcp-protocol-version": "2025-06-18", "mcp-method": null };
    var list = await c.post({ jsonrpc: "2.0", id: 2, method: "tools/list" }, legacy);
    check("legacy http: a request is served by its version header", list.status === 200 && list.json.result.tools.length === 3);
    var unknown = await c.post({ jsonrpc: "2.0", id: 3, method: "nope" }, legacy);
    check("legacy http: an unknown method keeps HTTP 200", unknown.status === 200 && unknown.json.error.code === -32601);
    var ancient = await c.post({ jsonrpc: "2.0", id: 4, method: "tools/list" }, { "mcp-protocol-version": "2024-11-05", "mcp-method": null });
    check("legacy http: an unsupported version is 400 and -32022", ancient.status === 400 && ancient.json.error.code === -32022);
    for (var version of ["2024-11-05", "nonsense", ""]) {
      var refused = await c.post(init, { "mcp-protocol-version": version, "mcp-method": null });
      check("legacy http: initialize with the version header " + JSON.stringify(version) + " is 400 and -32022",
        refused.status === 400 && refused.json.error.code === -32022, refused.status + " " + refused.raw);
    }
    for (version of ["2025-11-25", "2025-06-18"]) {
      var named = await c.post(init, { "mcp-protocol-version": version, "mcp-method": null });
      check("legacy http: initialize with the version header " + version + " is served", named.status === 200, named.raw);
      var missing = await c.post({ jsonrpc: "2.0", id: 5, method: "resources/read", params: { uri: "docs://no-such-page" } },
        { "mcp-protocol-version": version, "mcp-method": null });
      check("legacy http: a missing resource is -32002 for " + version,
        !!missing.json.error && missing.json.error.code === -32002 && missing.json.error.data.uri === "docs://no-such-page", missing.raw);
      var badUri = await c.post({ jsonrpc: "2.0", id: 6, method: "resources/read", params: { uri: 5 } },
        { "mcp-protocol-version": version, "mcp-method": null });
      check("legacy http: an unusable uri stays -32602 for " + version, badUri.json.error.code === -32602, badUri.raw);
    }
    var modernMissing = await c.post(body("resources/read", { uri: "docs://no-such-page" }));
    check("http: a missing resource is -32602 for " + MODERN, modernMissing.json.error.code === -32602, modernMissing.raw);
  });
}

async function testBearer() {
  var s = server({ tools: tools().concat([{ name: "write", description: "Writes.", scopes: ["t:write"],
    inputSchema: { type: "object" }, handler: function (a, ctx) { return text(ctx.claims.sub); } }]) });
  var mw = s.middleware({ resourceMetadataUrl: METADATA, challengeScopes: ["t:read"], verifyBearer: function (token) {
    if (token === "boom") throw new Error("key store offline");
    return token === "rw" ? { sub: "u1", scope: "t:write" } : token === "ro" ? { sub: "u2" } : null;
  } });
  await listen(mw, async function (c) {
    var call = body("tools/call", { name: "write" });
    var none = await c.post(call);
    var challenge = none.headers["www-authenticate"] || "";
    check("bearer: no token is 401 with the metadata url and scope",
      none.status === 401 && challenge.indexOf("resource_metadata=\"" + METADATA + "\"") !== -1 &&
      challenge.indexOf("scope=\"t:read\"") !== -1 && challenge.indexOf("error=") === -1);
    var bad = await c.post(call, { authorization: "Bearer nope" });
    check("bearer: a rejected token is invalid_token", bad.status === 401 && /error="invalid_token"/.test(bad.headers["www-authenticate"]));
    var boom = await c.post(call, { authorization: "Bearer boom" });
    check("bearer: a verifier that throws refuses without its message", boom.status === 401 && boom.raw.indexOf("offline") === -1);
    var unread = await c.send("POST", { "content-type": "application/json" }, "{nope");
    check("bearer: the token is checked before the body", unread.status === 401);
    var ro = await c.post(call, { authorization: "Bearer ro" });
    check("bearer: a missing scope is 403 insufficient_scope", ro.status === 403 &&
      /error="insufficient_scope"/.test(ro.headers["www-authenticate"]) && /scope="t:write"/.test(ro.headers["www-authenticate"]));
    var rw = await c.post(call, { authorization: "Bearer rw" });
    check("bearer: a granted scope runs with the claims", rw.status === 200 && rw.json.result.content[0].text === "u1");
  });
}

// A page that rebinds its own name to this server sends that name as both Host
// and Origin, so the two agreeing says nothing about whose name it is.
async function testReboundNames() {
  async function statuses(opts, addresses, rows) {
    var mw = server().middleware(Object.assign({ public: true }, opts));
    var got = [];
    await listen(function (req, res) {
      Object.keys(addresses).forEach(function (name) {
        Object.defineProperty(req.socket, name, { value: addresses[name], configurable: true });
      });
      mw(req, res);
    }, async function (c) {
      for (var row of rows) got.push((await c.post(body("server/discover"), row)).status);
    });
    return got.join();
  }
  var name = { host: "docs.example", origin: "http://docs.example" };
  var secure = { host: "docs.example", origin: "https://docs.example", "x-forwarded-proto": "https" };
  var lan = { localAddress: "192.0.2.10", remoteAddress: "192.0.2.77" };
  var got = await statuses({ trustedProxies: ["10.0.0.0/8"] }, {}, [name]);
  check("origin: trustedProxies does not vouch for a Host sent by another peer", got === "403", got);
  got = await statuses({ trustedProxies: ["192.0.2.0/24"] }, lan, [name, secure, { host: "docs.example", origin: "https://evil.example" }]);
  check("origin: a trusted proxy's Host is compared with the Origin", got === "200,200,403", got);
  got = await statuses({ trustedProxies: ["10.0.0.0/8"] }, lan, [name, secure]);
  check("origin: a peer outside the trusted ranges gets no Host comparison", got === "403,403", got);
  got = await statuses({}, lan, [name, { host: "docs.example" }]);
  check("origin: a listener on a network address refuses a name nobody declared, and needs no Origin", got === "403,200", got);
  got = await statuses({}, lan, [
    { host: "192.0.2.10:8080", origin: "http://192.0.2.10:8080" }, { host: "[2001:db8::1]:8080", origin: "http://[2001:db8::1]:8080" },
    { host: "localhost:8080", origin: "http://localhost:8080" }, { host: "192.0.2.10.evil.example", origin: "http://192.0.2.10.evil.example" },
    { host: "localhost.evil.example", origin: "http://localhost.evil.example" },
  ]);
  check("origin: an IP address or localhost cannot be rebound", got === "200,200,200,403,403", got);
  got = await statuses({ allowedOrigins: ["http://docs.example"] }, lan, [name, { host: "evil.example", origin: "http://evil.example" }]);
  check("origin: allowedOrigins may list the server's own name", got === "200,403", got);
  got = await statuses({ siteOrigin: "https://docs.example" }, lan, [{ host: "docs.example", origin: "https://docs.example" },
    { host: "evil.example", origin: "http://evil.example" }]);
  check("origin: siteOrigin names the server", got === "200,403", got);
}

async function testScopeDenial() {
  var claims = { ro: { sub: "u" }, odd: true, rw: { sub: "u", scp: ["d:read"] }, tricky: { scope: "d:readx xd:read" } };
  var s = server({
    tools: [{ name: "t", description: "d", scopes: ["d:read"], inputSchema: { type: "object" },
      handler: function () { state.ran += 1; return text("ran"); } }],
    resources: [{ uri: "docs://s", name: "s", scopes: ["d:read"], read: function () { state.ran += 1; return "s"; } }],
    resourceTemplates: [{ uriTemplate: "docs://t/{x}", name: "tt", scopes: ["d:read"], read: function () { state.ran += 1; return "s"; } }],
    prompts: [{ name: "p", scopes: ["d:read"], get: function () {
      state.ran += 1;
      return { messages: [{ role: "user", content: { type: "text", text: "p" } }] };
    } }],
  });
  var mw = s.middleware({ resourceMetadataUrl: METADATA, verifyBearer: function (token) { return claims[token] || null; } });
  await listen(mw, async function (c) {
    var calls = [body("tools/call", { name: "t" }), body("resources/read", { uri: "docs://s" }),
      body("resources/read", { uri: "docs://t/1" }), body("prompts/get", { name: "p" })];
    var before = state.ran;
    for (var token of ["ro", "odd", "tricky"]) {
      for (var message of calls) {
        var r = await c.post(message, { authorization: "Bearer " + token });
        check("scope: " + message.method + " with claims '" + token + "' is 403 and names the scope", r.status === 403 &&
          r.json.error.data.requiredScopes.join() === "d:read" && /scope="d:read"/.test(r.headers["www-authenticate"]));
      }
    }
    var legacy = await c.post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "t" } },
      { authorization: "Bearer ro", "mcp-protocol-version": "2025-11-25", "mcp-method": null, "mcp-name": null });
    check("scope: a 2025-11-25 client is refused the same way", legacy.status === 403 && /insufficient_scope/.test(legacy.headers["www-authenticate"]));
    check("scope: a refused call never reaches the handler", state.ran === before);
    for (var allowed of calls) {
      check("scope: " + allowed.method + " with the scope is served",
        (await c.post(allowed, { authorization: "Bearer rw" })).status === 200);
    }
  });
}

async function testVerifierFailuresAndExpiry() {
  var hostile = new Error("x");
  Object.defineProperty(hostile, "message", { get: function () { throw hostile; } });
  var rejections = { undefined: undefined, null: null, bare: Object.create(null), hostile: hostile };
  var mw = server().middleware({ resourceMetadataUrl: METADATA, verifyBearer: function (token) {
    if (token === "late") return { sub: "u", exp: Math.floor(Date.now() / 1000) - 5 };
    if (token === "short") return { sub: "u", exp: Date.now() / 1000 + 0.4 };
    return Promise.reject(rejections[token]);
  } });
  await listen(mw, async function (c) {
    for (var token of Object.keys(rejections)) {
      var r = await c.post(body("server/discover"), { authorization: "Bearer " + token });
      check("bearer: a verifier rejecting with '" + token + "' is 401", r.status === 401, String(r.status));
    }
    var sub = body("subscriptions/listen", { notifications: { toolsListChanged: true } });
    var expired = await c.post(sub, { authorization: "Bearer late" });
    check("listen: claims that have expired get the 401 that asks for a new token", expired.status === 401 &&
      /error="invalid_token"/.test(expired.headers["www-authenticate"] || ""), expired.status + " " + expired.headers["www-authenticate"]);
    var seen = events((await c.post(sub, { authorization: "Bearer short" })).raw);
    check("listen: a subscription ends when exp passes", seen.length === 2 && seen[1].id === 7 && seen[1].result.resultType === "complete");
  });
}

// An argument is compared with its header only when it has the declared type.
async function testHeaderArgumentTypes() {
  await listen(server().middleware({ public: true }), async function (c) {
    var rows = [
      [{ s: { toString: 1 } }, { "mcp-param-text": "x" }], [{ s: { toString: null, valueOf: null } }, { "mcp-param-text": "x" }],
      [{ s: ["x"] }, { "mcp-param-text": "x" }], [{ s: 5 }, { "mcp-param-text": "5" }], [{ s: true }, { "mcp-param-text": "true" }],
      [{ o: { flag: { toString: 1 } } }, { "mcp-param-flag": "true" }], [{ o: { flag: "true" } }, { "mcp-param-flag": "true" }],
      [{ n: { toString: 1 } }, { "mcp-param-count": "1" }], [{ n: "1" }, { "mcp-param-count": "1" }],
    ];
    for (var row of rows) {
      var ran = state.ran;
      var r = await c.post(body("tools/call", { name: "echo", arguments: row[0] }), row[1]);
      check("param header: " + JSON.stringify(row[0]) + " is a header mismatch",
        r.status === 400 && !!r.json && !!r.json.error && r.json.error.code === -32020 && state.ran === ran, r.status + " " + r.raw);
    }
    var fine = await c.post(body("tools/call", { name: "echo", arguments: { s: "x", o: { flag: false } } }),
      { "mcp-param-text": "x", "mcp-param-flag": "false" });
    check("param header: arguments of the declared types pass", fine.status === 200, fine.raw);
  });
}

async function testIntegerHeaders() {
  await listen(server().middleware({ public: true }), async function (c) {
    async function status(raw, header) {
      var message = body("tools/call", { name: "echo", arguments: { s: "a", n: 0 } });
      var r = await c.send("POST", headersFor(message, { "mcp-param-text": "a", "mcp-param-count": header }),
        JSON.stringify(message).replace("\"n\":0", "\"n\":" + raw));
      return r.status;
    }
    check("headers: equal integers are accepted", await status("42", "42") === 200 && await status("-7", "-7") === 200 && await status("0", "0") === 200);
    check("headers: the largest exact integer is accepted", await status("9007199254740991", "9007199254740991") === 200);
    check("headers: different integers that round to one number are refused",
      await status("9007199254740992", "9007199254740993") === 400);
    var spellings = ["042", "+42", "42.0", "4.2e1", "-", "", "42, 42"];
    for (var spelling of spellings) {
      check("headers: '" + spelling + "' is not the integer 42", await status("42", spelling) === 400);
    }
    check("headers: '-0' is not the integer 0", await status("0", "-0") === 400);
  });
}

async function testParsedBodies() {
  var next;
  var mw = server({ limits: { requestBytes: 2048 } }).middleware({ public: true });
  await listen(function (req, res) {
    req.resume();
    req.on("end", function () {
      if (next !== undefined) req.body = next;
      mw(req, res);
    });
  }, async function (c) {
    var hello = body("server/discover");
    async function outcome(value) {
      next = value;
      var r = await c.post(hello);
      return r.status + " " + (r.json.error ? r.json.error.code : "ok");
    }
    var cyclic = { jsonrpc: "2.0", id: 1, method: "server/discover" };
    cyclic.params = cyclic;
    var padded = Object.assign({}, hello, { params: Object.assign({ pad: "x".repeat(4000) }, hello.params) });
    var rows = [
      ["an object", hello, "200 ok"], ["text", JSON.stringify(hello), "200 ok"], ["bytes", Buffer.from(JSON.stringify(hello)), "200 ok"],
      ["an empty object", {}, "400 -32600"], ["an array", [hello], "400 -32600"], ["empty text", "", "400 -32700"], ["false", false, "400 -32600"],
      ["a cyclic object", cyclic, "400 -32700"], ["an oversized object", padded, "413 -32600"],
      ["oversized text", JSON.stringify(padded), "413 -32600"], ["oversized bytes", Buffer.from(JSON.stringify(padded)), "413 -32600"],
      ["nothing, after another reader consumed the stream", undefined, "400 -32700"],
    ];
    for (var row of rows) {
      var got = await outcome(row[1]);
      check("body: " + row[0] + " already on the request is " + row[2], got === row[2], got);
    }
  });
}

// A body parser in front reads the body first. The limit still counts the bytes
// that were sent, not the size of the parsed value.
async function testLimitBehindBodyParser() {
  var parser = b.middleware.bodyParser({ json: true });
  var served = server({ limits: { requestBytes: 2048 } }).middleware({ public: true });
  var guard = b.mcp.serverGuard({ requireBearer: false, maxBodyBytes: 2048 });
  function guarded(req, res) { guard(req, res, function () { res.statusCode = 200; res.end("{}"); }); }
  var targets = [["server", served], ["serverGuard", guarded]];
  for (var target of targets) {
    await listen(function (req, res) {
      parser(req, res, function () { target[1](req, res); });
    }, async function (c) {
      var hello = body("server/discover");
      var small = JSON.stringify(hello);
      var padded = small + " ".repeat(4000);
      for (var framing of [{}, { "transfer-encoding": "chunked" }]) {
        var label = target[0] + (framing["transfer-encoding"] ? ", chunked" : ", with a length");
        var under = await c.send("POST", headersFor(hello, framing), small);
        check("limit behind a body parser: a small body passes (" + label + ")", under.status === 200, under.status);
        var over = await c.send("POST", headersFor(hello, framing), padded);
        check("limit behind a body parser: whitespace counts (" + label + ")", over.status >= 400, over.status);
      }
    });
  }
}

// Two clients can use the same request id, and the HTTP transport has no
// session to tell them apart, so a cancellation message stops neither call.
async function testCancelMessageOverHttp() {
  await listen(server().middleware({ public: true }), async function (c) {
    var started = state.started;
    var aborted = state.aborted;
    var bare = { "mcp-method": null, "mcp-name": null, "mcp-protocol-version": "2025-11-25" };
    var wait = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wait", arguments: {} } };
    var victim = c.open("POST", headersFor(wait, bare), JSON.stringify(wait), function () {});
    await helpers.waitUntil(function () { return state.started === started + 1; }, { timeoutMs: 5000, label: "mcp http: legacy wait started" });
    var sent = await c.post({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }, bare);
    check("http: a cancellation message is accepted", sent.status === 202, sent.status);
    await helpers.passiveObserve(50, "mcp http: a cancellation message from another connection");
    check("http: it does not stop a call made on another connection", state.aborted === aborted);
    victim.destroy();
    await helpers.waitUntil(function () { return state.aborted === aborted + 1; }, { timeoutMs: 5000, label: "mcp http: closing the connection cancels" });
  });
}

// The order b.createApp uses: the shutdown tracker, the body parser, the route.
async function testBehindTheAppStack() {
  var orchestrator = b.appShutdown.create({ phases: [] });
  orchestrator.addPhase({ name: "drain-in-flight", run: orchestrator.waitInFlight, timeoutMs: 1000 });
  var track = orchestrator.middleware();
  var parser = b.middleware.bodyParser({ json: true });
  var served = server().middleware({ public: true });
  await listen(function (req, res) {
    track(req, res, function () { parser(req, res, function () { served(req, res); }); });
  }, async function (c) {
    var echo = body("tools/call", { name: "echo", arguments: { s: "~" } });
    var parts = JSON.stringify(echo).split("~");
    var broken = Buffer.concat([Buffer.from(parts[0]), Buffer.from([0xC3, 0x28]), Buffer.from(parts[1])]);
    var ran = state.ran;
    var refused = await c.send("POST", headersFor(echo, { "mcp-param-text": "x" }), broken);
    check("app stack: a body that is not UTF-8 is refused before the handler", refused.status === 400 && state.ran === ran &&
      refused.json.code === "body-parser/json-malformed", refused.raw);

    var started = state.started;
    var aborted = state.aborted;
    var wait = body("tools/call", { name: "wait", arguments: {} });
    var client = c.open("POST", headersFor(wait), JSON.stringify(wait), function () {});
    await helpers.waitUntil(function () { return state.started === started + 1; }, { timeoutMs: 5000, label: "mcp http: handler started" });
    check("app stack: a running call is counted", orchestrator.inFlight() === 1, orchestrator.inFlight());
    client.destroy();
    await helpers.waitUntil(function () { return state.aborted === aborted + 1; }, { timeoutMs: 5000, label: "mcp http: handler aborted" });
    await helpers.waitUntil(function () { return orchestrator.inFlight() === 0; },
      { timeoutMs: 5000, label: "mcp http: a disconnected call is no longer counted" });
    var result = await orchestrator.shutdown();
    check("app stack: shutdown drains after a client disconnects", result.ok === true, JSON.stringify(result));
  });
  orchestrator._resetForTest();
}

// A client that stops reading keeps nothing on the server for longer than the
// stall limit: not a subscription, and not the bytes buffered for it.
async function testStalledReader() {
  var closed = 0;
  var opened = 0;
  var flood = "x".repeat(1000);
  var s = server({ limits: { stallTimeoutMs: 300, subscriptions: 1, handlerTimeoutMs: 20000 },
    tools: tools().concat([{ name: "flood", description: "Progress.", annotations: { readOnlyHint: true },
      inputSchema: { type: "object", properties: { count: { type: "integer" } } },
      handler: function (args, ctx) {
        for (var i = 1; i <= args.count && ctx.reportProgress(i, args.count, flood); i += 1) { /* writes until refused */ }
        return text("done");
      } }]) });
  var mw = s.middleware({ public: true });
  await listen(function (req, res) {
    opened += 1;
    res.on("close", function () { closed += 1; });
    mw(req, res);
  }, async function (c) {
    function stall(message) {
      return new Promise(function (resolve) {
        c.open("POST", headersFor(message), JSON.stringify(message), function (res) { res.pause(); resolve(res); });
      });
    }
    async function gone(label, count) {
      try { await helpers.waitUntil(function () { return closed === count; }, { timeoutMs: 5000, label: label }); }
      catch (_e) { return false; }
      return true;
    }
    await stall(body("subscriptions/listen", { notifications: { resourceSubscriptions: ["docs://a"] } }));
    await helpers.waitUntil(function () {
      for (var i = 0; i < 500; i += 1) if (s.notifyResourceUpdated("docs://a") === 0) return true;
      return false;
    }, { timeoutMs: 20000, label: "mcp http: a subscriber that stopped reading is dropped" });
    check("stall: the dropped subscriber's connection is closed", await gone("subscriber closed", 1), closed + "/" + opened);
    await stall(body("tools/call", { name: "flood", arguments: { count: 3500 } }, { progressToken: 1 }));
    check("stall: a finished stream nobody reads is closed", await gone("finished stream closed", 2), closed + "/" + opened);
    await stall(body("tools/call", { name: "flood", arguments: { count: 40000 } }, { progressToken: 1 }));
    check("stall: a stream over the backlog limit is closed", await gone("backlog closed", 3), closed + "/" + opened);
    var steady = events((await c.post(body("tools/call", { name: "flood", arguments: { count: 3000 } }, { progressToken: 1 }))).raw);
    check("stall: a client that reads receives everything", steady.length === 3001 && steady[3000].result.content[0].text === "done",
      String(steady.length));
  });
}

async function run() {
  await testReboundNames();
  await testSubscriptionWithADistantExpiry();
  await testLongIdentifiers();
  await testScopeDenial();
  await testVerifierFailuresAndExpiry();
  await testHeaderArgumentTypes();
  await testIntegerHeaders();
  await testParsedBodies();
  await testLimitBehindBodyParser();
  await testCancelMessageOverHttp();
  await testBehindTheAppStack();
  await testStalledReader();
  testMount();
  await testPublic();
  await testIdleSubscription();
  await testLegacyHttp();
  await testBearer();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () {
    console.log("OK — mcp-server-http " + helpers.getChecks() + " checks passed");
  }).catch(function (e) {
    console.error(helpers.formatErr(e));
    process.exit(1);
  });
}
