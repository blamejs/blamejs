// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// Checks of POST /api/mcp against a running wiki. test/e2e.js calls check()
// with its own port, request helper, public site URL and assert. The wiki must
// trust the loopback address as a proxy, because the checks name their client
// addresses in X-Forwarded-For.

var http = require("node:http");

// The site-wide burst per client in lib/build-app.js, and more than that.
var SITE_BURST = 240;
var FLOOD_REQUESTS = 400;

var VERSION = "2026-07-28";
var META = {
  "io.modelcontextprotocol/protocolVersion":    VERSION,
  "io.modelcontextprotocol/clientCapabilities": {},
};

function _json(text) {
  try { return JSON.parse(text); }
  catch (_e) { return {}; }
}

async function check(ctx) {
  var assert = ctx.assert;
  var nextId = 0;

  function send(method, path, headers, body) {
    return ctx.request({ method: method, host: "127.0.0.1", port: ctx.port, path: path, headers: headers }, body);
  }

  function clientHeaders(extra) {
    return Object.assign({
      "user-agent": "curl/8.10.1", "content-type": "application/json",
      accept: "application/json, text/event-stream",
    }, extra || {});
  }

  async function call(method, params, extra) {
    nextId += 1;
    params = Object.assign({ _meta: META }, params || {});
    var headers = clientHeaders({ "mcp-protocol-version": VERSION, "mcp-method": method });
    if (params.name || params.uri) headers["mcp-name"] = params.name || params.uri;
    var res = await send("POST", "/api/mcp", Object.assign(headers, extra || {}),
      JSON.stringify({ jsonrpc: "2.0", id: nextId, method: method, params: params }));
    return { statusCode: res.statusCode, headers: res.headers, body: res.body, json: _json(res.body) };
  }

  var discover = await call("server/discover");
  assert("POST /api/mcp server/discover → 200 for a client without browser headers", discover.statusCode === 200);
  assert("server/discover offers " + VERSION, !!discover.json.result &&
    discover.json.result.supportedVersions.indexOf(VERSION) !== -1);

  var list = await call("tools/list");
  assert("tools/list returns the six documentation tools, all read-only", !!list.json.result &&
    list.json.result.tools.length === 6 &&
    list.json.result.tools.every(function (t) { return t.annotations.readOnlyHint === true; }));

  var search = await call("tools/call", { name: "search_docs", arguments: { query: "hash a password" } });
  assert("search_docs finds b.auth.password.hash", !!search.json.result &&
    search.json.result.structuredContent.results.some(function (r) { return r.name === "b.auth.password.hash"; }));
  var primitive = await call("tools/call", { name: "get_primitive", arguments: { name: "b.csv.parse" } },
    { "accept-encoding": "br, gzip" });
  assert("get_primitive returns the signature, uncompressed", !!primitive.json.result &&
    primitive.headers["content-encoding"] === undefined &&
    primitive.json.result.structuredContent.signature.indexOf("b.csv.parse(") === 0);
  var concept = await call("resources/read", { uri: "blamejs://concept/mcp" });
  assert("the MCP concept page is readable as a resource", !!concept.json.result &&
    /serveStdio/.test(concept.json.result.contents[0].text));

  var hello = await send("POST", "/api/mcp", clientHeaders(), JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "e2e", version: "1" } },
  }));
  assert("initialize from a 2025-11-25 client → 200 with that version", hello.statusCode === 200 &&
    (_json(hello.body).result || {}).protocolVersion === "2025-11-25");

  var foreign = await call("server/discover", {}, { origin: "https://evil.example" });
  assert("a foreign Origin → 403", foreign.statusCode === 403);
  var publicHost = new URL(ctx.siteUrl).host;
  var own = await call("server/discover", {}, {
    host: publicHost, origin: ctx.siteUrl, "x-forwarded-proto": "https",
  });
  assert("this site's own https Origin through a TLS proxy → 200", own.statusCode === 200);
  var rewritten = await call("server/discover", {}, { host: "upstream.internal:3000", origin: ctx.siteUrl });
  assert("this site's own Origin through a proxy that rewrites Host → 200", rewritten.statusCode === 200);
  var paddedBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: META } }) +
    " ".repeat(70 * 1024);
  var oversized = await send("POST", "/api/mcp",
    clientHeaders({ "mcp-protocol-version": VERSION, "mcp-method": "server/discover" }), paddedBody);
  assert("a request over 64 KiB on the wire → 413", oversized.statusCode === 413);
  var rebound = await call("server/discover", {}, { host: "evil.example", origin: "http://evil.example" });
  assert("a rebound Host with the matching Origin → 403", rebound.statusCode === 403 &&
    /Origin not allowed/.test(rebound.body));
  var reboundTls = await call("server/discover", {}, {
    host: "evil.example", origin: "https://evil.example", "x-forwarded-proto": "https",
  });
  assert("a rebound Host through the TLS proxy → 403", reboundTls.statusCode === 403 &&
    /Origin not allowed/.test(reboundTls.body));

  var get = await send("GET", "/api/mcp", clientHeaders());
  assert("GET /api/mcp → 405 with Allow: POST", get.statusCode === 405 && get.headers.allow === "POST");
  var del = await send("DELETE", "/api/mcp", clientHeaders());
  assert("DELETE /api/mcp → 405", del.statusCode === 405);

  var blocked = await send("GET", "/welcome", { "user-agent": "curl/8.10.1" });
  assert("the bot guard still refuses curl on a page", blocked.statusCode === 403);
  var sibling = await send("GET", "/api/mcp-other", { "user-agent": "curl/8.10.1" });
  assert("the bot guard still refuses curl on a path that only starts with /api/mcp", sibling.statusCode === 403);
  var forged = await send("POST", "/login", Object.assign({}, ctx.browserHeaders, {
    "content-type": "application/x-www-form-urlencoded", cookie: "wiki_csrf=" + "ab".repeat(32),
  }), "email=a&password=b");
  assert("a form POST without a CSRF token is still refused", forged.statusCode === 403);

  var burst = [];
  for (var i = 0; i < 120; i += 1) burst.push(call("server/discover", {}, { "x-forwarded-for": "203.0.113.9" }));
  var codes = (await Promise.all(burst)).map(function (r) { return r.statusCode; });
  assert("one client's burst is limited with 429", codes.indexOf(200) !== -1 && codes.indexOf(429) !== -1);
  var other = await call("server/discover", {}, { "x-forwarded-for": "203.0.113.10" });
  assert("another client is not limited by it", other.statusCode === 200);

  async function flood(method, address, body) {
    var sent = [];
    for (var n = 0; n < FLOOD_REQUESTS; n += 1) {
      sent.push(send(method, "/api/mcp", clientHeaders({ "x-forwarded-for": address }), body));
    }
    return (await Promise.all(sent)).map(function (r) { return r.statusCode; });
  }
  var floods = [["HEAD"], ["OPTIONS"], ["PROPFIND"], ["POST", "{nope"]];
  for (var f = 0; f < floods.length; f += 1) {
    var name = floods[f].length === 1 ? floods[f][0] : "malformed " + floods[f][0];
    var statuses = await flood(floods[f][0], "203.0.113." + (20 + f), floods[f][1]);
    var limited = statuses.filter(function (s) { return s === 429; }).length;
    assert("a " + name + " flood of /api/mcp is limited with 429 (" + limited + " of " + statuses.length + ")",
      limited > 0 && limited < statuses.length);
  }
  var bystander = await send("GET", "/welcome", Object.assign({}, ctx.browserHeaders, { "x-forwarded-for": "203.0.113.40" }));
  assert("another visitor behind the same proxy can still read a page", bystander.statusCode === 200);
  // A client with a full allowance could read SITE_BURST pages. The flood used
  // it up, so some are refused even after a part of it has come back.
  var pages = [];
  for (var p = 0; p < SITE_BURST; p += 1) {
    pages.push(send("GET", "/welcome", Object.assign({}, ctx.browserHeaders, { "x-forwarded-for": "203.0.113.23" })));
  }
  var refused = (await Promise.all(pages)).filter(function (r) { return r.statusCode === 429; }).length;
  assert("the site-wide limit counts the requests of one client to /api/mcp (" + refused + " of " + SITE_BURST + ")", refused > 0);

  var docs = await send("GET", "/mcp", ctx.browserHeaders);
  assert("GET /mcp is still the b.mcp reference page", docs.statusCode === 200 &&
    /<h1[^>]*>[^<]*Model Context Protocol/.test(docs.body));
  var page = await send("GET", "/concepts-mcp", ctx.browserHeaders);
  assert("GET /concepts-mcp shows the client configuration", page.statusCode === 200 &&
    /mcpServers/.test(page.body) && /\/api\/mcp/.test(page.body));
  var home = await send("GET", "/", ctx.browserHeaders);
  assert("the home page has the MCP section and links the concept page",
    /id="mcp"/.test(home.body) && /href="\/concepts-mcp"/.test(home.body));
}

// Opens a subscription and resolves once the server has acknowledged it.
// `ended` resolves with the whole stream when the server closes it.
function openSubscription(port) {
  return new Promise(function (resolve, reject) {
    var agent = new http.Agent({ keepAlive: true });
    var req = http.request({
      method: "POST", host: "127.0.0.1", port: port, path: "/api/mcp", agent: agent,
      headers: {
        "content-type": "application/json", accept: "application/json, text/event-stream",
        "mcp-protocol-version": VERSION, "mcp-method": "subscriptions/listen",
      },
    }, function (res) {
      var text = "";
      var ended = new Promise(function (done) {
        res.on("close", function () { agent.destroy(); done(text); });
      });
      res.on("error", function () {});
      res.on("data", function (chunk) {
        text += chunk.toString("utf8");
        if (text.indexOf("notifications/subscriptions/acknowledged") !== -1) {
          resolve({ statusCode: res.statusCode, ended: ended });
        }
      });
      ended.then(function () { reject(new Error("the subscription ended before it was acknowledged: " + text)); });
    });
    req.on("error", reject);
    req.end(JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "subscriptions/listen",
      params: { _meta: META, notifications: { toolsListChanged: true } },
    }));
  });
}

module.exports = { check: check, openSubscription: openSubscription };
