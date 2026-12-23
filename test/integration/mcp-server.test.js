// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * MCP end to end. One part spawns `bin/blamejs.js mcp serve` the way an MCP
 * client does and reads its stdout, in an empty directory whose contents are
 * checked afterwards. The other serves `b.mcp.server` over real HTTP behind a
 * bearer token, next to the RFC 9728 document its challenge points at.
 *
 * It uses no docker service:
 *   node scripts/test-integration.js --no-docker mcp-server
 */

var childProcess = require("node:child_process");
var fs      = require("node:fs");
var http    = require("node:http");
var os      = require("node:os");
var path    = require("node:path");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var BIN     = path.join(__dirname, "..", "..", "bin", "blamejs.js");
var VERSION = "2026-07-28";
var META = {
  "io.modelcontextprotocol/protocolVersion":    VERSION,
  "io.modelcontextprotocol/clientCapabilities": {},
};

function modern(id, method, params) {
  return { jsonrpc: "2.0", id: id, method: method, params: Object.assign({ _meta: META }, params || {}) };
}

function spawnServer(cwd) {
  var child = childProcess.spawn(process.execPath, [BIN, "mcp", "serve"], { cwd: cwd, stdio: ["pipe", "pipe", "pipe"] });
  var state = { child: child, stdout: "", stderr: "" };
  child.stdout.on("data", function (d) { state.stdout += d.toString("utf8"); });
  child.stderr.on("data", function (d) { state.stderr += d.toString("utf8"); });
  state.exited = new Promise(function (resolve, reject) {
    child.on("error", reject);
    child.on("close", function (code) { resolve(code); });
  });
  state.send = function (message) { child.stdin.write(JSON.stringify(message) + "\n"); };
  state.messages = function () {
    return state.stdout.split("\n").slice(0, -1).map(function (line) { return JSON.parse(line); });
  };
  state.reply = async function (id) {
    await helpers.waitUntil(function () {
      return state.messages().some(function (m) { return m.id === id; });
    }, { timeoutMs: 30000, label: "mcp serve: reply " + id });
    return state.messages().find(function (m) { return m.id === id; });
  };
  return state;
}

async function testCommand() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-mcp-"));
  try {
    var s = spawnServer(dir);
    s.send({ jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } } });
    var hello = await s.reply(1);
    check("mcp serve: initialize answers the requested version",
      hello.result.protocolVersion === "2025-11-25" && hello.result.serverInfo.version === b.version);
    s.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    s.send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    check("mcp serve: a 2025-11-25 session lists the tools", (await s.reply(2)).result.tools.length === 6);
    s.send(modern(3, "server/discover"));
    check("mcp serve: server/discover offers 2026-07-28", (await s.reply(3)).result.supportedVersions[0] === VERSION);
    s.send(modern(4, "tools/call", { name: "search_docs", arguments: { query: "hash a password" } }));
    var found = (await s.reply(4)).result;
    check("mcp serve: a search finds the primitive", found.resultType === "complete" &&
      found.structuredContent.results.some(function (r) { return r.name === "b.auth.password.hash"; }));
    s.send(modern(5, "tools/call", { name: "lookup_api", arguments: { path: "b", depth: 3 } }));
    s.send(modern(6, "resources/read", { uri: "blamejs://primitive/b.csv.parse" }));
    s.child.stdin.end();
    var code = await s.exited;
    var ids = s.messages().map(function (m) { return m.id; });
    check("mcp serve: requests sent before end of input are answered in full before exit",
      code === 0 && ids.indexOf(5) !== -1 && ids.indexOf(6) !== -1 && s.stdout.endsWith("\n"));
    check("mcp serve: stdout holds only JSON-RPC messages", s.messages().length === 6 &&
      s.messages().every(function (m) { return m.jsonrpc === "2.0"; }));
    check("mcp serve: stderr is empty", s.stderr === "", s.stderr);
    check("mcp serve: the working directory is left empty", fs.readdirSync(dir).length === 0, fs.readdirSync(dir).join());
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function request(port, method, target, headers, body) {
  return new Promise(function (resolve, reject) {
    var req = http.request({ host: "127.0.0.1", port: port, method: method, path: target, headers: headers }, function (res) {
      var chunks = [];
      res.on("data", function (c) { chunks.push(c); });
      res.on("end", function () {
        var text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, headers: res.headers, text: text, json: text ? JSON.parse(text) : null });
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function testBearerOverHttp() {
  var port = 0;
  var serve;
  var metadata;
  var listener = http.createServer(function (req, res) {
    if (req.url === "/mcp") { serve(req, res); return; }
    metadata(req, res, function () { res.statusCode = 404; res.end("{}"); });
  });
  await new Promise(function (resolve) { listener.listen(0, "127.0.0.1", resolve); });
  port = listener.address().port;
  var origin = "http://127.0.0.1:" + port;
  metadata = b.middleware.protectedResourceMetadata({
    resource: origin + "/mcp", authorizationServers: ["https://issuer.example"], scopesSupported: ["docs:read"],
  });
  var server = b.mcp.server.create(Object.assign({
    name: "docs", version: "1", audit: false, sanitize: { posture: "audit-only" },
  }, b.mcp.docs.catalog()));
  serve = server.middleware({
    resourceMetadataUrl: origin + "/.well-known/oauth-protected-resource",
    trustedProxies: ["10.0.0.0/8"],
    verifyBearer: function (token) {
      if (token === "broken") return Promise.reject(undefined);
      return Promise.resolve(token === "good" ? { sub: "u1" } : null);
    },
  });
  function post(message, token, extra) {
    var headers = Object.assign({
      "content-type": "application/json", accept: "application/json, text/event-stream",
      "mcp-protocol-version": VERSION, "mcp-method": message.method,
    }, extra || {});
    if (message.params.name) headers["mcp-name"] = message.params.name;
    if (token) headers.authorization = "Bearer " + token;
    return request(port, "POST", "/mcp", headers, JSON.stringify(message));
  }
  try {
    var call = modern(1, "tools/call", { name: "get_primitive", arguments: { name: "b.csv.parse" } });
    var refused = await post(call);
    var pointer = /resource_metadata="([^"]+)"/.exec(refused.headers["www-authenticate"] || "");
    check("mcp http: a call without a token is 401 and points at the metadata document", refused.status === 401 && !!pointer);
    var document = await request(port, "GET", new URL(pointer[1]).pathname, {});
    check("mcp http: the metadata document names this resource and its authorization server",
      document.status === 200 && document.json.resource === origin + "/mcp" &&
      document.json.authorization_servers[0] === "https://issuer.example");
    check("mcp http: a rejected token is 401", (await post(call, "bad")).status === 401);
    check("mcp http: a verifier that fails with no reason is 401", (await post(call, "broken")).status === 401);
    check("mcp http: a page on a rebound name is 403",
      (await post(call, "good", { host: "evil.example", origin: "http://evil.example" })).status === 403);
    check("mcp http: a page on the server's own loopback origin is served",
      (await post(call, "good", { origin: origin })).status === 200);
    var undeclared = await post(modern(2, "tools/call",
      { name: "get_primitive", arguments: { name: "b.csv.parse", toString: 1 } }), "good");
    check("mcp http: an argument the closed schema does not declare is refused",
      undeclared.json.result.isError === true, undeclared.text.slice(0, 200));
    var served = await post(call, "good");
    check("mcp http: an accepted token is served", served.status === 200 &&
      served.json.result.structuredContent.name === "b.csv.parse");
  } finally {
    await server.close();
    listener.closeAllConnections();
    await new Promise(function (resolve) { listener.close(resolve); });
  }
}

async function run() {
  await testCommand();
  await testBearerOverHttp();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); process.exit(0); },
    function (e) { console.error("FAIL:", e.stack || e); process.exit(1); }
  );
}
