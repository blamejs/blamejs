// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// Checks the exit status of server.js after a termination signal, and the
// site URL it passes on. Each case
// runs server.js in a child process whose lib/build-app is replaced by one
// that answers shutdown() with a fixed result. test/e2e.js calls check().

var childProcess = require("node:child_process");
var path = require("node:path");
var mcpRoute = require("../routes/mcp");

var WIKI_ROOT = path.join(__dirname, "..");

function _child(shutdownBody) {
  var buildAppPath = path.join(WIKI_ROOT, "lib", "build-app.js");
  var serverPath   = path.join(WIKI_ROOT, "server.js");
  return [
    "var id = " + JSON.stringify(buildAppPath) + ";",
    "require.cache[id] = { id: id, filename: id, loaded: true, exports: { buildApp: async function (options) {",
    "  setTimeout(function () { process.emit('SIGTERM'); }, 50);",
    "  return {",
    "    scheduler: { start: function () {}, stop: async function () {} },",
    "    app: { listen: async function () { return { port: 1 }; },",
    "           shutdown: async function () { " + shutdownBody + " } },",
    "  };",
    "} } };",
    "setInterval(function () {}, 1000);",
    "require(" + JSON.stringify(serverPath) + ");",
  ].join("\n");
}

function _exitCode(shutdownBody, env) {
  return new Promise(function (resolve) {
    childProcess.execFile(process.execPath, ["-e", _child(shutdownBody)],
      { cwd: WIKI_ROOT, timeout: 60000,
        env: Object.assign({}, process.env, { WIKI_ADMIN_PASSWORD: "test-only-password" }, env || {}) },
      function (err) { resolve(err ? err.code : 0); });
  });
}

async function check(assert) {
  var codes = await Promise.all([
    _exitCode("return { ok: true };"),
    _exitCode("return { ok: false, phases: [{ name: 'db', ok: false }] };"),
    _exitCode("throw new Error('shutdown failed');"),
  ]);
  assert("server.js exits 0 after a complete shutdown", codes[0] === 0, String(codes[0]));
  assert("server.js exits 1 when a shutdown phase fails", codes[1] === 1, String(codes[1]));
  assert("server.js exits 1 when shutdown rejects", codes[2] === 1, String(codes[2]));

  // The stub reports whether server.js passed the expected siteUrl to buildApp.
  var addresses = [["", null], ["https://wiki.example.com/", "https://wiki.example.com"], ["/", "/"], ["//", "//"]];
  var passed = await Promise.all(addresses.map(function (row) {
    return _exitCode("return { ok: options.siteUrl === " + JSON.stringify(row[1]) + ", phases: [] };", { WIKI_SITE_URL: row[0] });
  }));
  addresses.forEach(function (row, i) {
    assert("WIKI_SITE_URL=" + JSON.stringify(row[0]) + " reaches the app as " + JSON.stringify(row[1]), passed[i] === 0, String(passed[i]));
  });
  ["/", "//", "wiki.example.com", "ftp://wiki.example.com"].forEach(function (siteOrigin) {
    var refused = false;
    try { mcpRoute.create({ siteOrigin: siteOrigin }); }
    catch (_e) { refused = true; }
    assert("the MCP endpoint refuses to start with the site URL " + JSON.stringify(siteOrigin), refused);
  });
}

module.exports = { check: check };
