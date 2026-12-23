// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * A client that sends a request body over the limit reads the refusal. Every
 * handler that reads a body is driven over a real socket, with a declared
 * length and with chunked framing, and has to deliver its status: a reset
 * connection fails the test.
 */

var http = require("node:http");
var { Readable } = require("node:stream");

var helpers = require("../helpers");
var safeBuffer = require("../../lib/safe-buffer");
var b = helpers.b;
var check = helpers.check;

var LIMIT = 1024;
var MIB = b.constants.BYTES.mib(1);

function _start(handler) {
  var server = http.createServer(function (req, res) {
    handler(req, res, function (err) {
      res.statusCode = err ? 500 : 200;
      res.end("next");
    });
  });
  return b.testing.listenOnRandomPort(server).then(function (port) {
    return { server: server, port: port };
  });
}

async function _stop(running) {
  running.server.closeAllConnections();
  await new Promise(function (resolve) { running.server.close(resolve); });
}

function _send(port, target, payload, chunked) {
  return new Promise(function (resolve) {
    var headers = Object.assign({ "content-type": target.type || "application/json" }, target.headers);
    if (chunked) headers["transfer-encoding"] = "chunked";
    else headers["content-length"] = payload.length;
    var req = http.request({
      host: "127.0.0.1", port: port, method: target.method || "POST", path: target.path || "/", headers: headers, agent: false,
    }, function (res) {
      res.resume();
      res.on("end", function () { resolve(String(res.statusCode)); });
      res.on("error", function (e) { resolve(e.code); });
    });
    req.on("error", function (e) { resolve(e.code); });
    req.end(payload);
  });
}

function _targets() {
  var mcpHeaders = { accept: "application/json, text/event-stream" };
  var jmap = b.mail.server.jmap.create({
    mailStore: { appendMessage: function () {}, uploadBlob: async function () { return { blobId: "x" }; } },
    accountsFor: async function () { return { accounts: { A1: { name: "x" } } }; },
    methods: {}, maxBlobBytes: LIMIT,
  });
  var unused = async function () { return []; };
  var dav = b.mail.dav.create({ maxRequestBodyBytes: LIMIT, storage: {
    calendar: { listCollections: unused, listComponents: unused, getComponent: unused, putComponent: unused, deleteComponent: unused },
    addressbook: { listCollections: unused, listComponents: unused, getComponent: unused, putComponent: unused, deleteComponent: unused },
  } });
  function asAlice(handler, prefix) {
    return function (req, res) {
      req.user = { principalId: "alice" };
      req.url = req.url.slice(prefix.length);
      handler(req, res);
    };
  }
  var users = {};
  ["create", "read", "update", "patch", "remove", "list"].forEach(function (name) { users[name] = async function () { return {}; }; });
  return [
    { name: "bodyParser json", handler: b.middleware.bodyParser({ json: { limit: LIMIT } }) },
    { name: "bodyParser multipart", type: "multipart/form-data; boundary=X", prefix: "--X\r\n" +
      "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n",
    handler: b.middleware.bodyParser({ multipart: { totalSize: LIMIT, fileSize: LIMIT } }) },
    { name: "bodyParser unsupported type", type: "application/x-unknown", status: "415",
      handler: b.middleware.bodyParser({ json: { limit: LIMIT } }) },
    { name: "cspReport", type: "application/csp-report", handler: b.middleware.cspReport({ maxBytes: LIMIT }) },
    { name: "scimServer bulk", path: "/scim/v2/Bulk", type: "application/scim+json",
      handler: b.middleware.scimServer({ basePath: "/scim/v2", users: users, bulk: { maxPayloadSize: LIMIT, maxOperations: 10 } }) },
    { name: "scimServer create", path: "/scim/v2/Users", type: "application/scim+json", over: MIB + LIMIT,
      handler: b.middleware.scimServer({ basePath: "/scim/v2", users: users }) },
    { name: "tusUpload create", path: "/files", type: "application/offset+octet-stream",
      headers: { "tus-resumable": "1.0.0", "upload-length": "100" },
      handler: b.middleware.tusUpload({ mountPath: "/files", store: b.middleware.tusUpload.memoryStore({}), maxChunkSize: LIMIT, audit: false }) },
    { name: "CalDAV", method: "PROPFIND", path: "/caldav/alice/", type: "application/xml",
      handler: asAlice(dav.caldavHandler, "/caldav") },
    { name: "CardDAV", method: "PROPFIND", path: "/carddav/alice/", type: "application/xml",
      handler: asAlice(dav.carddavHandler, "/carddav") },
    { name: "a2a tasks", over: MIB + LIMIT, handler: b.a2a.middleware.tasks({ handler: async function () { return {}; } }) },
    { name: "mcp.server", headers: mcpHeaders,
      handler: b.mcp.server.create({ name: "t", version: "1", audit: false, limits: { requestBytes: LIMIT }, tools: [] }).middleware({ public: true }) },
    { name: "mcp.serverGuard", handler: b.mcp.serverGuard({ requireBearer: false, maxBodyBytes: LIMIT, audit: false }) },
    { name: "graphqlFederation.guardSdl", over: MIB + LIMIT,
      handler: b.graphqlFederation.guardSdl({ routerToken: "a".repeat(64) }) },
    { name: "jmap upload", path: "/jmap/upload/A1", type: "text/plain",
      handler: function (req, res) { req.user = { id: "u1" }; jmap.uploadHandler(req, res); } },
    { name: "tlsRpt ingest", type: "application/tlsrpt+json",
      handler: b.mail.deploy.tlsRptIngestHttp({ maxCompressedBytes: LIMIT, audit: false }) },
  ];
}

async function testRefusalReachesTheClient() {
  for (var target of _targets()) {
    var running = await _start(target.handler);
    try {
      for (var size of [target.over || LIMIT * 5, 8 * MIB]) {
        var payload = Buffer.from((target.prefix || "") + "x".repeat(size));
        for (var chunked of [false, true]) {
          var got = await _send(running.port, target, payload, chunked);
          var wanted = target.status || "413";
          check("oversized body: " + target.name + ", " + size + " bytes, " + (chunked ? "chunked" : "declared") + ", is answered with " + wanted,
            got === wanted, got);
        }
      }
    } finally { await _stop(running); }
  }
}

// A client that never finishes the body is answered, and then disconnected.
async function _sendUnfinished(target) {
  var running = await _start(target.handler);
  try {
    var seen = { status: null, closed: false };
    var req = http.request({ host: "127.0.0.1", port: running.port, method: target.method || "POST", path: target.path || "/",
      agent: false, headers: Object.assign({ "content-type": target.type || "application/json", "transfer-encoding": "chunked" },
        target.headers) }, function (res) {
      seen.status = String(res.statusCode);
      res.resume();
      res.on("error", function () { /* the server ends the connection */ });
    });
    req.on("error", function (e) { if (seen.status === null) seen.status = e.code; });
    req.on("close", function () { seen.closed = true; });
    req.write((target.prefix || "") + "x".repeat(target.over || LIMIT * 5));
    await helpers.waitUntil(function () { return seen.status !== null; },
      { timeoutMs: 20000, label: "oversized body: an unfinished request to " + target.name + " is answered" });
    await helpers.waitUntil(function () { return seen.closed; },
      { timeoutMs: 20000, label: "oversized body: an unfinished request to " + target.name + " is disconnected" });
    return seen.status;
  } finally { await _stop(running); }
}

async function testUnfinishedBodyIsBounded() {
  var targets = _targets();
  var statuses = await Promise.all(targets.map(_sendUnfinished));
  targets.forEach(function (target, i) {
    check("oversized body: " + target.name + " answers and then disconnects a request that never ends",
      statuses[i] === (target.status || "413"), statuses[i]);
  });
}

// Two callers that drain one request share a single wait and a single cutoff.
async function testOneDrainPerRequest() {
  var req = new Readable({ read: function () {} });
  var first = safeBuffer._discardRequest(req);
  check("discardRequest: a second call returns the drain already running", safeBuffer._discardRequest(req) === first);
  req.push(null);
  await first;
}

async function run() {
  await testRefusalReachesTheClient();
  await testUnfinishedBodyIsBounded();
  await testOneDrainPerRequest();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () {
    console.log("OK — oversized-body-reply " + helpers.getChecks() + " checks passed");
  }).catch(function (e) {
    console.error(helpers.formatErr(e));
    process.exit(1);
  });
}
