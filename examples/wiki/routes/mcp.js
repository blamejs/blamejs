// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// POST /api/mcp: the framework's documentation as a public, read-only MCP
// server. It serves the same catalog as `blamejs mcp serve`.
//
// The endpoint takes no credentials and sets no session. MCP clients do not
// send browser headers, so build-app skips the bot guard for this one path.
// The site-wide rate limit applies to it like to any other path, before the
// request body is read. The route then applies a lower limit per client
// address, because a search costs more than a cached page.
//
// `siteOrigin` is the public origin of the site. When it is set, a request
// that carries any other Origin header gets 403.

var b = require("@blamejs/core");

var PATH = "/api/mcp";
var EXACT_PATH = /^\/api\/mcp$/;
var METHODS = ["get", "post", "put", "patch", "delete"];

function create(opts) {
  var server = b.mcp.server.create(Object.assign({
    name:     "blamejs",
    version:  b.version,
    audit:    false,
    cache:    { ttlMs: b.constants.TIME.hours(1), scope: "public" },
    limits:   { requestBytes: b.constants.BYTES.kib(64) },
    sanitize: { posture: "audit-only" },
  }, b.mcp.docs.catalog()));
  var limit = b.middleware.rateLimit({
    backend:         "memory",
    burst:           50,
    refillPerSecond: 1,
    ipKeyMode:       "prefix64",
    trustedProxies:  opts.trustedProxies,
  });
  var http = { public: true, trustedProxies: opts.trustedProxies };
  if (opts.siteOrigin) http.siteOrigin = opts.siteOrigin;
  var serve = server.middleware(http);
  return {
    register: function (router) {
      METHODS.forEach(function (method) { router[method](PATH, limit, serve); });
    },
    close: server.close,
  };
}

function isMcpRequest(req) {
  return EXACT_PATH.test(String(req.url || "").split("?")[0]);
}

module.exports = {
  create:       create,
  EXACT_PATH:   EXACT_PATH,
  isMcpRequest: isMcpRequest,
};
