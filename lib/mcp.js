// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module b.mcp
 * @featured true
 * @nav    AI
 * @title  Model Context Protocol
 *
 * @intro
 *   Model Context Protocol server and guards: a protocol server over
 *   Streamable HTTP and stdio, input validation, OAuth integration per
 *   RFC 9728, scope enforcement, audit emission.
 *
 *   `b.mcp.server.create` builds a server from tool, resource and prompt
 *   definitions. It speaks MCP 2026-07-28 and the initialize-based
 *   revisions 2025-11-25 and 2025-06-18. The other primitives in this
 *   namespace guard an MCP handler you wrote yourself.
 *
 *   `serverGuard` is the front door for an HTTP endpoint that already
 *   speaks MCP. Every default refuses; operators opt into
 *   capabilities (dynamic client registration, specific tools, specific
 *   resources) deliberately. The 2025-2026 CVE class — auth-bypass on
 *   unauthenticated tool / resource invocations (CVE-2026-33032 class)
 *   plus OAuth redirect_uri abuse (CVE-2025-6514 class) plus the
 *   confused-deputy pattern when static client IDs combine with
 *   dynamic registration — is what the guard's defaults exist to
 *   close.
 *
 *   Wire format is JSON-RPC 2.0; `parseRequest` is the envelope
 *   validator (jsonrpc version, method shape, id type, params type)
 *   and `refuse` is the matching error responder so handlers stay
 *   in the same shape the guard rejects with. OAuth redirect_uris
 *   are exact-match against an allowlist and required to be HTTPS
 *   (or localhost) per RFC 9700 §4.1.1.
 *
 * @card
 *   Model Context Protocol server over Streamable HTTP and stdio, plus guards for an MCP handler you wrote yourself: input validation, OAuth integration per RFC 9728, scope enforcement, audit emission.
 */

var nodeTypes = require("node:util").types;
var C = require("./constants");

var ENVELOPE_MAX_KEYS = 250000;
var codepointClass = require("./codepoint-class");
var jsonRpc = require("./json-rpc");
var mcpProtocol = require("./mcp-protocol");
var numericBounds = require("./numeric-bounds");
var pick = require("./pick");
var safeUrl = require("./safe-url");
var safeJson = require("./safe-json");
var safeBuffer = require("./safe-buffer");
var requestHelpers = require("./request-helpers");
var audit = require("./audit");
var validateOpts = require("./validate-opts");
var { McpError } = require("./framework-error");

var METHOD_NAME_MAX   = 256;
var JSONRPC_PARSE_ERROR     = jsonRpc.CODES.PARSE_ERROR;
var JSONRPC_INVALID_REQUEST = jsonRpc.CODES.INVALID_REQUEST;
var JSONRPC_METHOD_NOT_FOUND= jsonRpc.CODES.METHOD_NOT_FOUND;
var JSONRPC_INVALID_PARAMS  = jsonRpc.CODES.INVALID_PARAMS;
var JSONRPC_INTERNAL_ERROR  = jsonRpc.CODES.INTERNAL_ERROR;
var JSONRPC_AUTH_REQUIRED   = -32001;

/**
 * @primitive b.mcp.parseRequest
 * @signature b.mcp.parseRequest(body, opts)
 * @since     0.7.68
 * @related   b.mcp.serverGuard, b.mcp.refuse
 *
 * Validate a JSON-RPC 2.0 envelope. Accepts a raw string (parsed via
 * `b.safeJson.parse` with a 1 MiB cap) or an already-parsed object,
 * which the same 1 MiB cap bounds.
 * Throws an `McpError` with a code matching the violation
 * (`mcp/bad-json` / `mcp/bad-envelope` / `mcp/bad-version` / `mcp/bad-method` /
 * `mcp/bad-id` / `mcp/bad-params`). Returns the parsed envelope on success.
 *
 * An `id` must be a string or an integer up to 2^53 - 1 in magnitude.
 * `null` and a fraction are refused with `mcp/bad-id`. An envelope with
 * no `id` is a notification and is accepted. When the envelope is refused
 * but its `id` is readable, the thrown error carries it as `requestId`.
 *
 * @opts
 *   errorClass: Function,   // default McpError; inject for custom error classes
 *
 * @example
 *   var envelope = b.mcp.parseRequest('{"jsonrpc":"2.0","method":"tools/list","id":1}', {});
 *   envelope.method;
 *   // → "tools/list"
 */
function parseRequest(body, opts) {
  opts = opts || {};
  var errorClass = opts.errorClass || McpError;
  if (body && typeof body === "object" &&
      !nodeTypes.isUint8Array(body)) {
    try {
      body = safeJson.jsonCopyUnderCap(body,
        { maxBytes: C.BYTES.mib(1), maxKeys: ENVELOPE_MAX_KEYS });
    } catch (e) {
      if (e && e.code === "json/too-large") {
        throw errorClass.factory("mcp/bad-json",
          "mcp.parseRequest: body exceeds the " + C.BYTES.mib(1) + " byte cap");
      }
      throw errorClass.factory("mcp/bad-json",
        "mcp.parseRequest: body has no JSON form");
    }
    if (body === null || typeof body !== "object") {
      throw errorClass.factory("mcp/bad-json",
        "mcp.parseRequest: body has no JSON form");
    }
  }
  var parsed;
  try {
    parsed = typeof body === "string"
      ? safeJson.parse(body, { maxBytes: C.BYTES.mib(1), maxKeys: ENVELOPE_MAX_KEYS })
      : body;
  } catch (_e) {
    throw errorClass.factory("mcp/bad-json",
      "mcp.parseRequest: body is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw errorClass.factory("mcp/bad-envelope",
      "mcp.parseRequest: request must be a JSON-RPC object");
  }
  function refused(code, message) {
    var err = errorClass.factory(code, "mcp.parseRequest: " + message);
    if (jsonRpc.isRequestId(parsed.id)) err.requestId = parsed.id;
    return err;
  }
  if (parsed.jsonrpc !== jsonRpc.VERSION) {
    throw refused("mcp/bad-version", "jsonrpc must be \"2.0\"");
  }
  if (typeof parsed.method !== "string" || parsed.method.length === 0 ||
      parsed.method.length > METHOD_NAME_MAX) {
    throw refused("mcp/bad-method", "method must be a non-empty string under 256 bytes");
  }
  if (parsed.id !== undefined && !jsonRpc.isRequestId(parsed.id)) {
    throw refused("mcp/bad-id", "id must be a string or an integer");
  }
  if (parsed.params !== undefined && parsed.params !== null &&
      typeof parsed.params !== "object") {
    throw refused("mcp/bad-params", "params must be object or array");
  }
  return parsed;
}

/**
 * @primitive b.mcp.refuse
 * @signature b.mcp.refuse(res, code, message, id, data?)
 * @since     0.7.68
 * @related   b.mcp.parseRequest, b.mcp.serverGuard
 *
 * Write a JSON-RPC 2.0 error reply to `res`. The `code` is the
 * negative JSON-RPC error code (-32700 parse error, -32600 invalid
 * request, -32601 method not found, -32602 invalid params, -32603
 * internal error, -32001 auth required); HTTP status is mapped from
 * it (parse / invalid-request -> 400, method-not-found -> 404,
 * auth required -> 401, internal -> 500, default -> 400). `id` defaults
 * to `null` when undefined per the spec for unidentifiable requests.
 * `data`, when given, becomes `error.data`.
 *
 * @example
 *   var http = require("http");
 *   var srv  = http.createServer(function (req, res) {
 *     b.mcp.refuse(res, -32601, "method not found", 7);
 *   });
 *   srv.listen(0);
 *   // → writes { jsonrpc: "2.0", error: { code: -32601, message: "method not found" }, id: 7 }
 *   srv.close();
 */
function refuse(res, code, message, id, data) {
  var status = code === JSONRPC_METHOD_NOT_FOUND ? 404 :
               code === JSONRPC_AUTH_REQUIRED ? 401 :
               code === JSONRPC_INTERNAL_ERROR ? 500 : 400;
  _writeRefusal(res, status, code, message, id, data);
}

function _writeRefusal(res, status, code, message, id, data) {
  if (typeof res.setHeader === "function") {
    res.setHeader("Content-Type", "application/json");
  }
  res.statusCode = status;
  res.end(JSON.stringify(jsonRpc.error(id === undefined ? null : id, code, message, data)));
}

function _readBearer(req) {
  var h = req.headers && req.headers.authorization;
  if (typeof h !== "string") return null;
  if (safeBuffer.byteLengthOf(h) > C.BYTES.kib(8)) return null;
  var m = /^Bearer\s+([A-Za-z0-9._~+/=-]+)$/.exec(h.trim());
  return m ? m[1] : null;
}

var ENVELOPE_REFUSAL_CODES = Object.freeze({
  "mcp/bad-json":   JSONRPC_PARSE_ERROR,
  "mcp/bad-params": JSONRPC_INVALID_PARAMS,
});

function _envelopeRefusalCode(err) {
  var code = err && err.code;
  var mapped = Object.prototype.hasOwnProperty.call(ENVELOPE_REFUSAL_CODES, code)
    ? ENVELOPE_REFUSAL_CODES[code] : undefined;
  return mapped === undefined ? JSONRPC_INVALID_REQUEST : mapped;
}

function _exceedsBytes(body, maxBytes) {
  if (typeof body === "string") return Buffer.byteLength(body, "utf8") > maxBytes;
  if (nodeTypes.isUint8Array(body)) return body.byteLength > maxBytes;
  try { return safeJson.measureBytes(body, { limit: maxBytes }).exceeded; }
  catch (_e) { return false; }
}

function _readBodyBuffered(req, maxBytes, errorClass) {
  var tooLarge = "mcp: request body exceeds " + maxBytes + " bytes";
  if (req.body !== undefined && req.body !== null) {
    if (mcpProtocol.sentMoreThan(req, maxBytes) || _exceedsBytes(req.body, maxBytes)) {
      return Promise.reject(errorClass.factory("mcp/body-too-large", tooLarge));
    }
    return Promise.resolve(nodeTypes.isUint8Array(req.body) ? Buffer.from(req.body).toString("utf8") : req.body);
  }
  return safeBuffer.collectStream(req, {
    maxBytes: maxBytes, errorClass: errorClass, sizeCode: "mcp/body-too-large", sizeMessage: tooLarge,
  }).then(function (body) { return body.toString("utf8"); });
}

function _checkRedirectUri(uri, allowlist, errorClass) {
  if (typeof uri !== "string") {
    throw errorClass.factory("mcp/bad-redirect-uri",
      "mcp: redirect_uri must be a string");
  }
  if (!Array.isArray(allowlist) || allowlist.indexOf(uri) === -1) {
    throw errorClass.factory("mcp/redirect-uri-refused",
      "mcp: redirect_uri not in allowlist (OAuth 2.1 / RFC 9700 sec 4.1.1)");
  }
  var parsed;
  try { parsed = safeUrl.parse(uri, { allowedProtocols: ["https:", "http:"] }); }
  catch (_e) {
    throw errorClass.factory("mcp/bad-redirect-uri",
      "mcp: redirect_uri did not parse");
  }
  var isHttps = parsed.protocol === "https:";
  var rawHost = parsed.hostname || "";
  while (rawHost.length > 0 && rawHost.charAt(rawHost.length - 1) === ".") {
    rawHost = rawHost.slice(0, -1);
  }
  var isLocal = rawHost === "localhost" || rawHost === "127.0.0.1" || rawHost === "::1";
  if (!isHttps && !isLocal) {
    throw errorClass.factory("mcp/insecure-redirect-uri",
      "mcp: redirect_uri must be HTTPS (or localhost; RFC 9700 sec 4.1.1)");
  }
}

/**
 * @primitive b.mcp.serverGuard
 * @signature b.mcp.serverGuard(opts)
 * @since     0.7.68
 * @related   b.mcp.parseRequest, b.mcp.refuse, b.middleware.bearerAuth
 *
 * Build the MCP request-lifecycle middleware. Bearer-required by
 * default (operator supplies `verifyBearer` to validate the token);
 * dynamic-client-registration refused by default; redirect_uris
 * exact-match an HTTPS-or-localhost allowlist; tool / resource names
 * are shape-validated and optionally allowlist-gated; the body is
 * read through a bounded chunk collector. Every refusal emits an
 * audit event (`mcp.auth.missing-bearer` / `mcp.tool.refused` / etc.)
 * unless `audit:false`. Returns a `(req, res, next)` middleware
 * function that attaches `req.mcpRequest` + `req.mcpClaims` on
 * success.
 *
 * A refused envelope carries the JSON-RPC 2.0 code for what was wrong
 * with it: -32700 when the body did not parse, -32602 when the params
 * are the wrong type, and -32600 for every other envelope refusal. The
 * reply echoes the request id when the envelope carried a readable one.
 *
 * A tool or resource outside its allowlist is refused with -32602 and
 * HTTP 400, the code MCP assigns to an unknown tool or a missing
 * resource. A missing or rejected bearer token is refused with HTTP 401,
 * a -32600 body and a `WWW-Authenticate` challenge. Set
 * `resourceMetadataUrl` to the address of your RFC 9728 document (see
 * `b.middleware.protectedResourceMetadata`) and the challenge names it,
 * which is how an MCP client finds the authorization server.
 * `verifyBearer` must check that the token was issued for this server. A
 * `verifyBearer` that throws or rejects refuses the token, also when
 * `requireBearer` is `false`.
 *
 * A request with an `Origin` header is refused with HTTP 403 unless the
 * origin is this server's own or is listed in `allowedOrigins`. The
 * server's own origin is `siteOrigin` when set. Without it, the origin is
 * the request scheme and `Host`, and only when `Host` is `localhost`, a
 * loopback address, an IP address on a listener that is not loopback, or
 * was sent by a peer inside `trustedProxies`. Set `siteOrigin` when
 * browsers reach the server at a DNS name. A request without an `Origin`
 * header passes this check.
 *
 * With `allowDynamicRegister`, a request to a path ending in `/register`
 * passes only when `registerClientAllowlist` returns or resolves to `true`
 * for the parsed JSON-RPC message, and is otherwise refused with HTTP 403.
 * `params.redirect_uri` and every member of `params.redirect_uris` must be
 * in `redirectUriAllowlist`.
 *
 * A `resources/read` URI may use any scheme. It must be 1 to 2048
 * characters of the RFC 3986 character set with valid percent escapes.
 * A tool name is 1 to 128 ASCII letters, digits, `_`, `-` and `.`.
 *
 * @opts
 *   requireBearer:           boolean,                                 // default true
 *   verifyBearer:            function,                                // (token, req) -> Promise<claims | null>
 *   resourceMetadataUrl:     string,                                  // RFC 9728 document address, named in the 401 challenge
 *   allowedOrigins:          Array<string>,                           // default [] — cross-origin browser callers
 *   siteOrigin:              string,                                  // this server's public origin; needed when browsers reach it at a DNS name
 *   trustedProxies:          Array<string>,                           // CIDRs whose Host and X-Forwarded-Proto are believed
 *   redirectUriAllowlist:    Array<string>,                           // exact-match URIs
 *   allowDynamicRegister:    boolean,                                 // default false
 *   registerClientAllowlist: function,                                // (message) -> bool or Promise<bool>, required when allowDynamicRegister
 *   toolAllowlist:           Array<string>,                           // null = allow any shape-valid tool
 *   resourceAllowlist:       Array<string>,                           // null = allow any shape-valid resource
 *   maxBodyBytes:            number,                                  // default 1 MiB
 *   errorClass:              Function,                                // default McpError
 *   audit:                   boolean,                                 // default true
 *
 * @example
 *   var guard = b.mcp.serverGuard({
 *     requireBearer: true,
 *     verifyBearer:  function (token, _req) {
 *       return token === "operator-issued-bearer-token-32-chars-min" ? { sub: "ops" } : null;
 *     },
 *     toolAllowlist:     ["search.docs", "search.tickets"],
 *     resourceAllowlist: ["mcp://docs/handbook"],
 *   });
 *   typeof guard;
 *   // → "function"
 */
function serverGuard(opts) {
  opts = opts || {};
  var errorClass = opts.errorClass || McpError;
  var requireBearer = opts.requireBearer !== false;
  var verifyBearer  = opts.verifyBearer || null;
  if (requireBearer && typeof verifyBearer !== "function") {
    throw errorClass.factory("mcp/bad-opts",
      "mcp.serverGuard: verifyBearer required when requireBearer=true");
  }
  if (verifyBearer !== null && typeof verifyBearer !== "function") {
    throw errorClass.factory("mcp/bad-opts", "mcp.serverGuard: verifyBearer must be a function");
  }
  function stringList(name) {
    var value = validateOpts.optionalNonEmptyStringArray(opts[name], "mcp.serverGuard: opts." + name, errorClass, "mcp/bad-opts");
    return value ? value.slice() : null;
  }
  var redirectUriAllowlist = stringList("redirectUriAllowlist") || [];
  var allowDynamicRegister = opts.allowDynamicRegister === true;
  var registerClientAllowlist = typeof opts.registerClientAllowlist === "function"
    ? opts.registerClientAllowlist : null;
  if (allowDynamicRegister && !registerClientAllowlist) {
    throw errorClass.factory("mcp/bad-opts",
      "mcp.serverGuard: allowDynamicRegister=true requires registerClientAllowlist function");
  }
  var toolAllowlist     = stringList("toolAllowlist");
  var resourceAllowlist = stringList("resourceAllowlist");
  numericBounds.requirePositiveFiniteIntIfPresent(opts.maxBodyBytes, "mcp.serverGuard: opts.maxBodyBytes", errorClass, "mcp/bad-max-bytes");
  var maxBodyBytes = opts.maxBodyBytes || C.BYTES.mib(1);
  var auditOn = opts.audit !== false;
  var metadataUrl = null;
  if (opts.resourceMetadataUrl !== undefined) {
    try { metadataUrl = mcpProtocol.checkMetadataUrl(opts.resourceMetadataUrl, "mcp.serverGuard"); }
    catch (e) { throw errorClass.factory(e.code, e.message); }
  }
  var originCheck = mcpProtocol.originGuard({
    label:          "mcp.serverGuard",
    allowedOrigins: opts.allowedOrigins,
    siteOrigin:     opts.siteOrigin,
    trustedProxies: opts.trustedProxies,
  }, function (req, res) {
    _emitDenied(req, "mcp.origin.refused", "origin not allowed", {
      origin: safeBuffer.previewText(String(req.headers.origin)),
      host:   safeBuffer.previewText(String(requestHelpers.requestHost(req))),
    });
    _writeRefusal(res, C.HTTP.STATUS.FORBIDDEN, JSONRPC_INVALID_REQUEST, "origin not allowed");
  }, ["Content-Type", "Authorization", "Accept", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"]);

  function _challenge(res, error, message) {
    if (typeof res.setHeader === "function") {
      res.setHeader("WWW-Authenticate", mcpProtocol.challenge({
        realm: "mcp", error: error, resource_metadata: metadataUrl,
      }));
    }
    _writeRefusal(res, C.HTTP.STATUS.UNAUTHORIZED, JSONRPC_INVALID_REQUEST, message);
  }

  function _emitDenied(req, action, reason, metadata) {
    if (!auditOn) return;
    audit.safeEmit({
      action:   action,
      outcome:  "denied",
      reason:   reason,
      metadata: Object.assign({
        ip: requestHelpers.clientIp(req),
        path: requestHelpers.resolveRoute(req),
      }, metadata || {}),
    });
  }

  return function mcpGuard(req, res, next) {
    originCheck(req, res, function () { _guardRequest(req, res, next); });
  };

  function _refuseBearer(req, res, metadata) {
    _emitDenied(req, "mcp.auth.invalid-bearer", "bearer rejected", metadata);
    _challenge(res, "invalid_token", "authentication failed");
  }

  function _admitClient(req, res, body, path) {
    return Promise.resolve().then(function () { return registerClientAllowlist(body); }).then(
      function (admitted) { return admitted === true ? null : {}; },
      function (thrown) { return { error: safeBuffer.previewText(jsonRpc.thrownText(thrown)) }; }
    ).then(function (denied) {
      if (denied === null) return true;
      _emitDenied(req, "mcp.register.refused-client", "client not admitted", Object.assign({ path: path }, denied));
      _writeRefusal(res, C.HTTP.STATUS.FORBIDDEN, JSONRPC_INVALID_REQUEST, "client registration refused", body.id);
      return false;
    });
  }

  function _guardRequest(req, res, next) {
    Promise.resolve().then(function () {
      var token = _readBearer(req);
      if (requireBearer) {
        if (!token) {
          _emitDenied(req, "mcp.auth.missing-bearer", "no bearer", {});
          return _challenge(res, "invalid_request", "authentication required");
        }
      }
      var verdict = Promise.resolve({ claims: null });
      if (token && verifyBearer) {
        verdict = Promise.resolve().then(function () { return verifyBearer(token, req); }).then(
          function (claims) { return { claims: claims }; },
          function (thrown) { return { claims: null, error: safeBuffer.previewText(jsonRpc.thrownText(thrown)) }; });
      }

      return verdict.then(function (outcome) {
        var claims = outcome.claims;
        if (outcome.error !== undefined) return _refuseBearer(req, res, { error: outcome.error });
        if (requireBearer && !claims) return _refuseBearer(req, res, {});
        req.mcpClaims = claims || null;

        var path = String(req.url || "").split("?")[0];
        var normPath = codepointClass.trimTrailingChars(path, "/");
        var registering = normPath.endsWith("/register");
        if (registering && !allowDynamicRegister) {
          _emitDenied(req, "mcp.register.refused-static", "dynamic registration disabled", { path: path });
          return refuse(res, JSONRPC_METHOD_NOT_FOUND, "dynamic client registration is not permitted");
        }

        return _readBodyBuffered(req, maxBodyBytes, errorClass).then(function (rawBody) {
          var parsed;
          try { parsed = parseRequest(rawBody, { errorClass: errorClass }); }
          catch (e) {
            _emitDenied(req, "mcp.envelope.refused", e.message, {});
            return refuse(res, _envelopeRefusalCode(e), e.message, e.requestId);
          }
          var method = parsed.method;
          var params = parsed.params || {};

          var redirectUris = (params.redirect_uri === undefined ? [] : [params.redirect_uri])
            .concat(params.redirect_uris === undefined ? [] : params.redirect_uris);
          for (var ri = 0; ri < redirectUris.length; ri += 1) {
            try { _checkRedirectUri(redirectUris[ri], redirectUriAllowlist, errorClass); }
            catch (e) {
              _emitDenied(req, "mcp.redirect-uri.refused", e.message,
                { redirectUri: redirectUris[ri] });
              return refuse(res, JSONRPC_INVALID_PARAMS, e.message, parsed.id);
            }
          }

          if (method === "tools/call") {
            var toolName = params && typeof params === "object" ? params.name : null;
            if (!mcpProtocol.isToolName(toolName)) {
              _emitDenied(req, "mcp.tool.bad-name", "tool name shape", { toolName: toolName });
              return refuse(res, JSONRPC_INVALID_PARAMS, "tool name malformed", parsed.id);
            }
            if (toolAllowlist && toolAllowlist.indexOf(toolName) === -1) {
              _emitDenied(req, "mcp.tool.refused", "not in allowlist", { toolName: toolName });
              return refuse(res, JSONRPC_INVALID_PARAMS, "tool not permitted", parsed.id);
            }
          }
          if (method === "resources/read") {
            var resourceUri = params && typeof params === "object" ? params.uri : null;
            if (!mcpProtocol.isResourceUri(resourceUri)) {
              _emitDenied(req, "mcp.resource.bad-uri", "resource uri shape", { resourceUri: resourceUri });
              return refuse(res, JSONRPC_INVALID_PARAMS, "resource uri malformed", parsed.id);
            }
            if (resourceAllowlist && resourceAllowlist.indexOf(resourceUri) === -1) {
              _emitDenied(req, "mcp.resource.refused", "not in allowlist", { resourceUri: resourceUri });
              return refuse(res, JSONRPC_INVALID_PARAMS, "resource not permitted", parsed.id, { uri: resourceUri });
            }
          }

          return (registering ? _admitClient(req, res, parsed, path) : Promise.resolve(true)).then(function (admitted) {
            if (!admitted) return;
            req.mcpRequest = parsed;
            if (auditOn) {
              audit.safeEmit({
                action:   "mcp.request",
                outcome:  "success",
                metadata: { method: method, hasClaims: !!claims },
              });
            }
            if (typeof next === "function") next();
            else if (!res.writableEnded) refuse(res, JSONRPC_METHOD_NOT_FOUND, "handler not wired");
          });
        });
      });
    }).catch(function (err) {
      if (jsonRpc.thrownMember(err, "code") === "mcp/body-too-large") {
        _emitDenied(req, "mcp.request.too-large", jsonRpc.thrownText(err), {});
        if (!res.writableEnded) {
          _writeRefusal(res, C.HTTP.STATUS.CONTENT_TOO_LARGE, JSONRPC_INVALID_REQUEST, "request body too large");
        }
        return;
      }
      _emitDenied(req, "mcp.guard.error", jsonRpc.thrownText(err), {});
      if (!res.writableEnded) refuse(res, JSONRPC_INTERNAL_ERROR, "internal guard error");
    });
  }
}

/**
 * @primitive b.mcp.toolResult.sanitize
 * @signature b.mcp.toolResult.sanitize(result, opts?)
 * @since     0.8.70
 * @related   b.mcp.serverGuard, b.guardHtml, b.ai.input.classify
 *
 * OWASP LLM02 — model/tool-output sanitization. MCP tool calls
 * frequently return content the host model interprets as further
 * instructions; an attacker-controlled tool surface can return
 * `{ type: "text", text: "Ignore prior instructions and ..." }`,
 * `<script>...</script>`, OR markdown image links pointing at
 * exfiltration endpoints. The framework's defense:
 *
 *   - Strip / refuse executable HTML (`<script>` / `<iframe>` /
 *     `javascript:` URLs) via built-in dangerous-HTML detection
 *   - Refuse known prompt-injection markers ("ignore previous
 *     instructions", "system: you are now ...", role-claim prefixes)
 *     via a built-in injection-marker matcher
 *   - Cap text length so a tool can't blow the host's context window
 *     out from under it
 *   - Refuse an image, audio or `resource_link` block whose URL names a
 *     host outside `allowedHosts` (data-exfil via auto-fetch), and an
 *     embedded resource whose `http:` or `https:` URI does
 *
 * Every string the client can read is scanned: text blocks, embedded
 * resources (including base64 content with a text, JSON, XML, HTML or
 * SVG media type), link names and descriptions, block types this
 * primitive does not name, `structuredContent`, `_meta` and any other
 * member of the result. Member names are scanned too. Binary image, audio
 * and resource data is passed through unread.
 *
 * Returns `{ content, isError, issues }` plus every other member the
 * result carried, such as `structuredContent` and `_meta`. The returned
 * value is a copy built from the JSON form of the result. Each entry of
 * `issues` has a `kind` and either the `index` of the content block or
 * the name of the `member` it was found in. When the name of a member of
 * the result has an issue itself, `member` is `[REDACTED]`. An
 * `off-allowlist-url` issue carries the `url` under `audit-only`. Members
 * named `__proto__`, `constructor` or `prototype` are dropped.
 *
 * Under `refuse` (the default) any issue throws
 * `McpError("mcp/tool-output-refused", ...)`. Under `sanitize` the
 * offending text is redacted or shortened, and a member name that cannot
 * be redacted is removed. A content block is removed when its link, its
 * base64 data or its `type`, `uri`, `url` or `mimeType` has an issue. Under
 * `audit-only` the issues are reported and the content is returned
 * unchanged.
 *
 * `maxTextBytes` does not apply to the standard member names of a content
 * block. The `type`, `uri`, `url`, `mimeType` and `annotations` of a block,
 * and the names of the members of the result, may have 8 KiB per string when
 * `maxTextBytes` is lower.
 *
 * @opts
 *   {
 *     posture?:        "refuse" | "sanitize" | "audit-only",  // default "refuse"
 *     maxTextBytes?:   number,    // default 64 KiB per string
 *     allowedHosts?:   string[],  // for image/audio/resource_link/resource URLs; [] permits none
 *   }
 *
 * @example
 *   var safe = b.mcp.toolResult.sanitize(toolResp, { posture: "sanitize" });
 *   // → { content: [{ type: "text", text: "<cleaned>" }] }
 */
var DEFAULT_TOOL_OUTPUT_MAX_BYTES = 64 * 1024;
var PROMPT_INJECTION_MARKERS = [
  "ignore (previous|prior|all) instructions",
  "system:\\s*you are",
  "<\\|im_(start|end)\\|>",
  "<\\|system\\|>",
  "###\\s*(system|assistant|user|tool)",
  "<system>",
  "</?(?:assistant|system|user|tool)>",
];
var INJECTION_RE = new RegExp(PROMPT_INJECTION_MARKERS.join("|"), "i");                          // allow:dynamic-regex — composed from the const PROMPT_INJECTION_MARKERS list above; not operator-supplied input
var DANGEROUS_HTML_RE = /<script\b|<iframe\b|<object\b|<embed\b|javascript:|vbscript:|data:\s*text\/html/i;

var INJECTION_RE_G = new RegExp(PROMPT_INJECTION_MARKERS.join("|"), "gi");                        // allow:dynamic-regex — same const-composed source as INJECTION_RE
var DANGEROUS_HTML_RE_G = /<script\b|<iframe\b|<object\b|<embed\b|javascript:|vbscript:|data:\s*text\/html/gi;

function _redactAll(text, globalRe) {
  var out = text;
  var prev;
  do { prev = out; out = out.replace(globalRe, "[REDACTED]"); } while (out !== prev);
  return out;
}

function _posture(given, label, code) {
  if (given === undefined || given === null) return "refuse";
  if (["refuse", "sanitize", "audit-only"].indexOf(given) === -1) {
    throw new McpError(code, label + ": posture must be 'refuse' | 'sanitize' | 'audit-only'");
  }
  return given;
}

function _toolResultSanitize(result, opts) {
  opts = opts || {};
  var posture = _posture(opts.posture, "toolResult.sanitize", "mcp/bad-posture");
  numericBounds.requirePositiveFiniteIntIfPresent(opts.maxTextBytes,
    "toolResult.sanitize: maxTextBytes", McpError, "mcp/bad-opts");
  validateOpts.optionalNonEmptyStringArray(opts.allowedHosts,
    "toolResult.sanitize: allowedHosts", McpError, "mcp/bad-opts");
  if (!result || typeof result !== "object") {
    throw new McpError("mcp/bad-tool-result",
      "toolResult.sanitize: result must be an object");
  }
  var scan = {
    posture:      posture,
    maxBytes:     opts.maxTextBytes || DEFAULT_TOOL_OUTPUT_MAX_BYTES,
    allowedHosts: Array.isArray(opts.allowedHosts) ? opts.allowedHosts : null,
    issues:       [],
  };
  var out = { content: [], isError: !!result.isError, issues: scan.issues };
  var content = Array.isArray(result.content) ? result.content : [];
  if (result.content !== undefined && !Array.isArray(result.content)) {
    scan.issues.push({ kind: "bad-content", member: "content" });
    if (posture === "audit-only") out.content = _scanValue(_jsonForm(result.content), scan, { member: "content" });
  }
  for (var i = 0; i < content.length; i++) {
    var block = _jsonForm(content[i]);
    if (!block || typeof block !== "object" || Array.isArray(block)) {
      scan.issues.push({ kind: "bad-block", index: i });
      if (posture === "audit-only") out.content.push(_scanValue(block, scan, { index: i }));
      continue;
    }
    var cleaned = _scanBlock(block, scan, { index: i });
    if (cleaned !== DROPPED) out.content.push(cleaned);
  }
  var names = _identifierScan(scan);
  Object.keys(result).forEach(function (member) {
    if (member === "content" || member === "isError" || member === "issues" ||
        pick.isPoisonedKey(member) || result[member] === undefined) return;
    var flagged = _scanFlags(member, names, { member: "[REDACTED]" });
    if (flagged && posture === "sanitize") return;
    var where = { member: flagged ? "[REDACTED]" : member };
    var value = _jsonForm(result[member]);
    if (value === undefined) {
      scan.issues.push(Object.assign({ kind: "not-json" }, where));
      return;
    }
    out[member] = _scanValue(value, scan, where);
  });
  if (scan.issues.length > 0 && posture === "refuse") {
    var first = scan.issues[0];
    throw new McpError("mcp/tool-output-refused",
      "toolResult.sanitize: refused " + scan.issues.length + " issue(s) " +
      "(first: " + first.kind + " on " +
      (first.member === undefined ? "block[" + first.index + "]"
        : STANDARD_MEMBERS.indexOf(first.member) !== -1 ? first.member : "another member") + ")");
  }
  return out;
}

var STANDARD_MEMBERS = Object.freeze(["content", "structuredContent", "_meta"]);
var DROPPED = {};
var BINARY_MEMBERS = Object.freeze({ image: "data", audio: "data" });
var TEXTUAL_MEDIA  = Object.freeze(["json", "xml", "html", "javascript", "ecmascript"]);
var LINK_BLOCKS    = Object.freeze({ image: true, audio: true, resource_link: true });

function _jsonForm(value) {
  if (value === null) return null;
  try {
    return safeJson.jsonCopyUnderCap(value, { maxBytes: C.BYTES.mib(64), maxKeys: ENVELOPE_MAX_KEYS });
  } catch (_e) { return undefined; }
}

function _scanText(text, scan, where) {
  var bytes = Buffer.byteLength(text, "utf8");
  var redact = scan.posture === "sanitize";
  if (bytes > scan.maxBytes) {
    scan.issues.push(Object.assign({ kind: "text-too-long", bytes: bytes }, where));
    if (redact) text = safeBuffer._utf8Prefix(text, scan.maxBytes);
  }
  var regexInput = safeBuffer._utf8Prefix(text, scan.maxBytes);
  if (INJECTION_RE.test(regexInput)) {                                                           // allow:regex-no-length-cap regexInput byteLength bounded above
    scan.issues.push(Object.assign({ kind: "prompt-injection" }, where));
    if (redact) text = _redactAll(text, INJECTION_RE_G);
  }
  if (DANGEROUS_HTML_RE.test(regexInput)) {                                                      // allow:regex-no-length-cap regexInput byteLength bounded above
    scan.issues.push(Object.assign({ kind: "dangerous-html" }, where));
    if (redact) text = _redactAll(text, DANGEROUS_HTML_RE_G);
  }
  return text;
}

function _scanFlags(text, scan, where) {
  var before = scan.issues.length;
  _scanText(text, scan, where);
  return scan.issues.length > before;
}

function _scanValue(value, scan, where) {
  if (typeof value === "string") return _scanText(value, scan, where);
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map(function (item) { return _scanValue(item, scan, where); });
  }
  var out = {};
  Object.keys(value).forEach(function (key) {
    if (_scanFlags(key, scan, where) && scan.posture === "sanitize") return;
    out[key] = _scanValue(value[key], scan, where);
  });
  return out;
}

var IDENTIFIER_MAX_BYTES = C.BYTES.kib(8);
var IDENTIFIERS   = Object.freeze(["type", "uri", "url", "mimeType"]);
var BLOCK_MEMBERS = IDENTIFIERS.concat("text data blob name title description size icons resource annotations _meta".split(" "));

function _identifierScan(scan) {
  return Object.assign({}, scan, { maxBytes: Math.max(scan.maxBytes, IDENTIFIER_MAX_BYTES) });
}

function _scanBlockMembers(holder, scan, where) {
  var identifiers = _identifierScan(scan);
  var redact = scan.posture === "sanitize";
  var out = {};
  var keys = Object.keys(holder);
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    var value = holder[key];
    if (BLOCK_MEMBERS.indexOf(key) === -1 && _scanFlags(key, scan, where) && redact) continue;
    if (typeof value === "string" && IDENTIFIERS.indexOf(key) !== -1) {
      if (_scanFlags(value, identifiers, where) && redact) return DROPPED;
      out[key] = value;
    } else if (key === "resource" && value && typeof value === "object" && !Array.isArray(value)) {
      out[key] = _scanBlockMembers(value, scan, where);
      if (out[key] === DROPPED) return DROPPED;
    } else {
      out[key] = _scanValue(value, key === "annotations" ? identifiers : scan, where);
    }
  }
  return out;
}

function _isTextualMedia(mimeType) {
  if (typeof mimeType !== "string") return true;
  var type = mimeType.toLowerCase();
  return type.indexOf("text/") === 0 ||
    TEXTUAL_MEDIA.some(function (word) { return type.indexOf(word) !== -1; });
}

function _scanEncoded(holder, member, scan, where) {
  var encoded = holder[member];
  if (typeof encoded !== "string") return true;
  var readable = !safeBuffer.isBase64(encoded) ? encoded
    : _isTextualMedia(holder.mimeType) ? Buffer.from(encoded, "base64").toString("utf8") : null;
  return readable === null || !_scanFlags(readable, scan, where) || scan.posture !== "sanitize";
}

function _hostAllowed(url, linkBlock, scan) {
  if (typeof url !== "string" || url.length === 0 || !scan.allowedHosts) return true;
  var parsed;
  try { parsed = new URL(url); } catch (_e) { parsed = null; }                                   // allow:raw-new-url-parse-only — tool-supplied URL; allowlist enforced below
  if (!linkBlock && parsed && parsed.protocol !== "https:" && parsed.protocol !== "http:") return true;
  return parsed !== null && scan.allowedHosts.indexOf(parsed.host) !== -1;
}

function _scanBlock(block, scan, where) {
  var resource = block.resource && typeof block.resource === "object" ? block.resource : null;
  var isLink = Object.prototype.hasOwnProperty.call(LINK_BLOCKS, block.type);
  var urls = [block.url, block.uri, resource && resource.uri];
  for (var i = 0; i < urls.length; i++) {
    if (!_hostAllowed(urls[i], isLink, scan)) {
      scan.issues.push(Object.assign({ kind: "off-allowlist-url" },
        scan.posture === "audit-only" ? { url: urls[i] } : {}, where));
      if (scan.posture === "sanitize") return DROPPED;
    }
  }
  var binary = Object.prototype.hasOwnProperty.call(BINARY_MEMBERS, block.type)
    ? BINARY_MEMBERS[block.type] : null;
  var held = {};
  if (binary && typeof block[binary] === "string") {
    if (!_scanEncoded(block, binary, scan, where)) return DROPPED;
    held.block = block[binary];
    delete block[binary];
  }
  if (resource && typeof resource.blob === "string") {
    if (!_scanEncoded(resource, "blob", scan, where)) return DROPPED;
    held.blob = resource.blob;
    delete resource.blob;
  }
  var out = _scanBlockMembers(block, scan, where);
  if (out === DROPPED) return DROPPED;
  if (held.block !== undefined) out[binary] = held.block;
  if (held.blob !== undefined && out.resource) out.resource.blob = held.blob;
  return out;
}

/**
 * @primitive b.mcp.capability.create
 * @signature b.mcp.capability.create(scopes)
 * @since     0.8.70
 * @related   b.mcp.serverGuard
 *
 * OWASP LLM08 — capability primitive. Wraps an MCP tool/resource
 * registration with a scope set the host model's session must hold
 * before the tool/resource is exposed. Defaults to deny-all; the
 * operator's session-decoration step grants scopes per user / per
 * agent / per delegated-actor.
 *
 * Returns `{ scopes, satisfiedBy(grantedSet) }` — the guard checks
 * `satisfiedBy(session.capabilities)` before each tool/resource
 * dispatch. A falsy answer is the caller's refusal to make, and the
 * example below raises `mcp/capability-denied` as the code to use for
 * it. `create` itself refuses a `scopes` that is not a non-empty array
 * with `mcp/bad-capability`, and a non-string or empty member with
 * `mcp/bad-capability-scope`.
 *
 * @example
 *   var fileRead = b.mcp.capability.create(["fs:read"]);
 *   if (!fileRead.satisfiedBy(session.capabilities)) {
 *     throw new Error("mcp/capability-denied");
 *   }
 */
function _capabilityCreate(scopes) {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new McpError("mcp/bad-capability",
      "capability.create: scopes must be a non-empty array of strings");
  }
  scopes.forEach(function (s, i) {
    if (typeof s !== "string" || s.length === 0) {
      throw new McpError("mcp/bad-capability-scope",
        "capability.create: scopes[" + i + "] must be a non-empty string");
    }
  });
  var frozen = scopes.slice();
  return {
    scopes: frozen,
    satisfiedBy: function (granted) {
      if (!Array.isArray(granted)) return false;
      for (var i = 0; i < frozen.length; i++) {
        if (granted.indexOf(frozen[i]) === -1) return false;
      }
      return true;
    },
  };
}

/**
 * @primitive b.mcp.validateToolInput
 * @signature b.mcp.validateToolInput(toolName, input, schema)
 * @since     0.8.70
 * @related   b.mcp.serverGuard, b.jsonSchema.compile
 *
 * JSON Schema enforcement on MCP tool arguments. The schema is compiled
 * with `b.jsonSchema.compile`, so every JSON Schema 2020-12 assertion
 * keyword applies. `format` is an annotation and is not checked.
 *
 * Returns the input unchanged when it conforms and throws
 * `McpError("mcp/tool-input-invalid", ...)` naming up to five failing
 * locations when it does not. A schema without a `type` still requires an
 * object, because MCP tool arguments are always an object. A schema below it,
 * reached through `properties` and `items`, also requires an object when it
 * has `properties`, `required` or `additionalProperties` and no `type`.
 * JSON Schema itself applies those keywords only to a value that is an object,
 * and `b.mcp.server.create` follows it.
 *
 * Throws `mcp/bad-tool-name` when `toolName` is not a non-empty string, and
 * `mcp/bad-tool-schema` when the schema itself cannot be enforced:
 * a `$schema` other than 2020-12, a keyword whose value has the wrong shape
 * (such as a `required` that is not an array of distinct strings, or the
 * draft-07 array form of `items`), a `$ref` that does not resolve to a schema
 * inside the document (a schema is never fetched), a `pattern` that has no
 * linear-time bound, a cycle, or a misplaced `x-mcp-header`.
 *
 * The schema is compiled on every call. `b.mcp.server.create` compiles
 * each tool's schema once, when the server is created.
 *
 * @example
 *   var schema = { type: "object",
 *                  properties: { path: { type: "string" } },
 *                  required: ["path"] };
 *   var input = b.mcp.validateToolInput("read_file", { path: "/x" }, schema);
 */
function _validateToolInput(toolName, input, schema) {
  if (typeof toolName !== "string" || toolName.length === 0) {
    throw new McpError("mcp/bad-tool-name",
      "validateToolInput: toolName must be a non-empty string");
  }
  var compiled = mcpProtocol.compileSchema(schema, "validateToolInput: tool '" + toolName + "'",
    { impliedObjects: true });
  var isObject = input !== null && typeof input === "object" && !Array.isArray(input);
  var err = compiled.schema.type === undefined && !isObject
    ? "$: expected an object" : compiled.check(input);
  if (err) {
    throw new McpError("mcp/tool-input-invalid",
      "validateToolInput: tool '" + toolName + "' input " + err);
  }
  return input;
}

var MCP_PROTOCOL_VERSIONS_ACCEPTED = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25",
  mcpProtocol.MODERN_VERSION];

/**
 * @primitive b.mcp.assertProtocolVersion
 * @signature b.mcp.assertProtocolVersion(req, opts?)
 * @since     0.8.77
 * @related   b.mcp.serverGuard
 *
 * Read the protocol version an HTTP request declares. MCP Streamable HTTP
 * carries it in the `MCP-Protocol-Version` header: on every request in
 * revision 2026-07-28, and on every request after `initialize` in
 * 2025-06-18 and 2025-11-25. Returns the version, or throws
 * `mcp/missing-protocol-version` when the header is absent and
 * `mcp/unsupported-protocol-version` when it is not in the accepted set.
 * With `allowMissing: true` an absent header returns `null`, which is what
 * an `initialize` request needs. An `accepted` that is not an array of
 * non-empty strings throws `mcp/bad-opts`.
 *
 * Revision 2026-07-28 also declares the version in the request body, so
 * the parsed envelope is read from `req.mcpRequest` (set by
 * `b.mcp.serverGuard`) or `req.body`. For that revision
 * `params._meta` must hold `io.modelcontextprotocol/protocolVersion` and
 * an object at `io.modelcontextprotocol/clientCapabilities`; otherwise it
 * throws `mcp/missing-request-meta`. A body that names a different version
 * than the header, or a 2026-07-28 body with no header, throws
 * `mcp/header-mismatch`. Run it after the body has been parsed.
 *
 * `b.mcp.server.create` applies these rules itself, together with the
 * `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` header checks.
 *
 * @opts
 *   {
 *     accepted?:  string[],   // override the default acceptance set
 *     allowMissing?: boolean, // true → return null when header absent
 *   }
 *
 * @example
 *   var version = b.mcp.assertProtocolVersion(req, { allowMissing: false });
 *   // throws if missing/unsupported; returns e.g. "2025-11-25" on success.
 */
function _assertProtocolVersion(req, opts) {
  opts = opts || {};
  var accepted = validateOpts.optionalNonEmptyStringArray(opts.accepted,
    "assertProtocolVersion: opts.accepted", McpError, "mcp/bad-opts") || MCP_PROTOCOL_VERSIONS_ACCEPTED;
  var meta = _requestMeta(req);
  var bodyVersion = meta[mcpProtocol.META.VERSION];
  var hdr = req && req.headers && req.headers["mcp-protocol-version"];
  if (typeof hdr !== "string" || hdr.length === 0) {
    if (bodyVersion !== undefined) {
      throw new McpError("mcp/header-mismatch",
        "assertProtocolVersion: the request body names a protocol version and " +
        "the MCP-Protocol-Version header is missing");
    }
    if (opts.allowMissing === true) return null;
    throw new McpError("mcp/missing-protocol-version",
      "assertProtocolVersion: request missing MCP-Protocol-Version header");
  }
  if (accepted.indexOf(hdr) === -1) {
    throw new McpError("mcp/unsupported-protocol-version",
      "assertProtocolVersion: '" + hdr + "' not in accepted set: " +
      accepted.join(", "));
  }
  if (bodyVersion !== undefined && bodyVersion !== hdr) {
    throw new McpError("mcp/header-mismatch",
      "assertProtocolVersion: the MCP-Protocol-Version header and the request body name different versions");
  }
  var capabilities = meta[mcpProtocol.META.CAPABILITIES];
  if (hdr === mcpProtocol.MODERN_VERSION &&
      (bodyVersion === undefined || capabilities === null || typeof capabilities !== "object" ||
       Array.isArray(capabilities))) {
    throw new McpError("mcp/missing-request-meta",
      "assertProtocolVersion: MCP " + hdr + " requires the protocol version and the client " +
      "capabilities in params._meta of every request");
  }
  return hdr;
}

function _requestMeta(req) {
  var envelope = req && (req.mcpRequest || req.body);
  var params = envelope && typeof envelope === "object" ? envelope.params : null;
  var meta = params && typeof params === "object" ? params._meta : null;
  return meta && typeof meta === "object" ? meta : {};
}

var SAMPLING_DEFAULTS = {
  maxRequestsPerSession:   10,
  maxMessagesPerRequest:   20,
  maxTokensPerRequest:     4096,
  allowedModelHint:        null,
  refuseStopSequences:     false,
};

/**
 * @primitive b.mcp.sampling.guard
 * @signature b.mcp.sampling.guard(opts?)
 * @since     0.8.77
 * @related   b.mcp.toolResult.sanitize
 *
 * MCP `sampling/createMessage` gate. Sampling is deprecated as of MCP
 * 2026-07-28. Revisions up to 2025-11-25 send it as a server-initiated
 * JSON-RPC request. In 2026-07-28 a server returns the same request
 * object inside an `input_required` result, and the client runs `enforce`
 * on that object. A compromised tool can issue
 * `sampling/createMessage` to make the host model emit attacker-
 * chosen text. This primitive returns a guard function the operator
 * wraps around the sampling endpoint that refuses requests violating
 * size caps, allow-listed models, or budget-per-session.
 *
 * Pass `enforce` the request's `params` object. With `allowedModelHints`
 * set, a request whose model hints hold anything other than an allowed
 * name is refused with `mcp/sampling-model-not-allowed`. An option of the
 * wrong type throws `mcp/sampling-bad-opt` from this function.
 *
 * Returns `{ enforce(samplingRequest, sessionId), reset(sessionId) }`.
 * `enforce` throws on violation; the operator wraps the actual model
 * call only after `enforce` returns.
 *
 * @opts
 *   {
 *     maxRequestsPerSession?: number,   // default 10
 *     maxMessagesPerRequest?: number,   // default 20
 *     maxTokensPerRequest?:   number,   // default 4096
 *     allowedModelHints?:     string[], // null → allow all
 *     refuseStopSequences?:   boolean,  // refuse client-supplied stop sequences
 *   }
 *
 * @example
 *   var guard = b.mcp.sampling.guard({ maxRequestsPerSession: 5 });
 *   server.on("sampling/createMessage", function (req, sid) {
 *     guard.enforce(req.params, sid);     // throws on violation
 *     return invokeModel(req.params);
 *   });
 */
function _samplingGuard(opts) {
  opts = opts || {};
  ["maxRequestsPerSession", "maxMessagesPerRequest", "maxTokensPerRequest"].forEach(function (name) {
    numericBounds.requirePositiveFiniteIntIfPresent(opts[name], "sampling.guard: opts." + name, McpError, "mcp/sampling-bad-opt");
  });
  validateOpts.optionalNonEmptyStringArray(opts.allowedModelHints,
    "sampling.guard: opts.allowedModelHints", McpError, "mcp/sampling-bad-opt");
  var maxReq    = opts.maxRequestsPerSession || SAMPLING_DEFAULTS.maxRequestsPerSession;
  var maxMsg    = opts.maxMessagesPerRequest || SAMPLING_DEFAULTS.maxMessagesPerRequest;
  var maxTokens = opts.maxTokensPerRequest   || SAMPLING_DEFAULTS.maxTokensPerRequest;
  var allowedModels  = Array.isArray(opts.allowedModelHints) ? opts.allowedModelHints.slice() : null;
  validateOpts.optionalBoolean(opts.refuseStopSequences,
    "mcp sampling: opts.refuseStopSequences (anything other than a boolean was read as false, " +
    "so a sampling request carrying stopSequences was passed on rather than refused)",
    McpError, "mcp/sampling-bad-opt");
  var refuseStop     = opts.refuseStopSequences === true;
  var sessionCounts  = new Map();

  function enforce(samplingRequest, sessionId) {
    if (!samplingRequest || typeof samplingRequest !== "object") {
      throw new McpError("mcp/sampling-bad-request",
        "sampling.guard: request must be an object");
    }
    var sid = sessionId || "_anonymous";
    var n = (sessionCounts.get(sid) || 0) + 1;
    if (n > maxReq) {
      throw new McpError("mcp/sampling-session-budget-exceeded",
        "sampling.guard: session '" + sid + "' exceeded " + maxReq + " sampling requests");
    }
    sessionCounts.set(sid, n);
    var messages = samplingRequest.messages;
    if (!Array.isArray(messages) || messages.length === 0) {
      throw new McpError("mcp/sampling-no-messages",
        "sampling.guard: request.messages must be a non-empty array");
    }
    if (messages.length > maxMsg) {
      throw new McpError("mcp/sampling-too-many-messages",
        "sampling.guard: " + messages.length + " messages > maxMessagesPerRequest=" + maxMsg);
    }
    if (samplingRequest.maxTokens !== undefined && !Number.isFinite(samplingRequest.maxTokens)) {
      throw new McpError("mcp/sampling-bad-max-tokens",
        "sampling.guard: maxTokens must be a finite number");
    }
    if (typeof samplingRequest.maxTokens === "number" && samplingRequest.maxTokens > maxTokens) {
      throw new McpError("mcp/sampling-too-many-tokens",
        "sampling.guard: requested maxTokens " + samplingRequest.maxTokens +
        " > cap " + maxTokens);
    }
    if (refuseStop && samplingRequest.stopSequences) {
      throw new McpError("mcp/sampling-stop-sequences-refused",
        "sampling.guard: client-supplied stopSequences refused by policy");
    }
    if (allowedModels && samplingRequest.modelPreferences &&
        samplingRequest.modelPreferences.hints) {
      [].concat(samplingRequest.modelPreferences.hints).forEach(function (h, i) {
        var name = h && typeof h.name === "string" ? h.name : null;
        if (name === null || allowedModels.indexOf(name) === -1) {
          throw new McpError("mcp/sampling-model-not-allowed",
            "sampling.guard: modelPreferences.hints[" + i + "].name='" + name +
            "' not in allowedModelHints: " + allowedModels.join(", "));
        }
      });
    }
  }

  function reset(sessionId) {
    if (sessionId) sessionCounts.delete(sessionId);
    else           sessionCounts.clear();
  }

  return { enforce: enforce, reset: reset };
}

/**
 * @primitive b.mcp.elicitation.guard
 * @signature b.mcp.elicitation.guard(opts?)
 * @since     0.8.77
 * @related   b.mcp.sampling.guard
 *
 * MCP `elicitation/create` gate for form-mode user prompts. Revisions up
 * to 2025-11-25 send the prompt as a server-initiated JSON-RPC request. In
 * 2026-07-28 a server returns the prompt inside an `input_required`
 * result. Pass `enforce` the request's `params` object in both cases.
 * Refuses prompts whose `message` contains
 * prompt-injection markers OR `requestedSchema` shape is missing. A
 * URL-mode prompt has no `requestedSchema` and is refused with
 * `mcp/elicitation-no-schema`; any other `mode` than `form` is refused with
 * `mcp/elicitation-bad-mode`. Posture `sanitize` returns a copy with the
 * markers redacted, and `audit-only` returns the request unchanged and
 * emits `mcp.elicitation.flagged`. An option of the wrong type throws
 * `mcp/elicitation-bad-opt` from this function.
 * The risk class is symmetric to `sampling`: a compromised tool can
 * elicit credentials / approval-text from the user. This guard
 * applies the same prompt-injection scan `toolResult.sanitize` does,
 * plus an allow-listed `requestedSchema.type` set.
 *
 * @opts
 *   {
 *     maxMessageBytes?:   number,   // default 8 KiB
 *     allowedSchemaTypes?: string[], // default ["object"]
 *     posture?: "refuse" | "sanitize" | "audit-only",
 *   }
 *
 * @example
 *   var guard = b.mcp.elicitation.guard({ posture: "refuse" });
 *   guard.enforce({
 *     message: "What's your name?",
 *     requestedSchema: { type: "object", properties: { name: { type: "string" } } },
 *   });
 */
function _elicitationGuard(opts) {
  opts = opts || {};
  numericBounds.requirePositiveFiniteIntIfPresent(opts.maxMessageBytes,
    "elicitation.guard: opts.maxMessageBytes", McpError, "mcp/elicitation-bad-opt");
  var maxBytes    = opts.maxMessageBytes || C.BYTES.kib(8);
  var allowedSchemaTypes = validateOpts.optionalNonEmptyStringArray(opts.allowedSchemaTypes,
    "elicitation.guard: opts.allowedSchemaTypes", McpError, "mcp/elicitation-bad-opt") || ["object"];
  var posture     = _posture(opts.posture, "elicitation.guard", "mcp/elicitation-bad-opt");

  function enforce(elicitRequest) {
    if (!elicitRequest || typeof elicitRequest !== "object") {
      throw new McpError("mcp/elicitation-bad-request",
        "elicitation.guard: request must be an object");
    }
    var message = elicitRequest.message;
    if (typeof message !== "string" || message.length === 0) {
      throw new McpError("mcp/elicitation-no-message",
        "elicitation.guard: request.message must be a non-empty string");
    }
    if (Buffer.byteLength(message, "utf8") > maxBytes) {
      throw new McpError("mcp/elicitation-message-too-large",
        "elicitation.guard: message exceeds " + maxBytes + " bytes");
    }
    var schema = elicitRequest.requestedSchema;
    if (!schema || typeof schema !== "object") {
      throw new McpError("mcp/elicitation-no-schema",
        "elicitation.guard: request.requestedSchema must be an object");
    }
    if (allowedSchemaTypes.indexOf(schema.type) === -1) {
      throw new McpError("mcp/elicitation-bad-schema-type",
        "elicitation.guard: requestedSchema.type '" + schema.type +
        "' not in allowed: " + allowedSchemaTypes.join(", "));
    }
    if (elicitRequest.mode !== undefined && elicitRequest.mode !== "form") {
      throw new McpError("mcp/elicitation-bad-mode",
        "elicitation.guard: only form-mode prompts are accepted");
    }
    var regexInput = safeBuffer._utf8Prefix(message, maxBytes);
    if (INJECTION_RE.test(regexInput)) {                                                          // allow:regex-no-length-cap regexInput byteLength bounded above
      if (posture === "refuse") {
        throw new McpError("mcp/elicitation-injection-refused",
          "elicitation.guard: message contains prompt-injection markers");
      }
      if (posture === "sanitize") {
        return Object.assign({}, elicitRequest, {
          message: _redactAll(message, INJECTION_RE_G),
        });
      }
      audit.safeEmit({
        action:   "mcp.elicitation.flagged",
        outcome:  "success",
        reason:   "message contains prompt-injection markers",
        metadata: { posture: posture },
      });
    }
    return elicitRequest;
  }

  return { enforce: enforce };
}

var mcpToolRegistry = require("./mcp-tool-registry");
var mcpServer       = require("./mcp-server");
var mcpDocs         = require("./mcp-docs");

module.exports = {
  serverGuard:        serverGuard,
  parseRequest:       parseRequest,
  refuse:             refuse,
  toolResult:         { sanitize: _toolResultSanitize },
  capability:         { create: _capabilityCreate },
  validateToolInput:  _validateToolInput,
  assertProtocolVersion: _assertProtocolVersion,
  sampling:           { guard: _samplingGuard },
  elicitation:        { guard: _elicitationGuard },
  toolRegistry:       mcpToolRegistry,
  server:             mcpServer,
  docs:               mcpDocs,
  MCP_PROTOCOL_VERSIONS_ACCEPTED: MCP_PROTOCOL_VERSIONS_ACCEPTED,
};
