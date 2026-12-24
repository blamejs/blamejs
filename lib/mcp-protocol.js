// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var net            = require("node:net");
var C              = require("./constants");
var codepointClass = require("./codepoint-class");
var jsonPointer    = require("./json-pointer");
var jsonSchema     = require("./json-schema");
var lazyRequire    = require("./lazy-require");
var pick           = require("./pick");
var requestHelpers = require("./request-helpers");
var safeBuffer     = require("./safe-buffer");
var safeJson       = require("./safe-json");
var safeUrl        = require("./safe-url");
var ssrfGuard      = require("./ssrf-guard");
var { McpError }   = require("./framework-error");

var bodyParser = lazyRequire(function () { return require("./middleware/body-parser"); });
var cors = lazyRequire(function () { return require("./middleware/cors"); });

var MODERN_VERSION  = "2026-07-28";
var LEGACY_VERSIONS = Object.freeze(["2025-11-25", "2025-06-18"]);

var META = Object.freeze({
  VERSION:         "io.modelcontextprotocol/protocolVersion",
  CAPABILITIES:    "io.modelcontextprotocol/clientCapabilities",
  CLIENT_INFO:     "io.modelcontextprotocol/clientInfo",
  SERVER_INFO:     "io.modelcontextprotocol/serverInfo",
  SUBSCRIPTION_ID: "io.modelcontextprotocol/subscriptionId",
});

var CODES = Object.freeze({
  HEADER_MISMATCH:     -32020,
  UNSUPPORTED_VERSION: -32022,
  LEGACY_NOT_FOUND:    -32002,
});

var TOOL_NAME_MAX       = 128;
var RESOURCE_URI_MAX    = 2048;
var MAX_SCHEMA_KEYS     = 10000;
var MAX_PROBE_ERRORS    = 1000000;
var MAX_REPORTED_ERRORS = 5;
var MAX_ERROR_TEXT      = 600;
var UNMATCHED_ORIGIN    = "https://host-not-verified.invalid";

var ALPHA        = codepointClass.ASCII_ALPHA;
var DIGIT        = codepointClass.ASCII_DIGITS;
var TOOL_CHARS   = ALPHA + DIGIT + "_-.";
var SCHEME_CHARS = ALPHA + DIGIT + "+-.";
var URI_CHARS    = ALPHA + DIGIT + "-._~:/?#[]@!$&'()*+,;=%";

function isToolName(name) {
  return typeof name === "string" && name.length > 0 && name.length <= TOOL_NAME_MAX &&
    codepointClass.isRunOf(name, TOOL_CHARS, 1);
}

function _hasValidEscapes(uri) {
  for (var at = uri.indexOf("%"); at !== -1; at = uri.indexOf("%", at + 1)) {
    if (!safeBuffer.isHex(uri.slice(at + 1, at + 3), 2)) return false;
  }
  return true;
}

function _uriScheme(uri) {
  var colon = uri.indexOf(":");
  if (colon < 1) return null;
  var scheme = uri.slice(0, colon);
  if (ALPHA.indexOf(scheme.charAt(0)) === -1 || !codepointClass.isRunOf(scheme, SCHEME_CHARS, 1)) return null;
  return scheme;
}

function isResourceUri(uri, opts) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > RESOURCE_URI_MAX) return false;
  if (!codepointClass.isRunOf(uri, URI_CHARS, 1) || !_hasValidEscapes(uri)) return false;
  if (_uriScheme(uri) !== null) return true;
  if (opts && opts.absolute === true) return false;
  var firstSegment = uri.split("/")[0];
  return firstSegment.indexOf(":") === -1;
}

var SCHEMA_DATA_KEYS = Object.freeze(["enum", "const", "default", "examples"]);
var SCHEMA_NAME_KEYS = Object.freeze(["properties", "dependentSchemas", "dependentRequired"]);
var HEADER_TYPES      = Object.freeze({ string: true, integer: true, "boolean": true });
var SCHEMA_ROOT_URI   = "https://mcp-tool-schema.invalid/schema";

function _isObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }

function _own(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }

function _absoluteUri(ref, base, refuse) {
  try { return new URL(ref, base).href; }   // allow:raw-new-url-parse-only — resolves a schema $id/$ref for comparison; the result is never fetched
  catch (_e) { return refuse("'" + ref + "' is not a URI reference"); }
}

function _memberNames(value) {
  if (Array.isArray(value)) return value.flatMap(_memberNames);
  if (!_isObject(value)) return [];
  return Object.keys(value).concat(Object.keys(value).flatMap(function (key) { return _memberNames(value[key]); }));
}

function _namesIn(node) {
  var names = Array.isArray(node.required) ? node.required.slice() : [];
  SCHEMA_NAME_KEYS.forEach(function (key) {
    if (_isObject(node[key])) names = names.concat(Object.keys(node[key]));
  });
  if (_isObject(node.dependentRequired)) names = names.concat(Object.values(node.dependentRequired).flat());
  SCHEMA_DATA_KEYS.forEach(function (key) { names = names.concat(_memberNames(node[key])); });
  return names;
}

function _pointedAt(uri, documents) {
  var hash = uri.indexOf("#");
  var base = hash === -1 ? uri : uri.slice(0, hash);
  if (hash === -1 || !documents.has(base)) return null;
  try {
    var pointer = decodeURIComponent(uri.slice(hash + 1));
    return pointer.charAt(0) === "/" ? { node: jsonPointer.get(documents.get(base), pointer), base: base } : null;
  } catch (_e) { return null; }
}

function compileMessageSchema(schema, label) {
  var compiled = compileSchema(schema, label);
  var name = compiled.nodes.flatMap(_namesIn).find(pick.isPoisonedKey);
  if (name !== undefined) {
    throw new McpError("mcp/bad-tool-schema", label + ": a member called '" + name +
      "' is removed from every message, so a schema cannot use that name");
  }
  return compiled;
}

var OBJECT_KEYWORDS = Object.freeze(["properties", "required", "additionalProperties"]);

function _nameImpliedObjects(node) {
  if (!_isObject(node)) return;
  if (node.type === undefined && OBJECT_KEYWORDS.some(function (key) { return _own(node, key); })) node.type = "object";
  Object.values(node.properties || {}).forEach(_nameImpliedObjects);
  _nameImpliedObjects(node.items);
}

function compileSchema(schema, label, opts) {
  function refuse(why) {
    throw new McpError("mcp/bad-tool-schema", label + ": " + why);
  }
  if (!_isObject(schema)) refuse("schema must be a JSON-Schema-shaped object");
  var copy;
  try {
    copy = safeJson.jsonCopyUnderCap(schema, { maxBytes: C.BYTES.mib(1), maxKeys: MAX_SCHEMA_KEYS, allowProto: true });
  }
  catch (e) { refuse("schema has no usable JSON form (" + e.message + ")"); }

  var refs = [];
  var headers = [];
  var headerNames = Object.create(null);

  function headerSite(node, path) {
    var name = node["x-mcp-header"];
    if (path === null || path.length === 0) {
      refuse("x-mcp-header is allowed only on a property reached through `properties`");
    }
    if (!safeBuffer.isHttpToken(name)) refuse("x-mcp-header must be an HTTP header token");
    if (typeof node.type !== "string" || !_own(HEADER_TYPES, node.type)) {
      refuse("x-mcp-header is allowed only on a string, integer or boolean property");
    }
    if (headerNames[name.toLowerCase()]) refuse("x-mcp-header '" + name + "' is declared twice");
    headerNames[name.toLowerCase()] = true;
    headers.push({ name: name, path: path, type: node.type });
  }

  var nodes = new Set();
  var documents = new Map([[SCHEMA_ROOT_URI, copy]]);

  function walk(node, base, path) {
    if (!_isObject(node) || nodes.has(node)) return;
    nodes.add(node);
    var malformed = jsonSchema._malformedKeyword(node);
    if (malformed !== null) refuse("the value of '" + malformed + "' is not one that keyword allows");
    if (node.$schema !== undefined && node.$schema !== jsonSchema.DIALECT) {
      refuse("$schema must be " + jsonSchema.DIALECT);
    }
    var here = typeof node.$id === "string" ? _absoluteUri(node.$id, base, refuse) : base;
    if (here !== base) documents.set(here.split("#")[0], node);
    ["$ref", "$dynamicRef"].forEach(function (key) {
      if (typeof node[key] === "string") refs.push({ text: node[key], uri: _absoluteUri(node[key], here, refuse) });
    });
    if (_own(node, "x-mcp-header")) headerSite(node, path);
    jsonSchema._eachSubschema(node, function (sub, key, name) {
      walk(sub, here, key === "properties" && path !== null ? path.concat(name) : null);
    });
    walk(node.contentSchema, here, null);
  }
  walk(copy, SCHEMA_ROOT_URI, []);
  for (var r = 0; r < refs.length; r += 1) {
    var target = _pointedAt(refs[r].uri, documents);
    if (target === null) continue;
    if (!_isObject(target.node) && typeof target.node !== "boolean") {
      refuse("$ref '" + refs[r].text + "' points to a value that is not a schema");
    }
    walk(target.node, target.base, null);
  }

  if (opts && opts.impliedObjects) _nameImpliedObjects(copy);
  var rooted = Object.assign({}, copy, {
    $id: typeof copy.$id === "string" ? _absoluteUri(copy.$id, SCHEMA_ROOT_URI, refuse) : SCHEMA_ROOT_URI,
  });
  var known = {};
  known[SCHEMA_ROOT_URI] = rooted;
  var compiled;
  try {
    compiled = jsonSchema.compile(rooted);
    var probe = refs.length === 0 ? { errors: [] } : jsonSchema.compile(
      { allOf: refs.map(function (ref) { return { $ref: ref.uri }; }) },
      { schemas: known, maxErrors: MAX_PROBE_ERRORS }).validate(null);
    probe.errors.forEach(function (e) {
      var site = e.schemaPath.split("/");
      if (e.keyword === "$ref" && site.length === 4 && site[1] === "allOf") {
        refuse("$ref '" + refs[Number(site[2])].text + "' does not resolve inside the schema, and a schema is never fetched");
      }
    });
  } catch (e) {
    if (e instanceof McpError) throw e;
    refuse(e.message);
  }

  return {
    schema:  copy,
    nodes:   Array.from(nodes),
    headers: headers,
    check: function (value) {
      var outcome;
      try { outcome = compiled.validate(value); }
      catch (e) { return "$: " + e.message; }
      if (outcome.valid) return null;
      return outcome.errors.slice(0, MAX_REPORTED_ERRORS).map(function (e) {
        return "$" + e.instancePath + ": " + e.message;
      }).join("; ").slice(0, MAX_ERROR_TEXT);
    },
  };
}

function checkMetadataUrl(url, label) {
  var parsed;
  safeBuffer.assertHeaderSafe(url, label + ": resourceMetadataUrl", McpError, "mcp/bad-opts");
  try { parsed = safeUrl.parse(url, { allowedProtocols: safeUrl.ALLOW_HTTP_ALL }); }
  catch (e) { throw new McpError("mcp/bad-opts", label + ": resourceMetadataUrl is not a usable URL (" + e.message + ")"); }
  if (parsed.protocol !== "https:" && !ssrfGuard.isLoopbackHost(parsed.hostname)) {
    throw new McpError("mcp/bad-opts", label + ": resourceMetadataUrl must be https (http is accepted for a loopback host)");
  }
  return parsed.href;
}

function challenge(fields) {
  var parts = [];
  Object.keys(fields).forEach(function (key) {
    if (fields[key]) parts.push(key + "=" + safeBuffer.quoteString(fields[key]));
  });
  return parts.length > 0 ? "Bearer " + parts.join(", ") : "Bearer";
}

function _hostName(authority) {
  if (typeof authority !== "string") return "";
  if (authority.charAt(0) === "[") return authority.slice(0, authority.indexOf("]") + 1);
  return authority.split(":")[0];
}

function _isHostVerified(req, proxies) {
  var socket = req.socket || {};
  if (typeof socket.remoteAddress === "string" && ssrfGuard._listMatches(proxies, socket.remoteAddress, false)) return true;
  var host = _hostName(requestHelpers.requestHost(req));
  if (ssrfGuard.isLoopbackHost(host)) return true;
  return !ssrfGuard.isLoopbackHost(socket.localAddress) && net.isIP(ssrfGuard.canonicalizeHost(host)) !== 0;
}

function originGuard(opts, onDeny, allowHeaders) {
  function build(siteOrigin) {
    try {
      return cors().create({
        origins:        opts.allowedOrigins || [],
        siteOrigin:     siteOrigin,
        methods:        ["POST"],
        headers:        allowHeaders,
        exposeHeaders:  ["WWW-Authenticate"],
        trustedProxies: opts.trustedProxies,
        onDeny:         onDeny,
      });
    } catch (e) { throw new McpError("mcp/bad-opts", opts.label + ": " + e.message); }
  }
  var check = build(opts.siteOrigin);
  if ([].concat(opts.siteOrigin || []).length > 0) return check;
  var listedOnly = build(UNMATCHED_ORIGIN);
  var proxies = [].concat(opts.trustedProxies || []).map(ssrfGuard._canonicalListEntry);

  return function (req, res, next) {
    (_isHostVerified(req, proxies) ? check : listedOnly)(req, res, next);
  };
}

function sentMoreThan(req, maxBytes) {
  return Number(req.headers && req.headers["content-length"]) > maxBytes ||
    bodyParser()._receivedBytes(req) > maxBytes;
}

module.exports = {
  sentMoreThan:     sentMoreThan,
  MODERN_VERSION:   MODERN_VERSION,
  LEGACY_VERSIONS:  LEGACY_VERSIONS,
  META:             META,
  CODES:            CODES,
  isToolName:       isToolName,
  isResourceUri:    isResourceUri,
  compileSchema:    compileSchema,
  compileMessageSchema: compileMessageSchema,
  checkMetadataUrl: checkMetadataUrl,
  challenge:        challenge,
  originGuard:      originGuard,
};
