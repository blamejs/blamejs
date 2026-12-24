// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     b.mcp.server
 * @nav        AI
 * @title      MCP Server
 * @order      510
 * @featured   true
 *
 * @intro
 *   A Model Context Protocol server built from tool, resource and prompt
 *   definitions. One server object serves HTTP and stdio clients at the
 *   same time.
 *
 *   It speaks MCP 2026-07-28, in which every request carries its own
 *   protocol version, and the revisions 2025-11-25 and 2025-06-18, in which
 *   a client opens with `initialize`. Over HTTP the server keeps no session
 *   in either case.
 *
 *   The server implements `server/discover`, `tools/list`, `tools/call`,
 *   `resources/list`, `resources/templates/list`, `resources/read`,
 *   `prompts/list`, `prompts/get`, `subscriptions/listen`, `initialize` and
 *   `ping`, plus progress and cancellation notifications.
 *
 *   It does not implement `input_required` results (server requests for
 *   elicitation, sampling or roots), `completion/complete`, logging
 *   notifications, the tasks extension, the standalone GET stream,
 *   `resources/subscribe`, or the HTTP+SSE transport of 2024-11-05. It does
 *   not advertise a capability for any of them.
 *
 * @card
 *   Model Context Protocol server: tools, resources and prompts over Streamable HTTP and stdio, with bearer scopes, Origin checks, schema-checked arguments and bounded handlers.
 */

var nodeTypes      = require("node:util").types;
var C              = require("./constants");
var auditEmit      = require("./audit-emit");
var codepointClass = require("./codepoint-class");
var jsonRpc        = require("./json-rpc");
var lazyRequire    = require("./lazy-require");
var mcpProtocol    = require("./mcp-protocol");
var numericBounds  = require("./numeric-bounds");
var pick           = require("./pick");
var requestHelpers = require("./request-helpers");
var safeAsync      = require("./safe-async");
var safeBuffer     = require("./safe-buffer");
var safeJson       = require("./safe-json");
var uriTemplate    = require("./uri-template");
var validateOpts   = require("./validate-opts");
var { McpError }   = require("./framework-error");

var mcp = lazyRequire(function () { return require("./mcp"); });
var sse = lazyRequire(function () { return require("./sse"); });

var RPC            = jsonRpc.CODES;
var META           = mcpProtocol.META;
var STATUS         = C.HTTP.STATUS;
var CACHE_SCOPES   = Object.freeze(["public", "private"]);
var PROMPT_ROLES   = Object.freeze(["user", "assistant"]);
var BASE64_HEADER_PREFIX = "=?base64?";
var BASE64_HEADER_SUFFIX = "?=";
var NEWLINE        = 0x0A;
var H2_INTERNAL_ERROR = 0x02;
var MAX_ABANDONED_FACTOR   = 4;
var MAX_SUBSCRIPTION_URIS  = 100;
var MAX_IDENTIFIER_BYTES   = C.BYTES.kib(4);
var MAX_CURSOR_LENGTH      = 64;
var PAGE_OVERHEAD          = MAX_CURSOR_LENGTH * 2;
var MAX_PROGRESS_MESSAGE   = 1024;
var MAX_TIMER_MS           = 0x7FFFFFFF;
var MAX_STREAM_BACKLOG     = C.BYTES.mib(4);
var MAX_STDIO_BACKLOG      = C.BYTES.mib(32);

var DEFAULT_LIMITS = Object.freeze({
  requestBytes:       C.BYTES.mib(1),
  resultBytes:        C.BYTES.kib(256),
  pageSize:           100,
  concurrency:        16,
  handlerTimeoutMs:   C.TIME.seconds(10),
  subscriptions:      8,
  subscriptionIdleMs: C.TIME.minutes(30),
  stallTimeoutMs:     C.TIME.seconds(30),
});

var LIMIT_CEILINGS = Object.freeze({
  requestBytes:       C.BYTES.mib(1),
  resultBytes:        C.BYTES.kib(1000),
  handlerTimeoutMs:   MAX_TIMER_MS,
  subscriptionIdleMs: MAX_TIMER_MS,
  stallTimeoutMs:     MAX_TIMER_MS,
});

function _isObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }

function _own(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }

function _badOpts(message) { return new McpError("mcp/bad-opts", message); }

class RpcFailure extends Error {
  constructor(message, rpc) {
    super(message);
    this.rpc = rpc;
  }
}

function _rpcError(code, message, extra) {
  return new RpcFailure(message, Object.assign({ code: code }, extra || {}));
}

function _isLongIdentifier(value) {
  return typeof value === "string" &&
    (value.length > MAX_IDENTIFIER_BYTES || Buffer.byteLength(JSON.stringify(value), "utf8") > MAX_IDENTIFIER_BYTES);
}

function _longId(response) {
  return {
    failure: {
      message: jsonRpc.error(undefined, RPC.INVALID_REQUEST, "The request id exceeds " + MAX_IDENTIFIER_BYTES + " bytes as JSON"),
      status:  STATUS.BAD_REQUEST,
    },
    response: response,
  };
}

class HandlerTimeout extends McpError {}

var OVERSIZED = Object.freeze({});

function _failureOf(thrown) {
  try {
    if (thrown instanceof RpcFailure || thrown instanceof HandlerTimeout) return thrown;
  } catch (_e) { /* a revoked proxy has no prototype to read */ }
  var code = jsonRpc.thrownMember(thrown, "code");
  return { code: typeof code === "string" ? code : null, message: jsonRpc.thrownText(thrown) };
}

function _strictUtf8(bytes) {
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch (_e) { return null; }
}

function _limits(given) {
  validateOpts.optionalPlainObject(given, "mcp.server.create: limits", McpError, "mcp/bad-opts");
  validateOpts.checkOrThrow(given, Object.keys(DEFAULT_LIMITS), "mcp.server.create: limits", McpError, "mcp/bad-opts");
  if (given) _refuseNull(given, "mcp.server.create: limits", "mcp/bad-opts");
  var out = {};
  Object.keys(DEFAULT_LIMITS).forEach(function (name) {
    var value = given ? given[name] : undefined;
    numericBounds.requirePositiveFiniteIntIfPresent(value, "mcp.server.create: limits." + name, McpError, "mcp/bad-opts");
    if (_own(LIMIT_CEILINGS, name) && value > LIMIT_CEILINGS[name]) {
      throw _badOpts("mcp.server.create: limits." + name + " must be at most " + LIMIT_CEILINGS[name]);
    }
    out[name] = value === undefined ? DEFAULT_LIMITS[name] : value;
  });
  return out;
}

function _cache(given) {
  validateOpts.optionalPlainObject(given, "mcp.server.create: cache", McpError, "mcp/bad-opts");
  validateOpts.checkOrThrow(given, ["ttlMs", "scope"], "mcp.server.create: cache", McpError, "mcp/bad-opts");
  if (given) _refuseNull(given, "mcp.server.create: cache", "mcp/bad-opts");
  var ttlMs = given && given.ttlMs !== undefined ? given.ttlMs : 0;
  var scope = given && given.scope !== undefined ? given.scope : "private";
  numericBounds.requireNonNegativeFiniteIntIfPresent(ttlMs, "mcp.server.create: cache.ttlMs", McpError, "mcp/bad-opts");
  if (CACHE_SCOPES.indexOf(scope) === -1) {
    throw _badOpts("mcp.server.create: cache.scope must be \"public\" or \"private\"");
  }
  return { ttlMs: ttlMs, scope: scope };
}

function _definitions(list, label) {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) throw _badOpts(label + " must be an array");
  return list;
}

function _refuseNull(obj, label, code) {
  Object.keys(obj).forEach(function (member) {
    if (obj[member] === null) throw new McpError(code, label + "." + member + " must not be null; leave it out");
  });
}

function _describe(def, allowed, label, handlerName) {
  validateOpts.requireObject(def, label, McpError, "mcp/bad-definition");
  _refuseNull(def, label, "mcp/bad-definition");
  validateOpts.checkOrThrow(def, allowed.concat(["name", "title", "description", "scopes", handlerName]),
    label, McpError, "mcp/bad-definition");
  validateOpts.requireNonEmptyString(def.name, label + ".name", McpError, "mcp/bad-definition");
  validateOpts.optionalNonEmptyString(def.title, label + ".title", McpError, "mcp/bad-definition");
  validateOpts.optionalNonEmptyString(def.description, label + ".description", McpError, "mcp/bad-definition");
  if (typeof def[handlerName] !== "function") {
    throw new McpError("mcp/bad-definition", label + "." + handlerName + " must be a function");
  }
  var wire = { name: def.name };
  if (def.title !== undefined) wire.title = def.title;
  if (def.description !== undefined) wire.description = def.description;
  return {
    wire: wire,
    run:  def[handlerName],
    capability: def.scopes === undefined ? null : mcp().capability.create(def.scopes),
  };
}

function _isString(value) { return typeof value === "string"; }

function _isBoolean(value) { return typeof value === "boolean"; }

var TOOL_ANNOTATIONS = new Map([["title", _isString], ["readOnlyHint", _isBoolean], ["destructiveHint", _isBoolean],
  ["idempotentHint", _isBoolean], ["openWorldHint", _isBoolean]]);
var CONTENT_ANNOTATIONS = new Map([
  ["audience", function (value) {
    return Array.isArray(value) && value.every(function (role) { return PROMPT_ROLES.indexOf(role) !== -1; });
  }],
  ["priority", function (value) { return typeof value === "number" && value >= 0 && value <= 1; }],
  ["lastModified", _isString],
]);
var LINK_MEMBERS = new Map([["title", _isString], ["description", _isString], ["mimeType", _isString], ["size", Number.isFinite]]);
var CONTENTS_MEMBERS = new Map([["mimeType", _isString]]);

function _badMember(given, rules) {
  return Array.from(rules.keys()).find(function (name) {
    return given[name] !== undefined && !rules.get(name)(given[name]);
  });
}

function _annotations(given, wire, label, rules) {
  if (given === undefined) return;
  validateOpts.optionalPlainObject(given, label + ".annotations", McpError, "mcp/bad-definition");
  _refuseNull(given, label + ".annotations", "mcp/bad-definition");
  var bad = _badMember(given, rules);
  if (bad !== undefined) {
    throw new McpError("mcp/bad-definition", label + ".annotations." + bad + " has a value the protocol does not allow");
  }
  wire.annotations = safeJson.jsonCopyUnderCap(given, {});
}

function _uniqueMap(entries, keyOf, label) {
  var map = new Map();
  entries.forEach(function (entry) {
    var key = keyOf(entry);
    if (map.has(key)) throw new McpError("mcp/bad-definition", label + ": '" + key + "' is defined twice");
    map.set(key, entry);
  });
  return map;
}

function _compileTool(def, index) {
  var label = "mcp.server.create: tools[" + index + "]";
  var tool = _describe(def, ["inputSchema", "outputSchema", "annotations"], label, "handler");
  if (!mcpProtocol.isToolName(def.name)) {
    throw new McpError("mcp/bad-definition",
      label + ".name must be 1 to 128 ASCII letters, digits, '_', '-' or '.'");
  }
  validateOpts.requireNonEmptyString(def.description, label + ".description", McpError, "mcp/bad-definition");
  label += " ('" + def.name + "')";
  tool.input = mcpProtocol.compileMessageSchema(def.inputSchema, label + ".inputSchema");
  if (tool.input.schema.type !== "object") {
    throw new McpError("mcp/bad-tool-schema", label + ".inputSchema must have type \"object\" at its root");
  }
  tool.wire.inputSchema = tool.input.schema;
  tool.output = def.outputSchema === undefined ? null
    : mcpProtocol.compileMessageSchema(def.outputSchema, label + ".outputSchema");
  if (tool.output) tool.wire.outputSchema = tool.output.schema;
  _annotations(def.annotations, tool.wire, label, TOOL_ANNOTATIONS);
  tool.readOnly = !!def.annotations && def.annotations.readOnlyHint === true;
  tool.legacyWire = tool.wire;
  if (tool.output && tool.output.schema.type !== "object") {
    tool.legacyWire = Object.assign({}, tool.wire);
    delete tool.legacyWire.outputSchema;
  }
  return tool;
}

function _compileResource(def, index) {
  var label = "mcp.server.create: resources[" + index + "]";
  var resource = _describe(def, ["uri", "mimeType", "annotations"], label, "read");
  if (!mcpProtocol.isResourceUri(def.uri, { absolute: true })) {
    throw new McpError("mcp/bad-definition", label + ".uri must be an absolute URI of at most 2048 characters");
  }
  validateOpts.optionalNonEmptyString(def.mimeType, label + ".mimeType", McpError, "mcp/bad-definition");
  resource.wire.uri = def.uri;
  resource.mimeType = def.mimeType;
  if (def.mimeType !== undefined) resource.wire.mimeType = def.mimeType;
  _annotations(def.annotations, resource.wire, label, CONTENT_ANNOTATIONS);
  return resource;
}

function _compileTemplate(def, index) {
  var label = "mcp.server.create: resourceTemplates[" + index + "]";
  var template = _describe(def, ["uriTemplate", "mimeType", "annotations"], label, "read");
  validateOpts.requireNonEmptyString(def.uriTemplate, label + ".uriTemplate", McpError, "mcp/bad-definition");
  validateOpts.optionalNonEmptyString(def.mimeType, label + ".mimeType", McpError, "mcp/bad-definition");
  template.parts = _templateParts(def.uriTemplate, label + ".uriTemplate");
  template.wire.uriTemplate = def.uriTemplate;
  template.mimeType = def.mimeType;
  if (def.mimeType !== undefined) template.wire.mimeType = def.mimeType;
  _annotations(def.annotations, template.wire, label, CONTENT_ANNOTATIONS);
  return template;
}

var NEVER_IN_A_VALUE = "/:?#@$&+,;=";

function _templateParts(text, label) {
  function refuse(why) { throw new McpError("mcp/bad-definition", label + ": " + why); }
  var sample = {};
  var parts = [];
  var at = 0;
  while (at < text.length) {
    var open = text.indexOf("{", at);
    if (open === -1) { parts.push({ literal: text.slice(at) }); break; }
    var close = text.indexOf("}", open);
    var name = close === -1 ? "" : text.slice(open + 1, close);
    if (!codepointClass.isRunOf(name, codepointClass.ASCII_ALNUM + "_", 1) || _own(Object.prototype, name)) {
      refuse("only simple {name} expressions are supported");
    }
    if (_own(sample, name)) refuse("the variable '" + name + "' appears twice");
    if (open === at) refuse("a literal must precede each expression");
    var literal = text.slice(at, open);
    if (parts.length > 0 && codepointClass.indexOfAny(literal, NEVER_IN_A_VALUE) === -1) {
      refuse("the text between two expressions must contain one of " + NEVER_IN_A_VALUE.split("").join(" ") +
        ", because '" + literal + "' can also occur inside a value");
    }
    sample[name] = "x";
    parts.push({ literal: literal }, { name: name });
    at = close + 1;
  }
  if (Object.keys(sample).length === 0) refuse("the template has no expression; declare it as a resource");
  var expanded;
  try { expanded = uriTemplate.expand(text, sample); }
  catch (e) { refuse(e.message); }
  if (!mcpProtocol.isResourceUri(expanded, { absolute: true })) refuse("must expand to an absolute URI");
  return parts;
}

function _variableEnd(parts, index, uri, at) {
  var next = parts[index + 1];
  if (next === undefined) return uri.length;
  if (index + 2 === parts.length) return uri.endsWith(next.literal) ? uri.length - next.literal.length : -1;
  return uri.indexOf(next.literal, at);
}

function _matchTemplate(parts, uri) {
  var values = Object.create(null);
  var at = 0;
  for (var i = 0; i < parts.length; i += 1) {
    if (parts[i].literal !== undefined) {
      if (!uri.startsWith(parts[i].literal, at)) return null;
      at += parts[i].literal.length;
      continue;
    }
    var end = _variableEnd(parts, i, uri, at);
    if (end < at) return null;
    var raw = uri.slice(at, end);
    if (codepointClass.indexOfAny(raw, NEVER_IN_A_VALUE + "[]") !== -1) return null;
    try { values[parts[i].name] = decodeURIComponent(raw); }
    catch (_e) { return null; }
    if (codepointClass.firstControlCharOffset(values[parts[i].name], { forbidTab: true }) !== -1) return null;
    at = end;
  }
  return at === uri.length ? values : null;
}

function _compilePrompt(def, index) {
  var label = "mcp.server.create: prompts[" + index + "]";
  var prompt = _describe(def, ["arguments"], label, "get");
  prompt.args = _definitions(def.arguments, label + ".arguments").map(function (arg, n) {
    var where = label + ".arguments[" + n + "]";
    validateOpts.requireObject(arg, where, McpError, "mcp/bad-definition");
    _refuseNull(arg, where, "mcp/bad-definition");
    validateOpts.checkOrThrow(arg, ["name", "title", "description", "required"], where, McpError, "mcp/bad-definition");
    validateOpts.requireNonEmptyString(arg.name, where + ".name", McpError, "mcp/bad-definition");
    if (pick.isPoisonedKey(arg.name)) {
      throw new McpError("mcp/bad-definition", where + ".name: '" + arg.name + "' is removed from every message");
    }
    validateOpts.optionalNonEmptyString(arg.title, where + ".title", McpError, "mcp/bad-definition");
    validateOpts.optionalNonEmptyString(arg.description, where + ".description", McpError, "mcp/bad-definition");
    validateOpts.optionalBoolean(arg.required, where + ".required", McpError, "mcp/bad-definition");
    return Object.assign({}, arg);
  });
  prompt.argMap = _uniqueMap(prompt.args, function (arg) { return arg.name; }, label + ".arguments");
  if (prompt.args.length > 0) prompt.wire.arguments = prompt.args;
  return prompt;
}

function _byName(entry) { return entry.wire.name; }

function _compileTools(list) {
  return _uniqueMap(_definitions(list, "mcp.server.create: tools").map(_compileTool), _byName, "mcp.server.create: tools");
}

function _grantedScopes(claims) {
  var granted = [];
  if (!_isObject(claims)) return granted;
  [claims.scope, claims.scp, claims.scopes].forEach(function (value) {
    if (typeof value === "string") granted = granted.concat(value.split(" "));
    else if (Array.isArray(value)) granted = granted.concat(value);
  });
  return granted;
}

function _toolError(text) {
  return { content: [{ type: "text", text: text }], isError: true };
}

function _checkCompleteResult(value, label) {
  if (!_isObject(value)) throw new McpError("mcp/bad-handler-result", label + " did not return an object");
  if (value.resultType !== undefined && value.resultType !== "complete") {
    throw new McpError("mcp/bad-handler-result",
      label + " returned resultType '" + value.resultType + "'; this server returns only complete results");
  }
  if (value._meta !== undefined && !_isObject(value._meta)) {
    throw new McpError("mcp/bad-handler-result", label + " returned a _meta that is not an object");
  }
}

function _isBinary(block) { return safeBuffer.isCanonicalBase64(block.data) && typeof block.mimeType === "string"; }

var BLOCK_RULES = new Map(Object.entries({
  text:          { needs: "text", holds: function (block) { return typeof block.text === "string"; } },
  image:         { needs: "base64 data and mimeType", holds: _isBinary },
  audio:         { needs: "base64 data and mimeType", holds: _isBinary },
  resource_link: { needs: "an absolute uri and a name", holds: function (block) {
    return mcpProtocol.isResourceUri(block.uri, { absolute: true }) && typeof block.name === "string";
  } },
  resource:      { needs: "a resource with an absolute uri and either text or a base64 blob", holds: function (block) {
    var held = block.resource;
    if (!_isObject(held) || !mcpProtocol.isResourceUri(held.uri, { absolute: true })) return false;
    return typeof held.text === "string" ? held.blob === undefined
      : held.text === undefined && safeBuffer.isCanonicalBase64(held.blob);
  } },
}));

function _checkBlock(block, label) {
  var rule = _isObject(block) ? BLOCK_RULES.get(block.type) : undefined;
  if (rule === undefined) {
    throw new McpError("mcp/bad-handler-result", label + " returned a content block of an unknown type");
  }
  if (!rule.holds(block)) {
    throw new McpError("mcp/bad-handler-result",
      label + " returned a '" + block.type + "' content block without " + rule.needs);
  }
  ["annotations", "_meta"].forEach(function (member) {
    if (block[member] !== undefined && !_isObject(block[member])) {
      throw new McpError("mcp/bad-handler-result", label + " returned a content block whose " + member + " is not an object");
    }
  });
  var bad = (block.annotations && _badMember(block.annotations, CONTENT_ANNOTATIONS)) ||
    (block.type === "resource_link" && _badMember(block, LINK_MEMBERS)) ||
    (block.type === "resource" && _badMember(block.resource, CONTENTS_MEMBERS));
  if (bad) {
    throw new McpError("mcp/bad-handler-result",
      label + " returned a '" + block.type + "' content block whose " + bad + " has a value the protocol does not allow");
  }
}

function _resourceContents(value, resource, uri, maxBytes) {
  if (typeof value === "string") value = { text: value };
  else if (nodeTypes.isUint8Array(value)) value = { blob: safeBuffer.toBuffer(value).toString("base64") };
  var list = _isObject(value) && Array.isArray(value.contents) ? value.contents : [value];
  var contents = [];
  var bytes = 0;
  for (var i = 0; i < list.length; i += 1) {
    var item = _oneContent(list[i], resource, uri);
    bytes += item.uri.length + Buffer.byteLength(item.text === undefined ? item.blob : item.text, "utf8");
    if (bytes > maxBytes) return OVERSIZED;
    contents.push(item);
  }
  return contents;
}

function _oneContent(item, resource, uri) {
  if (!_isObject(item) || (typeof item.text === "string") === (typeof item.blob === "string")) {
    throw new McpError("mcp/bad-handler-result", "resource '" + uri + "' must return text or blob contents");
  }
  var out = { uri: item.uri === undefined ? uri : item.uri };
  if (!mcpProtocol.isResourceUri(out.uri, { absolute: true })) {
    throw new McpError("mcp/bad-handler-result", "resource '" + uri + "' returned contents whose uri is not an absolute URI");
  }
  var mimeType = typeof item.mimeType === "string" ? item.mimeType : resource.mimeType;
  if (mimeType !== undefined) out.mimeType = mimeType;
  if (typeof item.text === "string") out.text = item.text;
  else if (safeBuffer.isCanonicalBase64(item.blob)) out.blob = item.blob;
  else throw new McpError("mcp/bad-handler-result", "resource '" + uri + "' returned a blob that is not base64");
  if (_isObject(item._meta)) out._meta = item._meta;
  return out;
}

function _promptMessages(value, name) {
  _checkCompleteResult(value, "prompt '" + name + "'");
  if (!Array.isArray(value.messages)) {
    throw new McpError("mcp/bad-handler-result", "prompt '" + name + "' must return a messages array");
  }
  value.messages.forEach(function (message) {
    if (!_isObject(message) || PROMPT_ROLES.indexOf(message.role) === -1) {
      throw new McpError("mcp/bad-handler-result", "prompt '" + name + "' returned a message with an unknown role");
    }
    _checkBlock(message.content, "prompt '" + name + "'");
  });
  return value.messages;
}

function _core(opts) {
  var limits = _limits(opts.limits);
  var cache = _cache(opts.cache);
  var emit = opts.audit === false ? function () {} : auditEmit.emit;
  var serverInfo = { name: opts.name, version: opts.version };
  var sanitizeOpts = Object.assign({ maxTextBytes: limits.resultBytes }, opts.sanitize || {});
  mcp().toolResult.sanitize({ content: [] }, sanitizeOpts);

  var tools = _compileTools(opts.tools);
  var resources = _uniqueMap(_definitions(opts.resources, "mcp.server.create: resources").map(_compileResource),
    function (r) { return r.wire.uri; }, "mcp.server.create: resources");
  var templates = _uniqueMap(
    _definitions(opts.resourceTemplates, "mcp.server.create: resourceTemplates").map(_compileTemplate),
    function (t) { return t.wire.uriTemplate; }, "mcp.server.create: resourceTemplates");
  var prompts = _uniqueMap(_definitions(opts.prompts, "mcp.server.create: prompts").map(_compilePrompt),
    _byName, "mcp.server.create: prompts");
  var bodyBytes = limits.resultBytes - safeJson.measureBytes(_complete(_cacheable({}, "private"), false)).bytes;
  var required = Math.max(PAGE_OVERHEAD, safeJson.measureBytes(_toolError(_tooLarge() + ".")).bytes,
    safeJson.measureBytes(_discovery({
      tools: { listChanged: true }, resources: { subscribe: true }, prompts: {},
    })).bytes);
  if (bodyBytes < required) {
    throw _badOpts("mcp.server.create: limits.resultBytes must be at least " + (limits.resultBytes - bodyBytes + required) +
      " for this server's name, version and instructions");
  }
  [tools, resources, templates, prompts].forEach(_measureDefinitions);

  function _measureDefinitions(map) {
    map.forEach(function (entry, key) {
      entry.bytes = safeJson.measureBytes(entry.wire).bytes;
      if (entry.bytes > bodyBytes - PAGE_OVERHEAD) {
        throw new McpError("mcp/bad-definition", "mcp.server.create: the definition of '" + key + "' is " + entry.bytes +
          " bytes and does not fit in limits.resultBytes (" + limits.resultBytes + ")");
      }
    });
  }

  var has = {
    tools:     Array.isArray(opts.tools),
    resources: Array.isArray(opts.resources) || Array.isArray(opts.resourceTemplates),
    prompts:   Array.isArray(opts.prompts),
  };
  var generation = 0;
  var active = 0;
  var abandoned = 0;
  var closing = false;
  var running = new Set();
  var subscriptions = new Set();
  var legacyListeners = new Set();
  var toolConstraints = [];

  function _scrub(result) {
    var clean = mcp().toolResult.sanitize(result, sanitizeOpts);
    if (clean.issues.length > 0) {
      emit("mcp.server.output_flagged", { issues: clean.issues.length, first: clean.issues[0].kind });
    }
    delete clean.issues;
    return clean;
  }

  function _scrubWhole(result) {
    var clean = _scrub(result);
    if (clean.content.length !== result.content.length) {
      throw new McpError("mcp/tool-output-refused", "part of the content was removed");
    }
    return clean;
  }

  function _scrubMessage(message) {
    try { return _scrub({ content: [{ type: "text", text: message }] }).content[0].text; }
    catch (_e) {
      emit("mcp.server.output_flagged", { target: "progress message" }, "denied");
      return undefined;
    }
  }

  function _requireScopes(entry, call, what) {
    if (entry.capability === null || entry.capability.satisfiedBy(_grantedScopes(call.claims))) return;
    emit("mcp.server.scope_denied", { target: what, required: entry.capability.scopes }, "denied");
    throw _rpcError(RPC.INVALID_REQUEST, "Insufficient scope", {
      data: { requiredScopes: entry.capability.scopes }, status: STATUS.FORBIDDEN, scopes: entry.capability.scopes,
    });
  }

  function _progressReporter(call, token, isLive) {
    var last = -Infinity;
    return function reportProgress(progress, total, message) {
      if (token === undefined || !isLive() || typeof call.notify !== "function") return false;
      if (typeof progress !== "number" || !isFinite(progress) || progress <= last) return false;
      var params = { progressToken: token, progress: progress };
      if (typeof total === "number" && isFinite(total)) params.total = total;
      var shown = typeof message === "string" ? _scrubMessage(message.slice(0, MAX_PROGRESS_MESSAGE)) : undefined;
      if (shown !== undefined) params.message = shown;
      if (call.notify(jsonRpc.notification("notifications/progress", params), { droppable: true }) === false) return false;
      last = progress;
      return true;
    };
  }

  async function _invoke(start, call, token) {
    if (closing) throw _rpcError(RPC.INTERNAL_ERROR, "Server is closing", { status: STATUS.SERVICE_UNAVAILABLE });
    if (active >= limits.concurrency || abandoned >= limits.concurrency * MAX_ABANDONED_FACTOR) {
      emit("mcp.server.busy", { active: active, abandoned: abandoned }, "denied");
      throw _rpcError(RPC.INTERNAL_ERROR, "Server is at capacity", { status: STATUS.SERVICE_UNAVAILABLE });
    }
    var controller = new AbortController();
    var live = true;
    var settled = false;
    var graceTimer = null;
    var givenUp = false;
    function onCallerAbort() { controller.abort(new McpError("mcp/canceled", "the request was canceled")); }
    function onSettled() {
      settled = true;
      if (graceTimer) clearTimeout(graceTimer);
      if (givenUp) abandoned -= 1;
      else active -= 1;
    }
    active += 1;
    running.add(controller);
    if (call.signal) {
      if (call.signal.aborted) onCallerAbort();
      else call.signal.addEventListener("abort", onCallerAbort, { once: true });
    }
    var ctx = Object.freeze({
      claims:         call.claims || null,
      signal:         controller.signal,
      clientInfo:     call.clientInfo || null,
      reportProgress: _progressReporter(call, token, function () { return live && !controller.signal.aborted; }),
    });
    var work = Promise.resolve().then(function () {
      if (controller.signal.aborted) throw controller.signal.reason;
      return start(ctx);
    });
    work.then(onSettled, onSettled);
    try {
      return await safeAsync.withTimeout(work, limits.handlerTimeoutMs, { signal: controller.signal });
    } catch (e) {
      if (settled) throw e;
      if (controller.signal.aborted) throw controller.signal.reason;
      var timeout = new HandlerTimeout("mcp/handler-timeout", "timed out after " + limits.handlerTimeoutMs + " ms");
      controller.abort(timeout);
      throw timeout;
    } finally {
      live = false;
      running.delete(controller);
      if (call.signal) call.signal.removeEventListener("abort", onCallerAbort);
      if (!settled) {
        graceTimer = setTimeout(function () {
          givenUp = true;
          active -= 1;
          abandoned += 1;
          emit("mcp.server.handler_abandoned", { abandoned: abandoned }, "failure");
        }, limits.handlerTimeoutMs);
        graceTimer.unref();
      }
    }
  }

  function _handlerFailure(thrown, what, call) {
    var e = _failureOf(thrown);
    if (e instanceof RpcFailure) return e;
    if (call.signal && call.signal.aborted) return new McpError("mcp/canceled", "the request was canceled");
    emit("mcp.server.handler_failed", { target: what, code: e.code, error: safeBuffer.previewText(e.message) }, "failure");
    if (closing) return _rpcError(RPC.INTERNAL_ERROR, "Server is closing", { status: STATUS.SERVICE_UNAVAILABLE });
    if (e instanceof HandlerTimeout) return _rpcError(RPC.INTERNAL_ERROR, "The request " + e.message);
    if (e.code === "mcp/tool-output-refused") {
      return _rpcError(RPC.INTERNAL_ERROR, "The content was refused by the server's output policy");
    }
    return _rpcError(RPC.INTERNAL_ERROR, "Internal error");
  }

  function _withinResultCap(value) {
    return !safeJson.measureBytes(value, { limit: bodyBytes }).exceeded;
  }

  function _copyWithinCap(value) {
    try { return safeJson.jsonCopyUnderCap(value, { maxBytes: limits.resultBytes }); }
    catch (e) {
      if (jsonRpc.thrownMember(e, "code") === "json/too-large") return OVERSIZED;
      throw e;
    }
  }

  function _tooLarge() { return "The result exceeds the server's " + limits.resultBytes + "-byte limit"; }

  function _finishToolResult(value, tool, call) {
    var label = "tool '" + tool.wire.name + "'";
    if (_isObject(value)) value = _copyWithinCap(value);
    if (value === OVERSIZED) return _toolError(_tooLarge() + ".");
    _checkCompleteResult(value, label);
    if (value.content !== undefined && !Array.isArray(value.content)) {
      throw new McpError("mcp/bad-handler-result", label + " returned content that is not an array");
    }
    if (value.content === undefined && value.structuredContent === undefined) {
      throw new McpError("mcp/bad-handler-result", label + " returned neither content nor structuredContent");
    }
    (value.content || []).forEach(function (block) { _checkBlock(block, label); });
    var picked = { content: value.content || [], isError: value.isError === true };
    if (value.structuredContent !== undefined) picked.structuredContent = value.structuredContent;
    if (value._meta !== undefined) picked._meta = value._meta;
    var result = _scrub(picked);
    result.content.forEach(function (block) { _checkBlock(block, label); });
    if (tool.output && !result.isError) {
      var problem = result.structuredContent === undefined
        ? "structuredContent is missing" : tool.output.check(result.structuredContent);
      if (problem) throw new McpError("mcp/bad-handler-result", label + " does not match its outputSchema: " + problem);
    }
    var asText = value.content === undefined || (call.legacy && !_isObject(result.structuredContent));
    if (result.structuredContent !== undefined && asText) {
      var json = JSON.stringify(result.structuredContent);
      var mirror = _scrub({ content: [{ type: "text", text: json }] }).content;
      if (mirror.length !== 1 || mirror[0].text !== json) {
        throw new McpError("mcp/tool-output-refused", "structuredContent has no whole text form under the output policy");
      }
      if (!result.content.some(function (block) { return block.type === "text" && block.text === json; })) {
        result.content.push(mirror[0]);
      }
    }
    if (call.legacy && !_isObject(result.structuredContent)) delete result.structuredContent;
    if (!result.isError) delete result.isError;
    return _withinResultCap(result) ? result : _toolError(_tooLarge() + ".");
  }

  async function _callTool(params, call) {
    var tool = typeof params.name === "string" ? tools.get(params.name) : undefined;
    if (!tool) throw _rpcError(RPC.INVALID_PARAMS, "Unknown tool");
    _requireScopes(tool, call, params.name);
    var args = params.arguments === undefined ? {} : params.arguments;
    if (!_isObject(args)) throw _rpcError(RPC.INVALID_PARAMS, "params.arguments must be an object");
    var problem = tool.input.check(args);
    if (problem) {
      var report = _toolError("Invalid arguments. " + problem);
      return _withinResultCap(report) ? report : _toolError("Invalid arguments.");
    }
    try {
      var value = await _invoke(function (ctx) { return tool.run(args, ctx); }, call, call.progressToken);
      var result = _finishToolResult(value, tool, call);
      emit("mcp.server.tool_call", { tool: params.name, isError: result.isError === true });
      return result;
    } catch (thrown) {
      var e = _failureOf(thrown);
      var failure = _handlerFailure(e, params.name, call);
      if (!failure.rpc || failure.rpc.status || e instanceof RpcFailure) throw failure;
      if (e instanceof HandlerTimeout) return _toolError("The tool " + e.message + ".");
      if (e.code === "mcp/tool-output-refused") {
        return _toolError("The tool's result was refused by the server's output policy.");
      }
      return _toolError("The tool failed.");
    }
  }

  function _findResource(uri) {
    var exact = resources.get(uri);
    if (exact) return { entry: exact, start: function (ctx) { return exact.run(ctx); } };
    var found = null;
    templates.forEach(function (template) {
      var values = found === null ? _matchTemplate(template.parts, uri) : null;
      if (values) found = { entry: template, start: function (ctx) { return template.run(values, ctx); } };
    });
    return found;
  }

  async function _readResource(params, call) {
    var uri = params.uri;
    if (!mcpProtocol.isResourceUri(uri, { absolute: true })) {
      throw _rpcError(RPC.INVALID_PARAMS, "params.uri must be an absolute URI");
    }
    var missing = _rpcError(call.legacy ? mcpProtocol.CODES.LEGACY_NOT_FOUND : RPC.INVALID_PARAMS,
      "Resource not found", { data: { uri: uri } });
    var found = _findResource(uri);
    if (!found) throw missing;
    _requireScopes(found.entry, call, uri);
    try {
      var value = await _invoke(found.start, call, call.progressToken);
      if (value === null || value === undefined) throw missing;
      if (nodeTypes.isUint8Array(value) && Math.ceil(value.length / 3) * 4 > limits.resultBytes) {
        throw _rpcError(RPC.INTERNAL_ERROR, _tooLarge());
      }
      var contents = _resourceContents(value, found.entry, uri, limits.resultBytes);
      var result = contents === OVERSIZED ? OVERSIZED : _copyWithinCap({ contents: contents });
      if (result === OVERSIZED) throw _rpcError(RPC.INTERNAL_ERROR, _tooLarge());
      result.contents = _scrubWhole({
        content: result.contents.map(function (item) { return { type: "resource", resource: item }; }),
      }).content.map(function (block) { return block.resource; });
      if (!_withinResultCap(result)) throw _rpcError(RPC.INTERNAL_ERROR, _tooLarge());
      emit("mcp.server.resource_read", { uri: uri });
      return _cacheable(result, found.entry.capability ? "private" : cache.scope);
    } catch (e) { throw _handlerFailure(e, uri, call); }
  }

  function _promptArguments(prompt, given) {
    if (given === undefined) given = {};
    if (!_isObject(given)) throw _rpcError(RPC.INVALID_PARAMS, "params.arguments must be an object");
    Object.keys(given).forEach(function (name) {
      if (!prompt.argMap.has(name)) throw _rpcError(RPC.INVALID_PARAMS, "Unknown prompt argument");
      if (typeof given[name] !== "string") throw _rpcError(RPC.INVALID_PARAMS, "Prompt argument '" + name + "' must be a string");
    });
    prompt.args.forEach(function (arg) {
      if (arg.required === true && !_own(given, arg.name)) {
        throw _rpcError(RPC.INVALID_PARAMS, "Missing prompt argument '" + arg.name + "'");
      }
    });
    return given;
  }

  async function _getPrompt(params, call) {
    var prompt = typeof params.name === "string" ? prompts.get(params.name) : undefined;
    if (!prompt) throw _rpcError(RPC.INVALID_PARAMS, "Unknown prompt");
    _requireScopes(prompt, call, params.name);
    var args = _promptArguments(prompt, params.arguments);
    try {
      var value = await _invoke(function (ctx) { return prompt.run(args, ctx); }, call, call.progressToken);
      if (_isObject(value)) value = _copyWithinCap(value);
      if (value === OVERSIZED) throw _rpcError(RPC.INTERNAL_ERROR, _tooLarge());
      var messages = _promptMessages(value, params.name);
      var picked = { content: messages.map(function (m) { return m.content; }) };
      if (typeof value.description === "string") picked.description = value.description;
      var clean = _scrubWhole(picked);
      clean.content.forEach(function (block) { _checkBlock(block, "prompt '" + params.name + "'"); });
      var result = { messages: messages.map(function (m, i) { return { role: m.role, content: clean.content[i] }; }) };
      if (clean.description !== undefined) result.description = clean.description;
      else if (prompt.wire.description !== undefined) result.description = prompt.wire.description;
      if (!_withinResultCap(result)) throw _rpcError(RPC.INTERNAL_ERROR, _tooLarge());
      emit("mcp.server.prompt_get", { prompt: params.name });
      return result;
    } catch (e) { throw _handlerFailure(e, params.name, call); }
  }

  function _cacheable(result, scope) {
    return { cached: { ttlMs: cache.ttlMs, cacheScope: scope || cache.scope }, body: result };
  }

  function _page(kind, member, map, call, params) {
    var offset = 0;
    if (params.cursor !== undefined) {
      offset = _cursorOffset(kind, params.cursor);
      if (offset === null || offset >= map.size) throw _rpcError(RPC.INVALID_PARAMS, "Invalid cursor");
    }
    var entries = Array.from(map.values());
    var result = {};
    result[member] = [];
    var next = offset;
    var room = bodyBytes - PAGE_OVERHEAD;
    while (next < entries.length && next - offset < limits.pageSize && entries[next].bytes <= room) {
      var entry = entries[next];
      result[member].push(call.legacy && entry.legacyWire ? entry.legacyWire : entry.wire);
      room -= entry.bytes + 1;
      next += 1;
    }
    if (next < entries.length) result.nextCursor = _cursor(kind, next);
    return _cacheable(result);
  }

  function _cursor(kind, offset) {
    return Buffer.from(kind + ":" + (kind === "t" ? generation : 0) + ":" + offset, "utf8").toString("base64url");
  }

  function _cursorOffset(kind, cursor) {
    if (typeof cursor !== "string" || cursor.length > MAX_CURSOR_LENGTH) return null;
    var offset = Number(Buffer.from(cursor, "base64url").toString("utf8").split(":")[2]);
    return Number.isSafeInteger(offset) && offset > 0 && _cursor(kind, offset) === cursor ? offset : null;
  }

  function _capabilities(call) {
    var out = {};
    var notifies = !call.legacy || call.legacyNotifications === true;
    if (has.tools) out.tools = notifies ? { listChanged: true } : {};
    if (has.resources) out.resources = call.legacy ? {} : { subscribe: true };
    if (has.prompts) out.prompts = {};
    return out;
  }

  function _discovery(capabilities) {
    var result = {
      supportedVersions: [mcpProtocol.MODERN_VERSION].concat(mcpProtocol.LEGACY_VERSIONS),
      capabilities:      capabilities,
    };
    if (opts.instructions !== undefined) result.instructions = opts.instructions;
    return result;
  }

  function _discover(params, call) { return _cacheable(_discovery(_capabilities(call))); }

  function _initialize(params, call) {
    if (typeof params.protocolVersion !== "string" || !_isObject(params.capabilities) || !_isObject(params.clientInfo)) {
      throw _rpcError(RPC.INVALID_PARAMS, "initialize requires protocolVersion, capabilities and clientInfo");
    }
    var version = mcpProtocol.LEGACY_VERSIONS.indexOf(params.protocolVersion) !== -1
      ? params.protocolVersion : mcpProtocol.LEGACY_VERSIONS[0];
    if (typeof call.onInitialize === "function") call.onInitialize(version, params.clientInfo);
    var result = { protocolVersion: version, capabilities: _capabilities(call), serverInfo: serverInfo };
    if (opts.instructions !== undefined) result.instructions = opts.instructions;
    return result;
  }

  function _subscriptionFilter(filter, call) {
    if (!_isObject(filter)) throw _rpcError(RPC.INVALID_PARAMS, "params.notifications must be an object");
    ["toolsListChanged", "promptsListChanged", "resourcesListChanged"].forEach(function (flag) {
      if (filter[flag] !== undefined && typeof filter[flag] !== "boolean") {
        throw _rpcError(RPC.INVALID_PARAMS, "params.notifications." + flag + " must be a boolean");
      }
    });
    var uris = filter.resourceSubscriptions === undefined ? [] : filter.resourceSubscriptions;
    if (!Array.isArray(uris) || uris.length > MAX_SUBSCRIPTION_URIS ||
        !uris.every(function (uri) { return typeof uri === "string"; })) {
      throw _rpcError(RPC.INVALID_PARAMS,
        "params.notifications.resourceSubscriptions must be an array of at most " + MAX_SUBSCRIPTION_URIS + " URIs");
    }
    return {
      tools: filter.toolsListChanged === true && has.tools,
      uris:  new Set(uris.filter(function (uri) {
        var found = mcpProtocol.isResourceUri(uri, { absolute: true }) ? _findResource(uri) : null;
        return found !== null && (found.entry.capability === null ||
          found.entry.capability.satisfiedBy(_grantedScopes(call.claims)));
      })),
    };
  }

  function _subscriptionLifetime(call) {
    var exp = _isObject(call.claims) ? call.claims.exp : undefined;
    var expiresAt = typeof exp === "number" && isFinite(exp) ? exp * C.TIME.seconds(1) : Infinity;
    return { expiresAt: expiresAt, idleMs: call.idleLimited ? limits.subscriptionIdleMs : Infinity };
  }

  function _listen(params, call) {
    if (typeof call.notify !== "function" || call.streaming !== true) {
      throw _rpcError(RPC.INVALID_REQUEST, "subscriptions/listen needs a response that accepts text/event-stream",
        { status: STATUS.NOT_ACCEPTABLE });
    }
    var wanted = _subscriptionFilter(params.notifications, call);
    if (closing) throw _rpcError(RPC.INTERNAL_ERROR, "Server is closing", { status: STATUS.SERVICE_UNAVAILABLE });
    if (subscriptions.size >= limits.subscriptions) {
      emit("mcp.server.busy", { subscriptions: subscriptions.size }, "denied");
      throw _rpcError(RPC.INTERNAL_ERROR, "Too many open subscriptions", { status: STATUS.SERVICE_UNAVAILABLE });
    }
    var tag = {};
    tag[META.SUBSCRIPTION_ID] = call.id;
    var lifetime = _subscriptionLifetime(call);
    if (lifetime.expiresAt <= Date.now()) {
      throw _rpcError(RPC.INVALID_REQUEST, "The authorization has expired", { status: STATUS.UNAUTHORIZED, expired: true });
    }

    return new Promise(function (resolve) {
      var expiryTimer = null;
      var idleTimer = null;
      var sub = {
        wants: function (method, uri) {
          return method === "notifications/tools/list_changed" ? wanted.tools : wanted.uris.has(uri);
        },
        send: function (method, fields) {
          if (!subscriptions.has(sub)) return false;
          var sent;
          try { sent = call.notify(jsonRpc.notification(method, Object.assign({ _meta: tag }, fields))); }
          catch (_e) { sent = false; }
          if (sent === false) {
            finish(null);
            return false;
          }
          if (idleTimer) idleTimer.refresh();
          return true;
        },
        end: function () { finish({ _meta: tag }); },
      };
      function onAbort() { finish(null); }
      function awaitExpiry() {
        var remaining = lifetime.expiresAt - Date.now();
        if (remaining <= 0) { sub.end(); return; }
        expiryTimer = setTimeout(awaitExpiry, Math.min(remaining, MAX_TIMER_MS));
        expiryTimer.unref();
      }
      function finish(result) {
        if (!subscriptions.delete(sub)) return;
        if (idleTimer) clearTimeout(idleTimer);
        if (expiryTimer) clearTimeout(expiryTimer);
        if (call.signal) call.signal.removeEventListener("abort", onAbort);
        resolve(result);
      }
      subscriptions.add(sub);
      if (call.signal) {
        if (call.signal.aborted) { finish(null); return; }
        call.signal.addEventListener("abort", onAbort, { once: true });
      }
      if (lifetime.expiresAt !== Infinity) awaitExpiry();
      if (lifetime.idleMs !== Infinity) {
        idleTimer = setTimeout(sub.end, lifetime.idleMs);
        idleTimer.unref();
      }
      var honored = {};
      if (wanted.tools) honored.toolsListChanged = true;
      if (wanted.uris.size > 0) honored.resourceSubscriptions = Array.from(wanted.uris);
      sub.send("notifications/subscriptions/acknowledged", { notifications: honored });
    });
  }

  function _lists(table) {
    if (has.tools) {
      table["tools/list"] = function (p, call) { return _page("t", "tools", tools, call, p); };
      table["tools/call"] = _callTool;
    }
    if (has.resources) {
      table["resources/list"] = function (p, call) { return _page("r", "resources", resources, call, p); };
      table["resources/templates/list"] = function (p, call) { return _page("rt", "resourceTemplates", templates, call, p); };
      table["resources/read"] = _readResource;
    }
    if (has.prompts) {
      table["prompts/list"] = function (p, call) { return _page("p", "prompts", prompts, call, p); };
      table["prompts/get"] = _getPrompt;
    }
    return table;
  }

  var modernMethods = _lists(Object.assign(Object.create(null), {
    "server/discover": _discover, "subscriptions/listen": _listen,
  }));
  var legacyMethods = _lists(Object.assign(Object.create(null), {
    initialize: _initialize, ping: function () { return {}; },
  }));

  function _era(env, meta, call) {
    var version = meta[META.VERSION];
    if (version === undefined) {
      if (env.method === "initialize" || call.legacyVersion) return "legacy";
      throw _rpcError(RPC.INVALID_PARAMS, "params._meta must carry " + META.VERSION + " and " + META.CAPABILITIES,
        { data: { supported: [mcpProtocol.MODERN_VERSION].concat(mcpProtocol.LEGACY_VERSIONS) } });
    }
    if (typeof version !== "string") throw _rpcError(RPC.INVALID_PARAMS, META.VERSION + " must be a string");
    if (mcpProtocol.LEGACY_VERSIONS.indexOf(version) !== -1) {
      throw _rpcError(RPC.INVALID_PARAMS, "Protocol version " + version + " is served after an initialize request");
    }
    if (version !== mcpProtocol.MODERN_VERSION) {
      throw _rpcError(mcpProtocol.CODES.UNSUPPORTED_VERSION, "Unsupported protocol version", {
        data: { supported: [mcpProtocol.MODERN_VERSION].concat(mcpProtocol.LEGACY_VERSIONS), requested: version },
      });
    }
    if (!_isObject(meta[META.CAPABILITIES])) {
      throw _rpcError(RPC.INVALID_PARAMS, "params._meta must carry " + META.CAPABILITIES + " as an object");
    }
    return "modern";
  }

  function _complete(value, legacy) {
    var body = value && value.cached ? value.body : value;
    if (legacy) return body;
    var meta = Object.assign({}, body._meta || {});
    meta[META.SERVER_INFO] = serverInfo;
    return Object.assign({ resultType: "complete" }, body, value.cached || {}, { _meta: meta });
  }

  async function dispatch(env, call) {
    var inner = Object.assign({}, call, { id: env.id });
    try {
      if (closing) throw _rpcError(RPC.INTERNAL_ERROR, "Server is closing", { status: STATUS.SERVICE_UNAVAILABLE });
      var params = env.params === undefined || env.params === null ? {} : env.params;
      if (!_isObject(params)) throw _rpcError(RPC.INVALID_PARAMS, "params must be an object");
      var meta = params._meta === undefined ? {} : params._meta;
      if (!_isObject(meta)) throw _rpcError(RPC.INVALID_PARAMS, "params._meta must be an object");
      inner.legacy = _era(env, meta, call) === "legacy";
      if (meta.progressToken !== undefined && !jsonRpc.isRequestId(meta.progressToken)) {
        throw _rpcError(RPC.INVALID_PARAMS, "progressToken must be a string or an integer");
      }
      if (_isLongIdentifier(meta.progressToken)) {
        throw _rpcError(RPC.INVALID_PARAMS, "progressToken exceeds " + MAX_IDENTIFIER_BYTES + " bytes as JSON");
      }
      inner.progressToken = meta.progressToken;
      if (!inner.legacy) inner.clientInfo = _isObject(meta[META.CLIENT_INFO]) ? meta[META.CLIENT_INFO] : null;
      var method = (inner.legacy ? legacyMethods : modernMethods)[env.method];
      if (!method) throw _rpcError(RPC.METHOD_NOT_FOUND, "Method not found");
      var value = await method(params, inner);
      if (value === null || (call.signal && call.signal.aborted)) return null;
      return { message: jsonRpc.result(env.id, _complete(value, inner.legacy)), status: STATUS.OK };
    } catch (e) {
      if (call.signal && call.signal.aborted) return null;
      var failure = _handlerFailure(e, env.method, call);
      var rpc = failure.rpc || { code: RPC.INTERNAL_ERROR };
      return {
        message: jsonRpc.error(env.id, rpc.code, failure.message, rpc.data),
        status:  rpc.status || (inner.legacy ? STATUS.OK : _statusFor(rpc.code)),
        scopes:  rpc.scopes,
        expired: rpc.expired === true,
      };
    }
  }

  function parse(body) {
    try {
      var env = mcp().parseRequest(body);
      if (_isLongIdentifier(env.id)) return _longId(false);
      return { env: env };
    } catch (e) {
      var response = e.code === "mcp/bad-method" && _isResponse(body);
      if (_isLongIdentifier(e.requestId)) return _longId(response);
      var code = e.code === "mcp/bad-json" ? RPC.PARSE_ERROR
        : e.code === "mcp/bad-params" ? RPC.INVALID_PARAMS : RPC.INVALID_REQUEST;
      return {
        failure:  { message: jsonRpc.error(e.requestId, code, "Invalid message: " + e.message), status: STATUS.BAD_REQUEST },
        response: response,
      };
    }
  }

  function setTools(next) {
    if (!Array.isArray(next)) throw _badOpts("mcp.server.notifyToolsChanged: tools must be an array");
    var compiled = _compileTools(next);
    _measureDefinitions(compiled);
    toolConstraints.forEach(function (check) { check(compiled); });
    tools.clear();
    compiled.forEach(function (tool, name) { tools.set(name, tool); });
    has.tools = true;
    modernMethods = _lists(modernMethods);
    legacyMethods = _lists(legacyMethods);
    generation += 1;
  }

  function broadcast(method, fields) {
    var sent = 0;
    Array.from(subscriptions).forEach(function (sub) {
      if (sub.wants(method, fields.uri) && sub.send(method, fields)) sent += 1;
    });
    if (method === "notifications/tools/list_changed") {
      legacyListeners.forEach(function (listener) { listener(jsonRpc.notification(method)); sent += 1; });
    }
    return sent;
  }

  return {
    limits:    limits,
    emit:      emit,
    parse:     parse,
    dispatch:  dispatch,
    setTools:  setTools,
    broadcast: broadcast,
    knows:     function (uri) { return mcpProtocol.isResourceUri(uri, { absolute: true }) && _findResource(uri) !== null; },
    tool:      function (name) { return typeof name === "string" ? tools.get(name) : undefined; },
    headerNames: function () {
      var names = [];
      tools.forEach(function (tool) {
        tool.input.headers.forEach(function (h) { names.push("Mcp-Param-" + h.name); });
      });
      return names;
    },
    generation:      function () { return generation; },
    isClosing:       function () { return closing; },
    legacyListeners: legacyListeners,
    constrain: function (checkTools, checkRest) {
      checkTools(tools);
      [resources, templates, prompts].forEach(function (map) { map.forEach(checkRest); });
      toolConstraints.push(checkTools);
    },
    shutdown: function () {
      closing = true;
      Array.from(subscriptions).forEach(function (sub) { sub.end(); });
      Array.from(running).forEach(function (controller) {
        controller.abort(new McpError("mcp/server-closing", "the server is closing"));
      });
    },
  };
}

function _statusFor(code) {
  if (code === RPC.METHOD_NOT_FOUND) return STATUS.NOT_FOUND;
  return code === RPC.INTERNAL_ERROR ? STATUS.INTERNAL_SERVER_ERROR : STATUS.BAD_REQUEST;
}

function _isResponse(body) {
  var value = body;
  if (typeof body === "string") {
    try { value = safeJson.parse(body, {}); } catch (_e) { return false; }
  }
  return _isObject(value) && value.method === undefined && (_own(value, "result") || _own(value, "error"));
}

var HTTP_OPTIONS = Object.freeze(["verifyBearer", "resourceMetadataUrl", "public", "challengeScopes",
  "allowedOrigins", "siteOrigin", "trustedProxies"]);
var MCP_HEADERS  = Object.freeze(["Content-Type", "Authorization", "Accept", "MCP-Protocol-Version",
  "Mcp-Method", "Mcp-Name"]);
var NAME_PARAM   = Object.freeze({ "tools/call": "name", "resources/read": "uri", "prompts/get": "name" });

function _publicConstraint(core) {
  function refuse(what) {
    throw _badOpts("mcp.server.middleware: public:true cannot serve " + what);
  }
  core.constrain(function (tools) {
    tools.forEach(function (tool, name) {
      if (tool.capability) refuse("tool '" + name + "', which declares scopes");
      if (!tool.readOnly) refuse("tool '" + name + "', which does not declare annotations.readOnlyHint: true");
    });
  }, function (entry) {
    if (entry.capability) refuse("'" + entry.wire.name + "', which declares scopes");
  });
}

function _httpAuth(core, opts) {
  validateOpts.optionalBoolean(opts.public, "mcp.server.middleware: public", McpError, "mcp/bad-opts");
  validateOpts.optionalFunction(opts.verifyBearer, "mcp.server.middleware: verifyBearer", McpError, "mcp/bad-opts");
  validateOpts.optionalNonEmptyStringArray(opts.challengeScopes,
    "mcp.server.middleware: challengeScopes", McpError, "mcp/bad-opts");
  if (opts.public === true) {
    if (opts.verifyBearer) throw _badOpts("mcp.server.middleware: public:true and verifyBearer cannot be combined");
    return null;
  }
  if (typeof opts.verifyBearer !== "function" || opts.resourceMetadataUrl === undefined) {
    throw _badOpts("mcp.server.middleware: supply verifyBearer and resourceMetadataUrl, " +
      "or public: true for a server whose tools are all read-only and need no authorization");
  }
  return {
    verify:      opts.verifyBearer,
    metadataUrl: mcpProtocol.checkMetadataUrl(opts.resourceMetadataUrl, "mcp.server.middleware"),
    scopes:      (opts.challengeScopes || []).join(" "),
  };
}

function _writeJson(res, status, message) {
  if (res.writableEnded) return;
  if (res.destroyed) { res.end(); return; }
  res.statusCode = status;
  if (message === null) { res.end(); return; }
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (status === STATUS.SERVICE_UNAVAILABLE) res.setHeader("Retry-After", "1");
  res.end(JSON.stringify(message));
}

function _dropConnection(res) {
  try {
    if (res.stream && typeof res.stream.close === "function") res.stream.close(H2_INTERNAL_ERROR);
    else if (typeof res.destroy === "function") res.destroy();
  } catch (_e) { /* the connection is already gone */ }
}

function _stallWatch(res, timeoutMs, onStall) {
  var timer = null;
  var queued = 0;
  var taken = 0;
  function pending() { return typeof res.writableLength === "number" ? res.writableLength : 0; }
  function stop() {
    if (timer) clearTimeout(timer);
    timer = null;
  }
  function start() {
    if (timer || res.writableFinished === true || res.destroyed === true) return;
    taken = queued - pending();
    timer = setTimeout(function () {
      timer = null;
      if (queued - pending() > taken) { start(); return; }
      onStall();
      _dropConnection(res);
    }, timeoutMs);
    timer.unref();
  }
  if (typeof res.on === "function") {
    res.on("drain", stop);
    res.on("finish", stop);
  }
  return {
    start: start,
    stop:  stop,
    around: function (write) {
      var before = pending();
      write();
      queued += pending() - before;
      if (res.writableNeedDrain === true) start();
    },
  };
}

function _accepts(req, type) {
  var header = req.headers.accept;
  if (typeof header !== "string") return type === "application/json";
  return requestHelpers.mediaTypeQuality(header, type) > 0;
}

function _decodeHeader(value) {
  if (typeof value !== "string") return null;
  if (!value.startsWith(BASE64_HEADER_PREFIX) || !value.endsWith(BASE64_HEADER_SUFFIX) ||
      value.length < BASE64_HEADER_PREFIX.length + BASE64_HEADER_SUFFIX.length) return value;
  var encoded = value.slice(BASE64_HEADER_PREFIX.length, -BASE64_HEADER_SUFFIX.length);
  return safeBuffer.isCanonicalBase64(encoded) ? _strictUtf8(Buffer.from(encoded, "base64")) : null;
}

function _headerMismatch(message) {
  return _rpcError(mcpProtocol.CODES.HEADER_MISMATCH, message);
}

function _paramHeaderAgrees(decoded, value, type) {
  if (type === "integer" ? !Number.isSafeInteger(value) : typeof value !== type) return false;
  return decoded === String(value);
}

function _checkParamHeaders(core, req, params) {
  var tool = core.tool(params.name);
  if (!tool) return;
  tool.input.headers.forEach(function (site) {
    var value = params.arguments;
    site.path.forEach(function (step) { value = _isObject(value) && _own(value, step) ? value[step] : undefined; });
    var header = req.headers["mcp-param-" + site.name.toLowerCase()];
    if (value === undefined || value === null) {
      if (header !== undefined) throw _headerMismatch("Mcp-Param-" + site.name + " has no matching argument");
      return;
    }
    var decoded = _decodeHeader(header);
    if (decoded === null || !_paramHeaderAgrees(decoded, value, site.type)) {
      throw _headerMismatch("Mcp-Param-" + site.name + " is missing or does not match the request body");
    }
  });
}

function _checkHeaders(core, req, env) {
  var params = _isObject(env.params) ? env.params : {};
  var meta = _isObject(params._meta) ? params._meta : {};
  var declared = meta[META.VERSION];
  var header = req.headers["mcp-protocol-version"];
  var isLegacyHeader = mcpProtocol.LEGACY_VERSIONS.indexOf(header) !== -1;
  var opens = env.method === "initialize" && (header === undefined || header === mcpProtocol.MODERN_VERSION);
  if (declared === undefined && (opens || isLegacyHeader)) {
    return isLegacyHeader ? header : mcpProtocol.LEGACY_VERSIONS[0];
  }
  if (header === undefined) throw _headerMismatch("The MCP-Protocol-Version header is missing");
  if (header !== mcpProtocol.MODERN_VERSION && (declared === undefined || declared === header) && !isLegacyHeader) {
    throw _rpcError(mcpProtocol.CODES.UNSUPPORTED_VERSION, "Unsupported protocol version", {
      data: { supported: [mcpProtocol.MODERN_VERSION].concat(mcpProtocol.LEGACY_VERSIONS), requested: header },
    });
  }
  if (declared !== undefined && declared !== header) {
    throw _headerMismatch("The MCP-Protocol-Version header does not match the request body");
  }
  if (env.id === undefined) return null;
  if (req.headers["mcp-method"] !== env.method) {
    throw _headerMismatch("The Mcp-Method header is missing or does not match the request body");
  }
  if (_own(NAME_PARAM, env.method)) {
    var name = _decodeHeader(req.headers["mcp-name"]);
    if (name === null || name !== params[NAME_PARAM[env.method]]) {
      throw _headerMismatch("The Mcp-Name header is missing or does not match the request body");
    }
  }
  if (env.method === "tools/call") _checkParamHeaders(core, req, params);
  return null;
}

async function _readHttpBody(req, maxBytes) {
  var body = req.body;
  if (mcpProtocol.sentMoreThan(req, maxBytes)) throw new McpError("mcp/body-too-large", "request body too large");
  if (body === undefined || body === null) {
    if (req.readableEnded === true) return "";
    body = await safeBuffer.collectStream(req, {
      maxBytes: maxBytes, errorClass: McpError, sizeCode: "mcp/body-too-large", sizeMessage: "request body too large",
    });
  }
  if (nodeTypes.isUint8Array(body)) {
    if (safeBuffer.byteLengthOf(body) > maxBytes) throw new McpError("mcp/body-too-large", "request body too large");
    body = _strictUtf8(body);
    if (body === null) throw new McpError("mcp/bad-json", "the request body is not UTF-8");
  }
  if (typeof body === "string" ? Buffer.byteLength(body, "utf8") > maxBytes
    : safeJson.measureBytes(body, { limit: maxBytes }).exceeded) {
    throw new McpError("mcp/body-too-large", "request body too large");
  }
  return body;
}

function _middleware(core, opts) {
  opts = opts || {};
  validateOpts.checkOrThrow(opts, HTTP_OPTIONS, "mcp.server.middleware", McpError, "mcp/bad-opts");
  validateOpts.optionalNonEmptyStringArray(opts.allowedOrigins,
    "mcp.server.middleware: allowedOrigins", McpError, "mcp/bad-opts");
  var auth = _httpAuth(core, opts);
  var emit = core.emit;
  var origin = null;
  var originGeneration = -1;

  function refuse(res, status, message) {
    _writeJson(res, status, jsonRpc.error(undefined, RPC.INVALID_REQUEST, message));
  }

  function originCheck() {
    if (origin === null || originGeneration !== core.generation()) {
      originGeneration = core.generation();
      origin = mcpProtocol.originGuard({
        label: "mcp.server.middleware", allowedOrigins: opts.allowedOrigins,
        siteOrigin: opts.siteOrigin, trustedProxies: opts.trustedProxies,
      }, function (req, res) {
        emit("mcp.server.origin_refused", {
          origin: safeBuffer.previewText(String(req.headers.origin)),
          host:   safeBuffer.previewText(String(requestHelpers.requestHost(req))),
        }, "denied");
        refuse(res, STATUS.FORBIDDEN, "Origin not allowed");
      }, MCP_HEADERS.concat(core.headerNames()));
    }
    return origin;
  }
  originCheck();
  if (auth === null) _publicConstraint(core);

  function challenge(res, status, fields, message) {
    res.setHeader("WWW-Authenticate", mcpProtocol.challenge(
      Object.assign({}, fields, { resource_metadata: auth.metadataUrl })));
    _writeJson(res, status, message);
  }

  async function authorize(req, res) {
    if (auth === null) return { claims: null };
    var token = requestHelpers.extractBearer(req);
    var claims = null;
    if (token !== null) {
      try { claims = await auth.verify(token, req); }
      catch (e) {
        emit("mcp.server.verify_failed", { error: safeBuffer.previewText(jsonRpc.thrownText(e)) }, "failure");
      }
    }
    if (claims) return { claims: claims };
    emit("mcp.server.auth_refused", { reason: token === null ? "missing" : "rejected" }, "denied");
    challenge(res, STATUS.UNAUTHORIZED,
      { error: token === null ? null : "invalid_token", scope: auth.scopes },
      jsonRpc.error(undefined, RPC.INVALID_REQUEST, "Authorization required"));
    return null;
  }

  function openCall(req, res, claims, legacyVersion) {
    var controller = new AbortController();
    var stream = null;
    var done = false;
    var streaming = _accepts(req, "text/event-stream");
    var stall = _stallWatch(res, core.limits.stallTimeoutMs, function () {
      controller.abort();
      emit("mcp.server.stream_stalled", {}, "failure");
    });
    if (typeof res.on === "function") {
      res.on("close", function () { stall.stop(); if (!done) controller.abort(); });
    }
    if (res.destroyed) controller.abort();
    function notify(message) {
      if (done || controller.signal.aborted || !streaming) return false;
      try {
        if (stream === null) {
          res.statusCode = STATUS.OK;
          stream = sse().create(req, res, { audit: false, maxBufferedBytes: MAX_STREAM_BACKLOG });
        }
        stall.around(function () { stream.send({ data: JSON.stringify(message) }); });
        return true;
      } catch (_e) {
        controller.abort();
        _dropConnection(res);
        return false;
      }
    }
    function closeStream() {
      stream.close();
      stall.start();
    }
    return {
      call: {
        claims: claims, signal: controller.signal, notify: notify, streaming: streaming,
        idleLimited: true, legacyVersion: legacyVersion,
      },
      finish: function (reply) {
        if (reply === null) {
          done = true;
          if (stream) closeStream();
          else res.end();
          return;
        }
        if (stream || (reply.status === STATUS.OK && streaming && !_accepts(req, "application/json"))) {
          notify(reply.message);
          done = true;
          if (stream) closeStream();
          return;
        }
        done = true;
        if (reply.expired && auth) {
          challenge(res, reply.status, { error: "invalid_token", scope: auth.scopes }, reply.message);
          return;
        }
        if (reply.scopes && auth) {
          challenge(res, reply.status, { error: "insufficient_scope", scope: reply.scopes.join(" ") }, reply.message);
          return;
        }
        _writeJson(res, reply.status, reply.message);
      },
    };
  }

  async function serve(req, res) {
    if (String(req.method).toUpperCase() !== "POST") {
      res.setHeader("Allow", "POST");
      refuse(res, STATUS.METHOD_NOT_ALLOWED, "Method not allowed");
      return;
    }
    if (core.isClosing()) { refuse(res, STATUS.SERVICE_UNAVAILABLE, "Server is closing"); return; }
    var allowed = await authorize(req, res);
    if (allowed === null) return;
    var mediaType = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    if (mediaType !== "application/json") {
      refuse(res, STATUS.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json");
      return;
    }
    if (!_accepts(req, "application/json") && !_accepts(req, "text/event-stream")) {
      refuse(res, STATUS.NOT_ACCEPTABLE, "Accept must allow application/json and text/event-stream");
      return;
    }
    var body;
    try { body = await _readHttpBody(req, core.limits.requestBytes); }
    catch (e) {
      await safeBuffer._discardRequest(req);
      if (e && e.code === "mcp/body-too-large") {
        var connection = requestHelpers._connectionHeader(res, "close", req);
        if (connection.Connection) res.setHeader("Connection", connection.Connection);
        refuse(res, STATUS.CONTENT_TOO_LARGE, "The request body exceeds " + core.limits.requestBytes + " bytes");
      } else {
        _writeJson(res, STATUS.BAD_REQUEST, jsonRpc.error(undefined, RPC.PARSE_ERROR, "The request body could not be read"));
      }
      return;
    }
    var parsed = core.parse(body);
    if (parsed.failure) { _writeJson(res, parsed.failure.status, parsed.failure.message); return; }
    var legacyVersion;
    try { legacyVersion = _checkHeaders(core, req, parsed.env); }
    catch (e) {
      if (!(e instanceof RpcFailure)) throw e;
      emit("mcp.server.header_refused", { reason: e.message }, "denied");
      _writeJson(res, STATUS.BAD_REQUEST, jsonRpc.error(parsed.env.id, e.rpc.code, e.message, e.rpc.data));
      return;
    }
    if (parsed.env.id === undefined) { _writeJson(res, STATUS.ACCEPTED, null); return; }
    var open = openCall(req, res, allowed.claims, legacyVersion);
    open.finish(await core.dispatch(parsed.env, open.call));
  }

  return function mcpServerMiddleware(req, res) {
    originCheck()(req, res, function () {
      serve(req, res).catch(function (e) {
        emit("mcp.server.transport_failed", { error: safeBuffer.previewText(jsonRpc.thrownText(e)) }, "failure");
        if (requestHelpers.failAfterHeaders(res)) return;
        _writeJson(res, STATUS.INTERNAL_SERVER_ERROR, jsonRpc.error(undefined, RPC.INTERNAL_ERROR, "Internal error"));
      });
    });
  };
}

function _lineReader(maxBytes, onLine, onOversize) {
  var collector = null;
  var discarding = false;
  function reset() { collector = safeBuffer.boundedChunkCollector({ maxBytes: maxBytes }); }
  reset();
  return {
    take: function (bytes) {
      if (discarding || bytes.length === 0) return;
      try { collector.push(bytes); }
      catch (_e) { discarding = true; reset(); }
    },
    endLine: function () {
      if (discarding) { discarding = false; onOversize(); return; }
      var line = collector.result();
      reset();
      if (line.length > 0 && line[line.length - 1] === 0x0D) line = line.subarray(0, line.length - 1);
      if (line.length > 0) onLine(line);
    },
  };
}

function _idKey(id) { return typeof id === "string" ? "s:" + id : "n:" + id; }

function _absorbError() {}

function _absorbErrors(stream) {
  stream.removeListener("error", _absorbError);
  stream.on("error", _absorbError);
}

function _serveStdio(core, opts) {
  opts = opts || {};
  validateOpts.checkOrThrow(opts, ["stdin", "stdout", "claims"], "mcp.server.serveStdio", McpError, "mcp/bad-opts");
  validateOpts.optionalPlainObject(opts.claims, "mcp.server.serveStdio: claims", McpError, "mcp/bad-opts");
  var input = opts.stdin === undefined ? process.stdin : opts.stdin;
  var output = opts.stdout === undefined ? process.stdout : opts.stdout;
  validateOpts.requireMethods(input, ["on", "removeListener", "pause", "resume"],
    "mcp.server.serveStdio: stdin", McpError, "mcp/bad-opts");
  validateOpts.requireMethods(output, ["write", "on", "removeListener"], "mcp.server.serveStdio: stdout", McpError, "mcp/bad-opts");
  if (core.isClosing()) throw _badOpts("mcp.server.serveStdio: the server is closed");

  var inFlight = new Map();
  var queue = [];
  var blocked = false;
  var eof = false;
  var ended = false;
  var finishing = false;
  var stallTimer = null;
  var legacy = { version: null, clientInfo: null };
  var settleClosed;
  var closed = new Promise(function (resolve) { settleClosed = resolve; });

  function end(reason) {
    if (ended) return;
    ended = true;
    if (stallTimer) clearTimeout(stallTimer);
    input.removeListener("data", onData);
    input.removeListener("end", onEof);
    input.removeListener("close", onEof);
    input.removeListener("error", onInputError);
    output.removeListener("drain", onDrain);
    output.removeListener("error", onOutputError);
    output.removeListener("close", onOutputClosed);
    input.pause();
    core.legacyListeners.delete(onLegacyNotification);
    inFlight.forEach(function (entry) { entry.controller.abort(); });
    inFlight.clear();
    queue = [];
    core.emit("mcp.server.stdio_closed", { reason: reason }, reason === "eof" || reason === "closed" ? "success" : "failure");
    settleClosed({ reason: reason });
  }

  function write(message) {
    if (ended) return false;
    var accepted;
    try { accepted = output.write(JSON.stringify(message) + "\n", onWritten); }
    catch (_e) { end("output-error"); return false; }
    if (output.writableLength > MAX_STDIO_BACKLOG) { end("output-stalled"); return false; }
    if (accepted === false && !blocked && !ended) {
      blocked = true;
      input.pause();
      stallTimer = setTimeout(function () { end("output-stalled"); }, core.limits.stallTimeoutMs);
    }
    return !ended;
  }

  function onWritten(failure) {
    if (!failure && stallTimer && !ended) stallTimer.refresh();
  }

  function onDrain() {
    if (!blocked) return;
    blocked = false;
    clearTimeout(stallTimer);
    stallTimer = null;
    pump();
  }

  function onLegacyNotification(message) { write(message); }

  function onOversize() {
    write(jsonRpc.error(undefined, RPC.INVALID_REQUEST, "The message exceeds " + core.limits.requestBytes + " bytes",
      { limit: core.limits.requestBytes }));
  }

  function cancel(params) {
    var id = _isObject(params) ? params.requestId : undefined;
    var entry = jsonRpc.isRequestId(id) ? inFlight.get(_idKey(id)) : undefined;
    if (!entry) return;
    inFlight.delete(_idKey(id));
    entry.controller.abort();
  }

  function onLine(bytes) {
    var text = _strictUtf8(bytes);
    if (text === null) { write(jsonRpc.error(undefined, RPC.PARSE_ERROR, "The message is not UTF-8")); return; }
    if (text.trim().length === 0) return;
    var parsed = core.parse(text);
    if (parsed.failure) {
      if (!parsed.response) write(parsed.failure.message);
      return;
    }
    var env = parsed.env;
    if (env.id === undefined) {
      if (env.method === "notifications/cancelled") cancel(env.params);
      return;
    }
    var key = _idKey(env.id);
    if (inFlight.has(key)) {
      write(jsonRpc.error(undefined, RPC.INVALID_REQUEST, "The request id is already in use", { requestId: env.id }));
      return;
    }
    answer(env, key);
  }

  function answer(env, key) {
    var entry = { controller: new AbortController(), listening: env.method === "subscriptions/listen" };
    inFlight.set(key, entry);
    core.dispatch(env, {
      claims: opts.claims || null,
      signal: entry.controller.signal,
      streaming: true,
      legacyVersion: legacy.version,
      legacyNotifications: true,
      clientInfo: legacy.clientInfo,
      notify: function (message, how) {
        if (entry.controller.signal.aborted || (blocked && how && how.droppable)) return false;
        return write(message);
      },
      onInitialize: function (version, clientInfo) {
        legacy.version = version;
        legacy.clientInfo = clientInfo;
        core.legacyListeners.add(onLegacyNotification);
      },
    }).then(function (reply) {
      if (inFlight.get(key) === entry) inFlight.delete(key);
      if (reply !== null && !entry.controller.signal.aborted) {
        write(reply.message);
        if (env.method === "subscriptions/listen" && reply.message.result) {
          write(jsonRpc.notification("notifications/cancelled",
            { requestId: env.id, reason: "The server ended the subscription" }));
        }
      }
      finishWhenIdle();
    }).catch(function (e) {
      core.emit("mcp.server.transport_failed", { error: safeBuffer.previewText(jsonRpc.thrownText(e)) }, "failure");
      if (inFlight.get(key) === entry) inFlight.delete(key);
      if (!entry.controller.signal.aborted) write(jsonRpc.error(env.id, RPC.INTERNAL_ERROR, "Internal error"));
      finishWhenIdle();
    });
  }

  var reader = _lineReader(core.limits.requestBytes, onLine, onOversize);

  function pump() {
    while (!ended && !blocked && queue.length > 0) {
      var chunk = queue.shift();
      var at = chunk.indexOf(NEWLINE);
      if (at === -1) { reader.take(chunk); continue; }
      if (at + 1 < chunk.length) queue.unshift(chunk.subarray(at + 1));
      reader.take(chunk.subarray(0, at));
      reader.endLine();
    }
    if (ended || blocked) return;
    if (eof) endListeners();
    else if (!core.isClosing()) { input.resume(); return; }
    finishWhenIdle();
  }

  function endListeners() {
    inFlight.forEach(function (entry, key) {
      if (!entry.listening) return;
      inFlight.delete(key);
      entry.controller.abort();
    });
  }

  function finishWhenIdle() {
    if (ended || finishing || blocked || queue.length > 0 || inFlight.size > 0 || !(eof || core.isClosing())) return;
    finishing = true;
    stallTimer = setTimeout(function () { end("output-stalled"); }, core.limits.stallTimeoutMs);
    try { output.write("", function (failure) { end(failure ? "output-error" : eof ? "eof" : "closed"); }); }
    catch (_e) { end("output-error"); }
  }

  function onData(chunk) {
    queue.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    pump();
  }

  function stopReading() {
    input.removeListener("data", onData);
    input.pause();
  }

  function onEof() {
    if (eof || ended) return;
    eof = true;
    stopReading();
    pump();
  }

  function settle() {
    if (ended) return;
    stopReading();
    finishWhenIdle();
  }

  function onOutputError() { end("output-error"); }
  function onOutputClosed() { end("output-closed"); }
  function onInputError() { end("input-error"); }

  _absorbErrors(output);
  _absorbErrors(input);
  output.on("error", onOutputError);
  output.on("close", onOutputClosed);
  output.on("drain", onDrain);
  input.on("error", onInputError);
  input.on("end", onEof);
  input.on("close", onEof);
  input.on("data", onData);
  if (input.errored) onInputError();
  else if (input.readableEnded === true || input.destroyed === true) onEof();
  else input.resume();

  return {
    closed: closed,
    close:  function () { onEof(); return closed; },
    settle: settle,
  };
}

/**
 * @primitive b.mcp.server.create
 * @signature b.mcp.server.create(opts)
 * @since     0.21.10
 * @status    stable
 * @related   b.mcp.toolResult.sanitize, b.jsonSchema.compile, b.middleware.protectedResourceMetadata, b.middleware.rateLimit
 *
 * Build an MCP server. Definitions are checked and every schema is compiled
 * here, so a mistake throws at startup: `mcp/bad-definition` for a malformed
 * or duplicate entry, `mcp/bad-tool-schema` for a schema that cannot be
 * enforced (see `b.mcp.validateToolInput`), `mcp/bad-posture` for an unknown
 * `sanitize.posture`, and `mcp/bad-opts` for anything else. Members called
 * `constructor`, `prototype` and `__proto__` are removed from every message,
 * so a schema or a prompt argument that uses one of those names is refused.
 *
 * <strong>Handlers.</strong> A tool's `handler(args, ctx)` runs after its
 * arguments pass `inputSchema`. It returns an MCP tool result: `content`, an
 * array of content blocks, or `structuredContent`, any JSON value, or both.
 * When only `structuredContent` is returned the same JSON is added as a text
 * block. Revisions 2025-11-25 and 2025-06-18 allow only an object there, so
 * their clients receive any other value as an added text block. With an
 * `outputSchema`, a result that does not match is replaced by
 * an error. Return `{ content, isError: true }` to report a failure the model
 * should read. A handler that throws or times out produces an `isError`
 * result with a generic message, and the error text goes to the audit log.
 *
 * A resource's `read(ctx)` returns a string, a `Uint8Array`,
 * `{ text | blob, mimeType? }` or `{ contents: [...] }`. A resource
 * template's `read(params, ctx)` receives the decoded values of its `{name}`
 * expressions; returning `null` answers "Resource not found". A `{name}`
 * value holds the characters `/ : ? # @ $ & + , ; = [ ]` only in encoded form,
 * and a URI that has one of them unencoded in a value does not match. The
 * decoded value can contain them and can be an empty string, so do not use it
 * as a file path. The text between two expressions must contain one of these
 * characters other than a bracket. `{a}-{b}` is refused. A prompt's
 * `get(args, ctx)` returns `{ messages, description? }`.
 *
 * `ctx` is `{ claims, signal, reportProgress, clientInfo }`. `claims` is what
 * `verifyBearer` returned, or `null`. `signal` is an `AbortSignal` that fires
 * when the client cancels, the time limit passes or the server closes. A
 * client cancels over stdio with a cancellation notification, and over HTTP by
 * closing the connection. The HTTP transport keeps no session, so it cannot
 * tell which client sent a cancellation notification; it answers 202 and does
 * not stop the call.
 * `reportProgress(progress, total?, message?)` returns `true` when a
 * notification was sent; it sends nothing unless the client asked for
 * progress and `progress` increased. `clientInfo` is what the client says
 * about itself and must not be used for an access decision.
 *
 * <strong>Scopes.</strong> A definition with `scopes` is refused unless the
 * claims grant all of them. Granted scopes are read from `scope`, `scp` and
 * `scopes`, each a space-separated string or an array. Lists show every
 * definition to every caller, so a client can ask for the scope it lacks.
 *
 * <strong>Output.</strong> Tool, resource and prompt content passes through
 * `b.mcp.toolResult.sanitize` with the `sanitize` options. The default
 * posture, `refuse`, replaces content that contains injection markers or
 * executable markup with an error. The message of a progress notification is
 * scanned too, and a refused one is left out of the notification. When the
 * server writes `structuredContent` as text and that text does not pass the
 * policy whole, for example because it is longer than `maxTextBytes`, the call
 * returns an error under `refuse` and under `sanitize`. Set
 * `sanitize: { posture: "audit-only" }` for content you wrote yourself that
 * legitimately contains them.
 *
 * <strong>The returned object</strong> has these methods:
 *
 * `handle(message, ctx?)` answers one JSON-RPC message, given as text or as a
 * parsed object. It resolves to the response object, or to `null` when no
 * response is due. `ctx` may hold `claims`, `signal`, `notify(message)` for
 * progress and subscription notifications, and `protocolVersion` to serve a
 * request that has no `_meta` under 2025-11-25 or 2025-06-18.
 *
 * `middleware(httpOpts)` returns a `(req, res)` handler for one Streamable
 * HTTP endpoint. Mount it for every method; it answers anything but POST with
 * 405. The server sends no requests to a client, so it answers a posted
 * JSON-RPC response with 400. It throws unless given `verifyBearer` and `resourceMetadataUrl`, or
 * `public: true`. `public: true` throws when a definition declares `scopes`
 * or a tool does not declare `annotations.readOnlyHint: true`. A request
 * whose `Origin` is neither this server's own nor in `allowedOrigins` gets
 * 403. This server's own origin is `siteOrigin` when set. Without it, the
 * origin is taken from the `Host` header, and only when that header is
 * `localhost`, a loopback address, an IP address on a listener that is not
 * loopback, or was sent by a peer inside `trustedProxies`. Set `siteOrigin`
 * when browsers reach the server at a DNS name. A request without an `Origin`
 * header, which is what other clients send, passes this check.
 * `verifyBearer(token, req)` must check that the token was issued for
 * this server, and a handler must not forward it to another service. The
 * response is JSON unless the call reports progress or opens a subscription,
 * which use a server-sent event stream. A client whose `Accept` allows only
 * `text/event-stream` gets every 200 response as an event stream; an error
 * response with another status is JSON.
 *
 * `serveStdio(opts?)` reads newline-delimited JSON from `stdin` and writes
 * only protocol messages to `stdout`, which default to the process streams.
 * It returns `{ closed, close() }`. `closed` resolves to `{ reason }`, where
 * `reason` is `"eof"`, `"closed"`, `"output-error"`, `"output-closed"`,
 * `"output-stalled"` or `"input-error"`. Output has been flushed when the
 * reason is `"eof"` or `"closed"`. Nothing else in the process may write to
 * `stdout`.
 *
 * `notifyToolsChanged(tools?)` replaces the tool definitions when given an
 * array, then tells every client that asked. `notifyResourceUpdated(uri)`
 * tells the subscribers of one resource and throws `mcp/unknown-resource`
 * when no definition serves the URI. Both return the number of clients
 * notified. An HTTP subscription ends when the numeric `exp` in its claims
 * passes, and the client opens a new one with a fresh token.
 *
 * `close()` ends every subscription and stdio session, aborts running
 * handlers and refuses further requests. It returns a promise.
 *
 * <strong>Limits.</strong> A request `id` or `progressToken` longer than
 * 4 KiB as JSON is refused. A request beyond `concurrency` running handlers,
 * or beyond `subscriptions` open streams, is refused with -32603 (HTTP 503).
 * A handler that ignores its `signal` keeps its place for one more
 * `handlerTimeoutMs`. The limits apply to the whole server, so put
 * `b.middleware.rateLimit` in front of a public endpoint.
 *
 * @opts
 *   name:              string,          // required, sent as serverInfo.name
 *   version:           string,          // required, sent as serverInfo.version
 *   instructions:      string,          // guidance for the model
 *   tools:             Array<object>,   // { name, title?, description, inputSchema, outputSchema?, annotations?, scopes?, handler }
 *   resources:         Array<object>,   // { uri, name, title?, description?, mimeType?, annotations?, scopes?, read }
 *   resourceTemplates: Array<object>,   // { uriTemplate, name, title?, description?, mimeType?, annotations?, scopes?, read }
 *   prompts:           Array<object>,   // { name, title?, description?, arguments?, scopes?, get }
 *   cache:             object,          // { ttlMs: 0, scope: "private" } — sent with lists and resource contents
 *   limits:            object,          // see below
 *   sanitize:          object,          // b.mcp.toolResult.sanitize options; default posture "refuse"
 *   audit:             boolean,         // default true
 *
 *   limits.requestBytes:       number,  // default and maximum 1 MiB, one HTTP body or stdio line
 *   limits.resultBytes:        number,  // default 256 KiB, maximum 1000 KiB, one whole result; each definition and the instructions must fit in it
 *   limits.pageSize:           number,  // default 100 list entries
 *   limits.concurrency:        number,  // default 16 running handlers
 *   limits.handlerTimeoutMs:   number,  // default 10 seconds
 *   limits.subscriptions:      number,  // default 8 open subscriptions
 *   limits.subscriptionIdleMs: number,  // default 30 minutes without a notification, HTTP only
 *   limits.stallTimeoutMs:     number,  // default 30 seconds in which a client reads none of its waiting output
 *
 *   httpOpts.verifyBearer:        function,       // (token, req) -> claims, or null to refuse; a throw refuses too
 *   httpOpts.resourceMetadataUrl: string,         // address of the RFC 9728 document
 *   httpOpts.challengeScopes:     Array<string>,  // scopes named in the 401 challenge
 *   httpOpts.public:              boolean,        // serve without authorization
 *   httpOpts.allowedOrigins:      Array<string>,  // default []
 *   httpOpts.siteOrigin:          string,         // this server's public origin; needed when browsers reach it at a DNS name
 *   httpOpts.trustedProxies:      Array<string>,  // CIDRs whose Host and X-Forwarded-Proto are believed
 *
 * @example
 *   var server = b.mcp.server.create({
 *     name: "tickets", version: "1.0.0",
 *     tools: [{
 *       name: "get_ticket",
 *       description: "Read one ticket.",
 *       inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] },
 *       annotations: { readOnlyHint: true },
 *       handler: async function (args) {
 *         return { structuredContent: { id: args.id, status: "open" } };
 *       },
 *     }],
 *   });
 *   var middleware = server.middleware({ public: true });
 *   typeof middleware;
 *   // → "function"
 *   await server.close();
 */
function create(opts) {
  validateOpts.requireObject(opts, "mcp.server.create", McpError, "mcp/bad-opts");
  validateOpts.checkOrThrow(opts, ["name", "version", "instructions", "tools", "resources", "resourceTemplates",
    "prompts", "cache", "limits", "sanitize", "audit"], "mcp.server.create", McpError, "mcp/bad-opts");
  _refuseNull(opts, "mcp.server.create: opts", "mcp/bad-opts");
  validateOpts.requireNonEmptyString(opts.name, "mcp.server.create: name", McpError, "mcp/bad-opts");
  validateOpts.requireNonEmptyString(opts.version, "mcp.server.create: version", McpError, "mcp/bad-opts");
  validateOpts.optionalNonEmptyString(opts.instructions, "mcp.server.create: instructions", McpError, "mcp/bad-opts");
  validateOpts.optionalPlainObject(opts.sanitize, "mcp.server.create: sanitize", McpError, "mcp/bad-opts");
  validateOpts.checkOrThrow(opts.sanitize, ["posture", "maxTextBytes", "allowedHosts"],
    "mcp.server.create: sanitize", McpError, "mcp/bad-opts");
  validateOpts.optionalBoolean(opts.audit, "mcp.server.create: audit", McpError, "mcp/bad-opts");
  var core = _core(opts);
  var sessions = new Set();

  async function handle(message, ctx) {
    ctx = ctx || {};
    var parsed = core.parse(message);
    if (parsed.failure) return parsed.response ? null : parsed.failure.message;
    if (parsed.env.id === undefined) return null;
    var reply = await core.dispatch(parsed.env, {
      claims:        ctx.claims || null,
      signal:        ctx.signal,
      notify:        typeof ctx.notify === "function"
        ? function (message) { return ctx.notify(structuredClone(message)); } : undefined,
      streaming:     typeof ctx.notify === "function",
      legacyVersion: mcpProtocol.LEGACY_VERSIONS.indexOf(ctx.protocolVersion) !== -1 ? ctx.protocolVersion : null,
    });
    return reply === null ? null : structuredClone(reply.message);
  }

  return {
    handle:     handle,
    middleware: function (httpOpts) { return _middleware(core, httpOpts); },
    serveStdio: function (stdioOpts) {
      var session = _serveStdio(core, stdioOpts);
      sessions.add(session);
      session.closed.then(function () { sessions.delete(session); });
      return { closed: session.closed, close: session.close };
    },
    notifyToolsChanged: function (tools) {
      if (tools !== undefined) core.setTools(tools);
      return core.broadcast("notifications/tools/list_changed", {});
    },
    notifyResourceUpdated: function (uri) {
      if (!core.knows(uri)) {
        throw new McpError("mcp/unknown-resource", "mcp.server.notifyResourceUpdated: no resource or template serves that uri");
      }
      return core.broadcast("notifications/resources/updated", { uri: uri });
    },
    close: async function () {
      core.shutdown();
      await Promise.all(Array.from(sessions).map(function (session) {
        session.settle();
        return session.closed;
      }));
    },
  };
}

module.exports = {
  create: create,
};
