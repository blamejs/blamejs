// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var VERSION = "2.0";

var CODES = Object.freeze({
  PARSE_ERROR:      -32700, // allow:raw-time-literal — JSON-RPC error code; coincidental multiple-of-60, not a time value, C.TIME N/A
  INVALID_REQUEST:  -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS:   -32602,
  INTERNAL_ERROR:   -32603,
});

function isRequestId(id) {
  return typeof id === "string" || Number.isSafeInteger(id);
}

function error(id, code, message, data) {
  var err = { code: code, message: message };
  if (data !== undefined) err.data = data;
  var out = { jsonrpc: VERSION };
  if (id !== undefined) out.id = id;
  out.error = err;
  return out;
}

function result(id, value) {
  return { jsonrpc: VERSION, id: id, result: value };
}

function notification(method, params) {
  var out = { jsonrpc: VERSION, method: method };
  if (params !== undefined) out.params = params;
  return out;
}

function thrownMember(thrown, name) {
  try { return thrown[name]; }
  catch (_e) { return undefined; }
}

function thrownText(thrown) {
  var message = thrownMember(thrown, "message");
  if (typeof message === "string" && message.length > 0) return message;
  try { return String(thrown); }
  catch (_e) { return "(unreadable error)"; }
}

module.exports = {
  VERSION:      VERSION,
  CODES:        CODES,
  isRequestId:  isRequestId,
  error:        error,
  result:       result,
  notification: notification,
  thrownMember: thrownMember,
  thrownText:   thrownText,
};
