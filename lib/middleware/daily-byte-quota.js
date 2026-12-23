// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var C = require("../constants");
var defineClass = require("../framework-error").defineClass;
var lazyRequire = require("../lazy-require");
var networkByteQuota = require("../network-byte-quota");
var validateOpts = require("../validate-opts");
var denyResponse = require("./deny-response").denyResponse;

var audit = lazyRequire(function () { return require("../audit"); });
var observability = lazyRequire(function () { return require("../observability"); });
var requestHelpers = lazyRequire(function () { return require("../request-helpers"); });

var DailyByteQuotaError = defineClass("DailyByteQuotaError", { alwaysPermanent: true });

function _defaultGetKey(req) {
  return requestHelpers().clientIp(req, { trustProxy: false });
}

/**
 * @primitive b.middleware.dailyByteQuota
 * @signature b.middleware.dailyByteQuota(opts)
 * @since     0.1.0
 * @related   b.middleware.rateLimit
 *
 * Per-IP rolling 24-hour byte budget. Tracks request + response
 * bytes per peer key (default: client IP). When a peer exceeds the
 * configured quota, further requests are refused with HTTP 429 +
 * `Retry-After`. The window slides per-second — a peer can't reset
 * by waiting past midnight. Composes `b.network.byteQuota`; handlers
 * that already know the byte cost of an op can call
 * `b.network.byteQuota.check`/`record` directly. Fails open (request
 * proceeds, audit emitted) when the backing cache is unreachable.
 *
 * Mount it before anything that reads the request body. A body sent without
 * `Content-Length` is counted as it arrives, so bytes read by earlier
 * middleware are left out of the total. A request that is cut off is charged
 * for the bytes the server received, and a response the handler had not ended
 * is charged for the writes that completed.
 *
 * @opts
 *   {
 *     bytesPerDay: number,                            // required, positive, finite
 *     getKey:      function(req): string|null,        // default: req client IP
 *     cache:       object,                            // null = in-memory single-node
 *     onDeny:      function(req, res, info): void,    // own the 429; info = { status, reason, quota, total, retryAfterSec }
 *     onExceeded:  function(req, res, info): void,    // legacy alias for onDeny
 *     problemDetails: boolean,                        // default false — emit RFC 9457 application/problem+json instead of the default JSON envelope
 *     skipPaths:   string[],
 *     now:         function(): number,
 *     audit:       boolean,                           // default true
 *   }
 *
 * @example
 *   var b = require("@blamejs/core");
 *   var app = b.router.create();
 *   app.use(b.middleware.dailyByteQuota({
 *     bytesPerDay: b.constants.BYTES.gib(2),
 *     skipPaths:   ["/healthz"],
 *   }));
 */
function create(opts) {
  opts = opts || {};
  validateOpts(opts, [
    "bytesPerDay", "cache", "getKey", "audit",
    "onDeny", "onExceeded", "problemDetails", "skipPaths", "now",
  ], "middleware.dailyByteQuota");

  if (typeof opts.bytesPerDay !== "number" || !isFinite(opts.bytesPerDay) || opts.bytesPerDay <= 0) {
    throw new DailyByteQuotaError("daily-byte-quota/bad-quota",
      "middleware.dailyByteQuota: opts.bytesPerDay must be a positive finite number; " +
      "use b.constants.BYTES.gib(N) / mib(N) for readable values");
  }
  var bytesPerDay = opts.bytesPerDay;
  var getKey = typeof opts.getKey === "function" ? opts.getKey : _defaultGetKey;
  var onDeny = typeof opts.onDeny === "function" ? opts.onDeny
    : (typeof opts.onExceeded === "function" ? opts.onExceeded : null);
  var problemMode = opts.problemDetails === true;
  var skipPaths = Array.isArray(opts.skipPaths) ? opts.skipPaths.slice() : [];
  var now = typeof opts.now === "function" ? opts.now : function () { return Date.now(); };

  var quota = networkByteQuota.create({
    bytesPerDay: bytesPerDay,
    cache:       opts.cache || null,
    audit:       false,
    now:         now,
  });
  var backend = quota._backend;

  var _shouldSkip = requestHelpers().makeSkipMatcher(
    { skipPaths: skipPaths, exact: true }, "middleware.dailyByteQuota");

  var _emitAudit = audit().namespaced("middleware.daily_byte_quota", opts.audit);

  var _emitMetric = observability().namespaced("middleware.daily_byte_quota");

  return async function dailyByteQuotaMiddleware(req, res, next) {
    if (_shouldSkip(req)) return next();
    var key;
    try { key = getKey(req); }
    catch (e) {
      _emitAudit("get_key_failed", "failure", { error: (e && e.message) || String(e) });
      return next();
    }
    if (!key) return next();

    var transfer = _countTransfer(req, res, function (bytes) {
      backend.account(key, bytes, now())
        .catch(function (e) { _emitAudit("backend_error", "failure", { phase: "account", error: (e && e.message) || String(e) }); });
    });

    var nowMs = now();
    var total;
    try { total = await backend.total(key, nowMs); }
    catch (e) {
      transfer.stop();
      _emitAudit("backend_error", "failure", { phase: "total", error: (e && e.message) || String(e) });
      return next();
    }
    if (total >= bytesPerDay) {
      transfer.stop();
      _emitMetric("refused", 1, { reason: "quota-exceeded" });
      _emitAudit("refused", "denied", { key: key, total: total, quota: bytesPerDay });
      var info = {
        status:          C.HTTP.STATUS.TOO_MANY_REQUESTS,
        reason:          "quota-exceeded",
        quota:           bytesPerDay,
        total:           total,
        retryAfterSec:   Math.ceil(C.TIME.hours(1) / C.TIME.seconds(1)),
      };
      denyResponse(req, res, {
        onDeny:        onDeny,
        problem:       problemMode,
        status:        C.HTTP.STATUS.TOO_MANY_REQUESTS,
        info:          info,
        problemCode:   "daily-byte-quota-exceeded",
        problemTitle:  "Too Many Requests",
        problemDetail: "Daily byte quota exceeded; retry after the indicated interval.",
        problemExt:    { quota: bytesPerDay, total: total, retryAfter: info.retryAfterSec },
        headers:       {
          "Retry-After":   String(info.retryAfterSec),
          "Cache-Control": "no-store",
        },
        contentType:   "application/json; charset=utf-8",
        body:          JSON.stringify({ error: "quota-exceeded", quota: bytesPerDay, total: total }),
        onThrow:       function (e) { _emitAudit("on_exceeded_threw", "failure", { error: (e && e.message) || String(e) }); },
      });
      return;
    }

    transfer.allow();
    return next();
  };
}

function _headerBytes(headers) {
  var bytes = 0;
  if (!headers || typeof headers !== "object") return bytes;
  Object.keys(headers).forEach(function (name) {
    var value = headers[name];
    bytes += Buffer.byteLength(name, "utf8") + 2 +
      (typeof value === "string" ? Buffer.byteLength(value, "utf8") : 0) + 2;
  });
  return bytes;
}

function _countTransfer(req, res, charge) {
  var headerBytes = _headerBytes(req.headers);
  var clen = req.headers && req.headers["content-length"] ? parseInt(req.headers["content-length"], 10) : NaN;
  var declared = isFinite(clen) && clen >= 0 ? clen : null;
  var received = 0;
  var sent = 0;
  var written = 0;
  var charged = 0;
  var replied = false;
  var stopped = false;
  var allowed = false;
  var due = false;
  var socket = null;

  var http2Stream = req.httpVersionMajor === 2 && req.stream ? req.stream : null;
  var source = http2Stream || req;
  if (typeof source.push === "function") {
    received = (source.readableLength || 0) + (http2Stream ? req.readableLength || 0 : 0);
    var origPush = source.push;
    source.push = function (chunk, encoding) {
      if (chunk) received += Buffer.byteLength(chunk, encoding);
      var more = origPush.call(source, chunk, encoding);
      if (chunk === null && replied) {
        settle();
        forgetSocket();
      }
      return more;
    };
    source.once("close", function () { if (replied) settle(); });
  }

  function isComplete() {
    if (http2Stream) return http2Stream.readableEnded === true && http2Stream.aborted !== true;
    return req.complete !== false;
  }

  function allow() {
    allowed = true;
    if (due) settle();
  }

  function settle() {
    if (stopped) return;
    if (!allowed) { due = true; return; }
    var body = declared !== null && isComplete() ? declared : received;
    var bytes = headerBytes + body + (replied ? sent : written) - charged;
    if (bytes <= 0) return;
    charged += bytes;
    charge(bytes);
  }

  function countSent(chunk, encoding) {
    if (replied || !chunk || typeof chunk === "function") return 0;
    if (req.method === "HEAD" || res.statusCode === C.HTTP.STATUS.NO_CONTENT ||
        res.statusCode === C.HTTP.STATUS.NOT_MODIFIED) return 0;
    var bytes = Buffer.byteLength(chunk, typeof encoding === "string" ? encoding : "utf8");
    sent += bytes;
    return bytes;
  }

  function forgetSocket() {
    if (socket) socket.removeListener("close", settle);
    socket = null;
  }

  function countRestOfBody() {
    if (http2Stream || req.complete !== false || typeof req.once !== "function") return;
    if (req.socket && typeof req.socket.once === "function") {
      socket = req.socket;
      socket.once("close", settle);
      req.once("close", forgetSocket);
    }
    if (typeof req._dump === "function") req._dump = countDiscardedBody;
  }

  function countDiscardedBody() {
    delete req._dump;
    if (stopped || req.complete !== false) { req._dump(); return; }
    req.removeAllListeners("data");
    req.resume();
  }

  var origWrite = res.write.bind(res);
  var origEnd = res.end.bind(res);
  res.write = function (chunk, encoding, cb) {
    var bytes = countSent(chunk, encoding);
    if (bytes === 0) return origWrite(chunk, encoding, cb);
    var callback = typeof encoding === "function" ? encoding : cb;
    return origWrite(chunk, typeof encoding === "function" ? undefined : encoding, function (err) {
      if (!err && !(http2Stream && http2Stream.destroyed === true)) written += bytes;
      if (typeof callback === "function") callback.apply(this, arguments);
    });
  };
  res.end = function (chunk, encoding, cb) {
    countSent(chunk, encoding);
    var first = !replied;
    replied = true;
    settle();
    if (first) countRestOfBody();
    return origEnd(chunk, encoding, cb);
  };
  if (typeof res.once === "function") res.once("close", settle);

  return { allow: allow, stop: function () { stopped = true; } };
}

module.exports = {
  create:                 create,
  DailyByteQuotaError:    DailyByteQuotaError,
  BINS_PER_DAY:           networkByteQuota.BINS_PER_DAY,
  _memoryBackend:         networkByteQuota._memoryBackend,
};
