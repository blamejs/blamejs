// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module b.notify
 * @nav    Communication
 * @title  Notify
 *
 * @intro
 *   Pluggable notification dispatcher. One contract — `{ name, send }`
 *   — adapts any transport (Slack incoming-webhook, Discord, Microsoft
 *   Teams, PagerDuty, Twilio, FCM / APNs operator shim, plain
 *   developer log) and the dispatcher coordinates retry / timeout /
 *   circuit-breaker / observability / audit / PII redaction around it.
 *
 *   Composition over reinvention: every cross-cutting concern routes
 *   through an existing primitive — `b.retry.withRetry` for backoff +
 *   classification, `b.safeAsync.withTimeout` for per-call timeouts,
 *   `b.retry.CircuitBreaker` for per-channel breakers, `b.observability.
 *   tap` for span+counter wrapping, `b.audit.safeEmit` for audit rows
 *   (drop-silent on transport failure — observability sinks must not
 *   crash send), `b.requestHelpers.extractActorContext` for the 5 W's,
 *   `b.safeUrl.parse` + `b.httpClient.request` for HTTP I/O,
 *   `b.redact.redact` for default PII scrubbing of message contents
 *   before they hit the audit chain.
 *
 *   Built-in transports: `httpJson` (POST JSON / form to a URL — the
 *   workhorse for Slack / Discord / generic incoming-webhook
 *   integrations, with optional `b.webhook.signer` injection),
 *   `log` (fire-and-forget developer logger via `b.log`),
 *   `test` (captures sends to `.sent[]` for fixture inspection).
 *   Operators bring their own SDK shims for Twilio / FCM / APNs /
 *   Slack-API (the framework intentionally ships no vendor SDKs).
 *
 *   Out of scope by design: template rendering (use `b.template`),
 *   recipient preferences (operator concern), replacing `b.mail`
 *   (SMTP / MIME stays its own primitive), replacing
 *   `b.websocketChannels` (transient pub/sub vs retry-on-fail
 *   delivery).
 *
 * @card
 *   Pluggable notification dispatcher.
 */

var lazyRequire = require("./lazy-require");
var logModule = require("./log");
var numericChecks = require("./numeric-checks");
var requestHelpers = require("./request-helpers");
var safeAsync = require("./safe-async");
var safeUrl = require("./safe-url");
var validateOpts = require("./validate-opts");
var C = require("./constants");
var { NotifyError, _markUpstream, _markSameRequest, _transportClass } = require("./framework-error");

// Lazy-required modules to avoid load-order cycles. retry / observability /
// redact / httpClient don't currently import notify, but treating them
// the same way every primitive does keeps the load-order story uniform.
var retryHelper = lazyRequire(function () { return require("./retry"); });
var observability = lazyRequire(function () { return require("./observability"); });
var redact = lazyRequire(function () { return require("./redact"); });
var httpClient = lazyRequire(function () { return require("./http-client"); });

var _err = NotifyError.factory;
var DeliveryError = _transportClass(NotifyError);

var acceptedDeliveries = new WeakSet();

function _isAbort(err) {
  for (var depth = 0; err && depth < 8; depth += 1) {
    if (depth > 0 && retryHelper()._wasAccepted(err)) return false;
    if (err.code === "ABORT" || err.code === "ABORT_ERR" || err.name === "AbortError") return true;
    err = err.cause;
  }
  return false;
}

function _wasDelivered(err) {
  return !!err && (acceptedDeliveries.has(err) || acceptedDeliveries.has(err.cause));
}

var DEFAULTS = Object.freeze({
  auditSuccess:     true,
  auditFailures:    true,
  defaultTimeoutMs: C.TIME.seconds(30),
});

var ABORT_GRACE_MS = 50;

var _isFiniteNonNegative = numericChecks.isFiniteNonNegative;

function _validateTransport(name, t) {
  if (!t || typeof t !== "object") {
    throw _err("notify/bad-opt", "notify: transport for channel '" + name +
      "' must be an object with a send() function");
  }
  if (typeof t.send !== "function") {
    throw _err("notify/bad-opt", "notify: transport for channel '" + name +
      "' is missing required send() function");
  }
}

function _validateChannelEntry(name, entry) {
  if (typeof entry !== "object" || entry === null) {
    throw _err("notify/bad-opt", "notify: channel '" + name + "' must map to a transport or { transport, ... } object");
  }
  if (typeof entry.send === "function") {
    return { transport: entry, retry: null, breaker: null, timeoutMs: null, serialize: false };
  }
  if (entry.transport === undefined) {
    throw _err("notify/bad-opt", "notify: channel '" + name +
      "': must be a transport (with send fn) OR an object with .transport");
  }
  _validateTransport(name, entry.transport);
  if (entry.retry !== undefined && (typeof entry.retry !== "object" || entry.retry === null)) {
    throw _err("notify/bad-opt", "notify: channel '" + name + "' retry must be a b.retry.withRetry opts object");
  }
  if (entry.breaker !== undefined && entry.breaker !== null && typeof entry.breaker !== "object") {
    throw _err("notify/bad-opt", "notify: channel '" + name + "' breaker must be a b.retry.CircuitBreaker opts object or null");
  }
  if (entry.timeoutMs !== undefined && entry.timeoutMs !== 0 && !_isFiniteNonNegative(entry.timeoutMs)) {
    throw _err("notify/bad-opt", "notify: channel '" + name + "' timeoutMs must be a non-negative finite number (0 disables)");
  }
  if (entry.serialize !== undefined && typeof entry.serialize !== "boolean") {
    throw _err("notify/bad-opt", "notify: channel '" + name + "' serialize must be a boolean");
  }
  return {
    transport: entry.transport,
    retry:     entry.retry || null,
    breaker:   entry.breaker || null,
    timeoutMs: (entry.timeoutMs !== undefined) ? entry.timeoutMs : null,
    serialize: entry.serialize === true,
  };
}

function _validateCreateOpts(opts) {
  validateOpts.requireObject(opts, "notify.create", NotifyError);
  if (!opts.channels || typeof opts.channels !== "object") {
    throw _err("notify/bad-opt", "notify.create: channels must be an object mapping channel names to transports");
  }
  var keys = Object.keys(opts.channels);
  if (keys.length === 0) {
    throw _err("notify/bad-opt", "notify.create: channels object must have at least one channel");
  }
  validateOpts.auditShape(opts.audit, "notify.create", NotifyError);
  validateOpts.optionalBoolean(opts.auditSuccess, "notify.create: auditSuccess", NotifyError);
  validateOpts.optionalBoolean(opts.auditFailures, "notify.create: auditFailures", NotifyError);
  if (opts.redact !== undefined && opts.redact !== null && typeof opts.redact !== "function") {
    throw _err("notify/bad-opt", "notify.create: redact must be a function returning a redacted message");
  }
  if (opts.defaultTimeoutMs !== undefined &&
      opts.defaultTimeoutMs !== 0 &&
      !_isFiniteNonNegative(opts.defaultTimeoutMs)) {
    throw _err("notify/bad-opt", "notify.create: defaultTimeoutMs must be a non-negative finite number (0 disables)");
  }
  if (opts.defaultRetry !== undefined && opts.defaultRetry !== null &&
      (typeof opts.defaultRetry !== "object")) {
    throw _err("notify/bad-opt", "notify.create: defaultRetry must be a b.retry.withRetry opts object");
  }
  if (opts.defaultBreaker !== undefined && opts.defaultBreaker !== null &&
      typeof opts.defaultBreaker !== "object") {
    throw _err("notify/bad-opt", "notify.create: defaultBreaker must be a b.retry.CircuitBreaker opts object");
  }
  validateOpts.optionalObjectWithMethod(opts.queue, "enqueue",
    "notify.create: queue", NotifyError, "notify/bad-opt",
    "must be a b.queue-shaped handle (enqueue fn)");
  validateOpts.optionalFunction(opts.clock, "notify.create: clock", NotifyError);
}

/**
 * @primitive b.notify.transports.httpJson
 * @signature b.notify.transports.httpJson(opts)
 * @since     0.6.0
 * @status    stable
 * @related   b.notify.create, b.webhook.signer
 *
 * Built-in transport that POSTs the message as JSON (or
 * `application/x-www-form-urlencoded`) to a URL via `b.httpClient.
 * request`. Validates the URL at create time so bad URLs surface at
 * boot, not at first send. Optional `signing` slot accepts any object
 * with a `sign(body) → headers | { headers }` function — drop a
 * `b.webhook.signer` straight in for HMAC / PQC signed deliveries.
 * The default success classifier accepts HTTP 2xx; non-success
 * statuses throw an error with `statusCode` set so
 * `b.retry.isRetryable` classifies the response (429 / 503 / network
 * errors retry; permanent rejections don't). Each attempt is signed again
 * with the current time. When `sign` returns `{ headers, id }`, as a
 * `b.webhook.signer` does, the later attempts of one `b.notify` send call
 * `sign(body, { id })` with that id, so a receiver that checks for replays can
 * tell that it is the same message. A transport of your own that calls
 * this one passes on its third `send` argument to keep that, and to let the
 * channel timeout cancel the request. When it calls this one several times in
 * one attempt, each call has an id of its own. The next attempt uses the same
 * ids, matched by the message, the `headers` in the second argument, and the
 * order of calls in which both are equal.
 *
 * A message whose 2xx answer was cut short or stalled was accepted, so it is
 * not sent again. With an `httpClient` of your own, or in a transport of your
 * own that does not call this one, such an error is retried. Throw an error
 * with `permanent: true` there when the message must not be sent again.
 *
 * @opts
 *   url:           string,                             // required
 *   method:        "POST" | "PUT" | "PATCH",            // default "POST"
 *   bodyFormat:    "json" | "form",                     // default "json"
 *   headers:       { [k]: string },
 *   signing:       { sign(body, { id }?) => headers | { headers, id? } },
 *   successStatus: function (status) => boolean,
 *   allowHttp:     boolean,                             // default false (HTTPS-only)
 *   allowInternal: boolean,
 *   httpClient:    object,                              // override b.httpClient
 *   name:          string,                              // for audit + logs
 *
 * @example
 *   var b = require("@blamejs/core");
 *   var slack = b.notify.transports.httpJson({
 *     url:  "https://hooks.slack.com/services/T0/B0/X",
 *     name: "slack",
 *   });
 *   // → { name: "slack", send: async function (message, sendOpts) { ... } }
 */
function httpJson(opts) {
  if (!opts || typeof opts !== "object") {
    throw _err("notify/bad-opt", "notify.transports.httpJson: opts must be { url, ... }");
  }
  validateOpts.requireNonEmptyString(opts.url, "notify.transports.httpJson: url", NotifyError, "notify/bad-opt");
  validateOpts.optionalBoolean(opts.allowHttp,
    "notify.transports.httpJson: opts.allowHttp (anything other than a boolean was read for " +
    "its truthiness, so a plain-http endpoint was admitted)",
    NotifyError, "notify/bad-opt");
  validateOpts.optionalBoolean(opts.allowInternal,
    "notify.transports.httpJson: opts.allowInternal (anything other than a boolean was passed " +
    "through to the URL parser, which reads it as a permission)",
    NotifyError, "notify/bad-opt");
  var allowedProtocols = opts.allowHttp ? safeUrl.ALLOW_HTTP_ALL : safeUrl.ALLOW_HTTP_TLS;
  var allowInternal = opts.allowInternal != null ? opts.allowInternal : null;
  safeUrl.parse(opts.url, { allowedProtocols: allowedProtocols, errorClass: NotifyError });

  var method = opts.method || "POST";
  var bodyFormat = opts.bodyFormat || "json";
  if (bodyFormat !== "json" && bodyFormat !== "form") {
    throw _err("notify/bad-opt", "notify.transports.httpJson: bodyFormat must be 'json' or 'form'");
  }
  var staticHeaders = opts.headers || {};
  var signing = opts.signing || null;
  if (signing && typeof signing.sign !== "function") {
    throw _err("notify/bad-opt", "notify.transports.httpJson: signing must have a sign(body) function");
  }
  var successStatus = (typeof opts.successStatus === "function")
    ? opts.successStatus
    : function (s) { return typeof s === "number" && s >= 200 && s < 300; };
  var customClient = opts.httpClient || null;
  var name = opts.name || "httpJson";
  var signedIds = new WeakMap();
  var requestCounts = new WeakMap();

  function _httpFailure(status) {
    return _markUpstream(Object.assign(new Error("notify.httpJson: " + opts.url + " responded " + status),
      { code: "notify/http-failure", statusCode: status }));
  }

  function _sign(body, sendOpts, delivery) {
    var key = delivery && delivery.key;
    if (!key || !key.message) return signing.sign(body);
    var request = JSON.stringify([body, (sendOpts && sendOpts.headers) || null]);
    var count = requestCounts.getOrInsertComputed(key, function () { return new Map(); })
      .getOrInsertComputed(request, function () { return { next: 0 }; });
    var ids = signedIds.getOrInsertComputed(key.message, function () { return new Map(); })
      .getOrInsertComputed(request, function () { return []; });
    var position = count.next++;
    if (typeof ids[position] === "string") return signing.sign(body, { id: ids[position] });
    var signed = signing.sign(body);
    if (signed && signed.headers && typeof signed.id === "string") ids[position] = signed.id;
    return signed;
  }

  return {
    name: name,
    send: async function (message, sendOpts, delivery) {
      var client = customClient || httpClient();
      var contentType = bodyFormat === "form" ? "application/x-www-form-urlencoded" : "application/json";
      var body = bodyFormat === "form"
        ? new URLSearchParams(message || {}).toString() : JSON.stringify(message || {});
      var headers = Object.assign({ "Content-Type": contentType }, staticHeaders);
      if (sendOpts && sendOpts.headers) Object.assign(headers, sendOpts.headers);
      if (signing) {
        var signed = _sign(body, sendOpts, delivery);
        if (signed && typeof signed === "object" && !Array.isArray(signed)) {
          if (signed.headers) Object.assign(headers, signed.headers);
          else Object.assign(headers, signed);
        }
      }
      var startedAt = Date.now();
      var request = {
        method:           method,
        url:              opts.url,
        headers:          headers,
        body:             body,
        allowedProtocols: allowedProtocols,
        allowInternal:    allowInternal,
        errorClass:       DeliveryError,
      };
      if (delivery && delivery.signal) request.signal = delivery.signal;
      var res;
      try { res = await client.request(request); }
      catch (e) {
        if (!customClient && retryHelper()._wasAccepted(e)) acceptedDeliveries.add(e);
        else if (!customClient && e.code === "ABORT" && typeof e.answeredStatus === "number") throw _httpFailure(e.answeredStatus);
        throw e;
      }
      var status = (res && (res.statusCode || res.status)) || 0;
      if (!successStatus(status)) throw _httpFailure(status);
      return {
        id:         null,
        status:     "delivered",
        attempts:   1,
        durationMs: Date.now() - startedAt,
        response:   res,
      };
    },
  };
}

function logTransport(opts) {
  opts = opts || {};
  var logger;
  if (opts.logger && typeof opts.logger.info === "function") {
    logger = opts.logger;
  } else {
    logger = logModule.boot("notify.log");
  }
  return {
    name: opts.name || "log",
    send: async function (message, _sendOpts) {
      try { logger.info(JSON.stringify(message)); }
      catch (_e) { /* logger best-effort */ }
      return { id: null, status: "delivered", attempts: 1, durationMs: 0 };
    },
  };
}

function testTransport() {
  var sent = [];
  return {
    name: "test",
    sent: sent,
    send: async function (message, sendOpts) {
      sent.push({
        message: message,
        sendOpts: sendOpts || null,
        sentAt:   Date.now(),
      });
      return { id: null, status: "delivered", attempts: 1, durationMs: 0 };
    },
    clear: function () { sent.length = 0; },
  };
}

/**
 * @primitive b.notify.create
 * @signature b.notify.create(opts)
 * @since     0.6.0
 * @status    stable
 * @compliance soc2, gdpr
 * @related   b.notify.transports.httpJson
 *
 * Build a dispatcher bound to a set of named channels. Returns
 * `{ send, sendBatch, queue, addChannel, channels, transport }`:
 * `send` delivers one message through one channel with the full retry /
 * timeout / breaker / span+counter / audit stack; `sendBatch` settles
 * each input independently so one channel down doesn't fail the rest;
 * `queue` enqueues onto a `b.queue` handle for out-of-band delivery;
 * `addChannel` registers a new channel post-construction;
 * `channels()` lists registered names; `transport(name)` exposes the
 * raw transport handle for diagnostics. Each channel entry is either
 * a transport object directly (`{ send, name? }`) or a config wrapper
 * (`{ transport, retry?, breaker?, timeoutMs?, serialize? }`) so
 * operators tune retry / breaker / timeout / serialize per channel.
 *
 * A send that times out or loses its connection is retried, so a transport can
 * deliver one message more than once. Set `retry: { maxAttempts: 1 }` on a
 * channel whose messages must not repeat. The breaker counts one failure for
 * each send, after its last attempt. With `serialize: true` the next send
 * starts when the previous one has finished all its attempts. When a repeat is
 * refused after an attempt whose outcome is unknown, or refused with a 401, 403
 * or 409 after an attempt answered with a retryable status, `send` rejects with
 * the error of the earlier attempt, and `repeatError` holds the refusal.
 *
 * A transport is called as `send(message, sendOpts, delivery)`.
 * `delivery.signal` is an `AbortSignal` that fires when the attempt exceeds the
 * channel's timeout, before the next attempt starts. Pass it to the request the
 * transport makes: a request that ignores it keeps running next to the repeat.
 *
 * @opts
 *   channels:         { [name]: transport | { transport, retry?, breaker?, timeoutMs?, serialize? } },
 *   audit:            object,                          // b.audit handle
 *   auditSuccess:     boolean,                         // default true
 *   auditFailures:    boolean,                         // default true
 *   redact:           function (message) => any,       // default b.redact.redact
 *   defaultTimeoutMs: number,                          // default 30s, 0 disables
 *   defaultRetry:     object,                          // b.retry.withRetry opts
 *   defaultBreaker:   object,                          // b.retry.CircuitBreaker opts
 *   queue:            { enqueue(name, payload), registerHandler? },
 *   clock:            function () => number,           // ms
 *
 * @example
 *   var b = require("@blamejs/core");
 *   var notify = b.notify.create({
 *     channels: {
 *       slack: b.notify.transports.httpJson({ url: "https://hooks.slack.com/services/T0/B0/X" }),
 *       log:   b.notify.transports.log(),
 *     },
 *   });
 *   // → { send, sendBatch, queue, addChannel, channels, transport }
 */
function create(opts) {
  opts = opts || {};
  validateOpts(opts, [
    "channels", "audit", "auditSuccess", "auditFailures",
    "redact", "defaultTimeoutMs", "defaultRetry", "defaultBreaker",
    "queue", "clock",
  ], "notify");
  _validateCreateOpts(opts);
  var cfg = validateOpts.applyDefaults(opts, DEFAULTS);

  var auditSuccess  = cfg.auditSuccess;
  var auditFailures = cfg.auditFailures;
  var audit = opts.audit || null;
  var redactFn = (typeof opts.redact === "function")
    ? opts.redact
    : function (m) { return redact().redact(m); };
  var defaultTimeoutMs = cfg.defaultTimeoutMs;
  var defaultRetry = opts.defaultRetry || null;
  var defaultBreaker = opts.defaultBreaker || null;
  var operatorQueue = opts.queue || null;
  var clock = opts.clock || function () { return Date.now(); };

  var channels = {};
  var channelNames = Object.keys(opts.channels);
  for (var i = 0; i < channelNames.length; i++) {
    var n = channelNames[i];
    var entry = _validateChannelEntry(n, opts.channels[n]);
    var registry = {
      transport: entry.transport,
      retry:     entry.retry || defaultRetry,
      timeoutMs: (entry.timeoutMs === null) ? defaultTimeoutMs : entry.timeoutMs,
      breaker:   null,
      mutex:     null,
    };
    var breakerOpts = entry.breaker || defaultBreaker;
    if (breakerOpts) {
      registry.breaker = new (retryHelper().CircuitBreaker)(n, breakerOpts);
    }
    if (entry.serialize) registry.mutex = new safeAsync.Mutex();
    channels[n] = registry;
  }

  var _emitAudit = validateOpts.makeAuditEmitter(audit);

  function _actor(callerOpts) {
    return requestHelpers.resolveActorWithOverride(callerOpts);
  }

  function _redactedMetadata(channel, message, extra) {
    var redactedMessage;
    try { redactedMessage = redactFn(message); }
    catch (_e) { redactedMessage = "[redact-failed]"; }
    return Object.assign({
      channel:  channel,
      message:  redactedMessage,
    }, extra || {});
  }

  async function send(input) {
    if (!input || typeof input !== "object") {
      throw _err("notify/bad-opt", "notify.send: input must be { channel, message, ... }");
    }
    if (typeof input.channel !== "string" || input.channel.length === 0) {
      throw _err("notify/bad-opt", "notify.send: channel must be a non-empty string");
    }
    if (input.message === undefined || input.message === null) {
      throw _err("notify/missing-message", "notify.send: message is required");
    }
    var channel = input.channel;
    var entry = channels[channel];
    if (!entry) {
      throw _err("notify/no-channel", "notify.send: unknown channel '" + channel + "'");
    }
    var perCallTimeoutMs = (input.timeoutMs !== undefined) ? input.timeoutMs : entry.timeoutMs;
    var perCallRetry = input.retry || entry.retry;
    var message = input.message;

    var attemptCount = 0;
    var deliveryKey = {};
    var startedAt = clock();
    var transport = entry.transport;
    var transportName = transport.name || channel;

    async function _oneAttempt(attemptIdx) {
      attemptCount = attemptIdx;
      observability().safeEvent("notify.send.attempt", 1, { channel: channel, attempt: attemptIdx });
      var canceler = new AbortController();
      var sendPromise = entry.transport.send(message, input.sendOpts || null,
        { signal: canceler.signal, key: { message: deliveryKey } });
      var timed = (perCallTimeoutMs > 0)
        ? safeAsync.withTimeout(sendPromise, perCallTimeoutMs, { name: "notify." + channel })
        : sendPromise;
      try {
        return await timed;
      } catch (e) {
        if (e && e.code === "async/timeout") {
          canceler.abort();
          var ended = null;
          try {
            return await safeAsync.withTimeout(sendPromise, ABORT_GRACE_MS, { name: "notify." + channel + ".abort" });
          } catch (failure) { ended = failure; }
          observability().safeEvent("notify.send.timeout", 1, { channel: channel });
          var delivered = _wasDelivered(ended);
          if (ended && !delivered && ((ended.permanent === true && !_isAbort(ended)) ||
              (typeof ended.statusCode === "number" && !retryHelper()._wasAccepted(ended)))) throw ended;
          var timedOut = new DeliveryError("ETIMEDOUT",
            "notify.send: '" + channel + "' transport timed out after " + perCallTimeoutMs + "ms", false);
          if (delivered) {
            var answer = acceptedDeliveries.has(ended) ? ended : ended.cause;
            _markUpstream(timedOut).answeredStatus = answer.answeredStatus || answer.statusCode;
            acceptedDeliveries.add(timedOut);
          }
          throw timedOut;
        }
        throw e;
      }
    }

    function _allAttempts() {
      return retryHelper()._withDeliveryRetry(_oneAttempt, perCallRetry, _wasDelivered);
    }

    async function _deliver() {
      if (!entry.breaker) return await _allAttempts();
      try {
        return await entry.breaker.wrap(_allAttempts);
      } catch (e) {
        if (e && e.code === "CIRCUIT_OPEN") {
          observability().safeEvent("notify.send.breaker.open", 1, { channel: channel });
        }
        throw e;
      }
    }

    async function _deliverSerialized() {
      if (!entry.mutex) return await _deliver();
      await entry.mutex.acquire();
      try { return await _deliver(); }
      finally { entry.mutex.release(); }
    }

    return observability().tap("notify.send", { channel: channel }, async function () {
      try {
        var result = await _deliverSerialized();

        var durationMs = clock() - startedAt;
        observability().safeEvent("notify.send.success", 1, { channel: channel, durationMs: durationMs });
        if (auditSuccess) {
          _emitAudit("notify.send.success", {
            actor:    _actor(input),
            resource: { kind: "notify.channel", id: channel },
            outcome:  "success",
            metadata: _redactedMetadata(channel, message, {
              transport:  transportName,
              attempts:   attemptCount,
              durationMs: durationMs,
            }),
          });
        }
        return Object.assign({}, result, {
          channel:    channel,
          attempts:   attemptCount,
          durationMs: durationMs,
        });
      } catch (e) {
        observability().safeEvent("notify.send.failure", 1, {
          channel: channel,
          reason:  (e && e.code) || "unknown",
        });
        if (auditFailures) {
          _emitAudit("notify.send.failure", {
            actor:    _actor(input),
            resource: { kind: "notify.channel", id: channel },
            outcome:  "failure",
            reason:   (e && e.code) || "send-failed",
            metadata: _redactedMetadata(channel, message, {
              transport: transportName,
              attempts:  attemptCount,
              message_:  (e && e.message) || String(e),
            }),
          });
        }
        if (e && e.isNotifyError) throw e;
        var wrapped = new DeliveryError("notify/send-failed",
          "notify.send: '" + channel + "' failed after " + attemptCount + " attempt(s): " +
          ((e && e.message) || String(e)), retryHelper()._isDeliveryPermanent(e, _wasDelivered));
        wrapped.cause = e;
        if (e && e.repeatError) wrapped.repeatError = e.repeatError;
        if (e && typeof e.statusCode === "number") {
          wrapped.statusCode = e.statusCode;
          _markUpstream(wrapped);
        }
        throw _wasDelivered(e) ? _markSameRequest(wrapped, e) : _markUpstream(wrapped, e);
      }
    });
  }

  async function sendBatch(inputs) {
    if (!Array.isArray(inputs)) {
      throw _err("notify/bad-opt", "notify.sendBatch: inputs must be an array");
    }
    var promises = inputs.map(function (input) {
      return send(input).then(
        function (result) { return result; },
        function (err)    { return err; }
      );
    });
    var results = await Promise.all(promises);
    var ok = 0;
    var failed = 0;
    for (var i = 0; i < results.length; i++) {
      if (results[i] && results[i].isNotifyError) failed++;
      else ok++;
    }
    observability().safeEvent("notify.batch", 1, { size: inputs.length, ok: ok, failed: failed });
    return results;
  }

  var _queueHandlerRegistered = {};
  async function queue(input, queueOpts) {
    queueOpts = queueOpts || {};
    var q = queueOpts.queue || operatorQueue;
    if (!q || typeof q.enqueue !== "function") {
      throw _err("notify/no-queue", "notify.queue: requires a b.queue handle (pass at create or per-call)");
    }
    if (!input || typeof input !== "object" || typeof input.channel !== "string") {
      throw _err("notify/bad-opt", "notify.queue: input must be { channel, message, ... }");
    }
    var queueName = queueOpts.queueName || "notify";
    if (!_queueHandlerRegistered[queueName] && typeof q.registerHandler === "function") {
      try {
        q.registerHandler(queueName, async function (job) {
          var payload = (job && job.payload) || job;
          return send(payload);
        });
        _queueHandlerRegistered[queueName] = true;
      } catch (_e) { /* operator may register their own handler */ }
    }
    var jobId = await q.enqueue(queueName, input);
    observability().safeEvent("notify.queue.enqueued", 1, { channel: input.channel, queueName: queueName });
    return { jobId: jobId };
  }

  function addChannel(name, transport, channelOpts) {
    if (channels[name]) {
      throw _err("notify/channel-exists", "notify.addChannel: channel '" + name + "' already exists");
    }
    channelOpts = channelOpts || {};
    var entry = _validateChannelEntry(name,
      channelOpts.transport || channelOpts.send || transport
        ? Object.assign({ transport: transport }, channelOpts)
        : transport);
    var registry = {
      transport: entry.transport,
      retry:     entry.retry || defaultRetry,
      timeoutMs: (entry.timeoutMs === null) ? defaultTimeoutMs : entry.timeoutMs,
      breaker:   null,
      mutex:     null,
    };
    var breakerOpts = entry.breaker || defaultBreaker;
    if (breakerOpts) registry.breaker = new (retryHelper().CircuitBreaker)(name, breakerOpts);
    if (entry.serialize) registry.mutex = new safeAsync.Mutex();
    channels[name] = registry;
  }

  function listChannels() {
    return Object.keys(channels);
  }

  function transportFor(name) {
    var entry = channels[name];
    return entry ? entry.transport : null;
  }

  return {
    send:         send,
    sendBatch:    sendBatch,
    queue:        queue,
    addChannel:   addChannel,
    channels:     listChannels,
    transport:    transportFor,
  };
}

module.exports = {
  create:      create,
  NotifyError: NotifyError,
  DEFAULTS:    DEFAULTS,
  transports: {
    httpJson: httpJson,
    log:      logTransport,
    test:     testTransport,
  },
};
