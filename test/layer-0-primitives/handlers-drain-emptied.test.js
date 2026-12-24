// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * A handler whose buffer is emptied while a drain is running. shutdown() empties
 * it when it times out, and shutdownSync() always does. The drain finishes when
 * the buffer is empty and never calls flush with an empty batch.
 */

var helpers = require("../helpers");
var b     = helpers.b;
var check = helpers.check;

function _handler() {
  var state = { empty: 0, flushed: [], dropped: [] };
  state.opened = new Promise(function (resolve) { state.open = resolve; });
  state.handler = b.handlers.create({
    name:              "drain-emptied",
    maxBatch:          2,
    maxAgeMs:          b.constants.TIME.minutes(1),
    shutdownTimeoutMs: 50,
    onError:           function () {},
    deadLetter:        function (items) { state.dropped = state.dropped.concat(items); },
    flush:             async function (batch) {
      if (batch.length === 0) {
        state.empty += 1;
        if (state.empty > 5) await new Promise(function () {});
        return;
      }
      if (state.flushed.length === 0) await state.opened;
      state.flushed = state.flushed.concat(batch);
    },
  });
  for (var i = 1; i <= 6; i++) state.handler.emit(i);
  return state;
}

async function _finish(label, state) {
  var drained = false;
  state.handler.drain().then(function () { drained = true; });
  state.open();
  await helpers.waitUntil(function () { return drained || state.empty > 5; }, { label: label });
  check(label + ": the running drain finishes", drained, "empty batches=" + state.empty);
  check(label + ": flush is never called with an empty batch", state.empty === 0, state.empty);
  check(label + ": every item is flushed or handed to deadLetter once",
    state.flushed.concat(state.dropped).sort().join() === "1,2,3,4,5,6",
    state.flushed.join() + " / " + state.dropped.join());
}

async function run() {
  var timedOut = _handler();
  await timedOut.handler.shutdown();
  check("shutdown: the timeout hands the rest to deadLetter", timedOut.dropped.length === 4, timedOut.dropped.length);
  await _finish("shutdown", timedOut);

  var sync = _handler();
  await helpers.passiveObserve(10, "handler: the first batch is being flushed");
  sync.handler.shutdownSync("test");
  await _finish("shutdownSync", sync);
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); process.exit(0); },
    function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }
  );
}
