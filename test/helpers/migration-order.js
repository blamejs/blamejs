// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Drives a migration runner through a system clock that steps back between two
 * migrations. The SQLite tests and the live PostgreSQL and MySQL tests share
 * it, so each backend is held to the same order.
 */

var fs = require("node:fs");
var os = require("node:os");
var path = require("node:path");
var { check } = require("./check");

// A row with this date stands for a migration recorded before the step.
var FUTURE = "2099-01-01T00:00:00.000Z";

var TABLES = ["mig_order_first", "mig_order_second", "mig_order_third"];

function migrationDir(prefix) {
  var root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  var migDir = path.join(root, "migrations");
  fs.mkdirSync(migDir);
  return {
    root:   root,
    migDir: migDir,
    write:  function (file, body) { fs.writeFileSync(path.join(migDir, file), body); },
    remove: function () { fs.rmSync(root, { recursive: true, force: true }); },
  };
}

function externalMigration(table) {
  return "module.exports = {\n" +
    "  up:   async function (xdb) { await xdb.query(\"CREATE TABLE " + table + " (id INTEGER)\", []); },\n" +
    "  down: async function (xdb) { await xdb.query(\"DROP TABLE " + table + "\", []); },\n};\n";
}

function _names(status) { return status.applied.map(function (r) { return r.name; }).join(); }

// The second file has the lower number, so sorting by name cannot stand in for
// the order of application.
//
// `runner` is { migrate, up(), write(file, table), setAppliedAt(file, iso) }.
async function assertMigrationOrder(label, runner) {
  runner.write("0005-first.js", TABLES[0]);
  await runner.up();
  await runner.setAppliedAt("0005-first.js", FUTURE);
  runner.write("0002-second.js", TABLES[1]);
  await runner.up();
  runner.write("0003-third.js", TABLES[2]);
  await runner.up();

  var status = await runner.migrate.status();
  check(label + ": status() lists the order of application after the clock stepped back",
    _names(status) === "0005-first.js,0002-second.js,0003-third.js", _names(status));
  check(label + ": every recorded time is a valid ISO timestamp",
    status.applied.every(function (r) { return new Date(r.appliedAt).toISOString() === r.appliedAt; }),
    JSON.stringify(status.applied));
  var one = await runner.migrate.down();
  check(label + ": down() reverses the last migration applied", one.reverted.join() === "0003-third.js", one.reverted.join());
  var rest = await runner.migrate.down({ steps: 2 });
  check(label + ": down({ steps: 2 }) reverses the others, newest first",
    rest.reverted.join() === "0002-second.js,0005-first.js", rest.reverted.join());
}

// The same check for b.externalDb.migrate on `backend`. `setAppliedAt` writes
// the tracking row, in the SQL of that backend.
async function assertExternalMigrationOrder(b, label, backend, setAppliedAt) {
  var dir = migrationDir("blamejs-xmig-order-");
  try {
    var migrate = b.externalDb.migrate.create({ dir: dir.migDir, backend: backend, signHistory: false });
    await assertMigrationOrder(label, {
      migrate: migrate,
      up: function () { return migrate.up(); },
      write: function (file, table) { dir.write(file, externalMigration(table)); },
      setAppliedAt: setAppliedAt,
    });
  } finally { dir.remove(); }
}

module.exports = {
  TABLES:                       TABLES,
  migrationDir:                 migrationDir,
  assertMigrationOrder:         assertMigrationOrder,
  assertExternalMigrationOrder: assertExternalMigrationOrder,
};
