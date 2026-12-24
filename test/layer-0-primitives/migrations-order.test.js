// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * down() reverses the migration that was applied last, and status() lists
 * migrations in the order they were applied, when the system clock steps back
 * between two of them. Covers b.migrations, the migrationDir option of
 * b.db.init, and b.externalDb.migrate. The live PostgreSQL and MySQL data-layer
 * tests run the same check.
 */

var path = require("node:path");
var { DatabaseSync } = require("node:sqlite");
var dbSchema = require("../../lib/db-schema");
var helpers = require("../helpers");
var order = require("../helpers/migration-order");
var b = helpers.b;

function _local(table) {
  return "module.exports = {\n" +
    "  up:   function (db) { db['exec'](\"CREATE TABLE " + table + " (id INTEGER)\"); },\n" +
    "  down: function (db) { db['exec'](\"DROP TABLE " + table + "\"); },\n};\n";
}

async function testLocalRunner(label, up) {
  var d = order.migrationDir("blamejs-mig-order-");
  var db = new DatabaseSync(path.join(d.root, "db.sqlite"));
  try {
    var migrate = b.migrations.create({ db: db, dir: d.migDir });
    await order.assertMigrationOrder(label, {
      migrate: migrate,
      up: function () { return up(migrate, db, d.migDir); },
      write: function (file, table) { d.write(file, _local(table)); },
      setAppliedAt: function (file, at) {
        db.prepare("UPDATE _blamejs_migrations SET \"appliedAt\" = ? WHERE name = ?").run(at, file);
      },
    });
  } finally {
    db.close();
    d.remove();
  }
}

async function testExternalRunner() {
  var d = order.migrationDir("blamejs-xmig-db-");
  var driver = helpers._makeSqliteDriver(path.join(d.root, "db.sqlite"));
  b.externalDb._resetForTest();
  b.externalDb.init({ backends: { main: {
    connect: driver.connect, query: driver.query, close: driver.close, dialect: "postgres",
  } } });
  try {
    await order.assertExternalMigrationOrder(b, "b.externalDb.migrate", "main", function (file, at) {
      return b.externalDb.query(
        "UPDATE " + b.externalDb.migrate.TRACKING_TABLE + " SET \"appliedAt\" = $1 WHERE name = $2", [at, file]);
    });
  } finally {
    driver._close();
    b.externalDb._resetForTest();
    d.remove();
  }
}

async function run() {
  await testLocalRunner("b.migrations", function (migrate) { return migrate.up(); });
  await testLocalRunner("b.db.init migrationDir", function (migrate, db, dir) { return dbSchema.runMigrations(db, dir); });
  await testExternalRunner();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("[migrations-order] OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }
  );
}
