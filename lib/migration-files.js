// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var MIGRATION_FILE_RE = /^(\d+)-([A-Za-z0-9_-]+)\.js$/;
var MIGRATION_FILE_NAME_MAX_LENGTH = 255;

function isMigrationFileName(name) {
  return typeof name === "string" &&
         name.length > 0 &&
         name.length <= MIGRATION_FILE_NAME_MAX_LENGTH &&
         MIGRATION_FILE_RE.test(name);
}

function nextAppliedAt(newest) {
  var now = Date.now();
  var last = typeof newest === "string" ? Date.parse(newest) : NaN;
  return new Date(last >= now ? last + 1 : now).toISOString();
}

module.exports = {
  nextAppliedAt:                   nextAppliedAt,
  MIGRATION_FILE_RE:               MIGRATION_FILE_RE,
  MIGRATION_FILE_NAME_MAX_LENGTH:  MIGRATION_FILE_NAME_MAX_LENGTH,
  isMigrationFileName:             isMigrationFileName,
};
