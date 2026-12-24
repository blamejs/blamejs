// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// source-doc-parser — extract @primitive / @module / @concept blocks from
// framework lib/*.js source files. The parser itself is
// lib/source-doc-parser.js, which the MCP docs catalog (b.mcp.docs) also
// uses. This file keeps the path the wiki's tools load it from.
//
// Tag-ordering convention (enforced by validate-source-comment-blocks):
//
//   1. Single-line tags first: @primitive, @signature, @since,
//      @status, @compliance, @related, @anchor, @headingTag
//   2. Then the prose body: untagged lines, paragraphs separated by
//      blank lines.
//   3. Multi-line tags LAST: @opts, @example, @intro, @card, @section.
//      Each takes every following line as its value until the next @-tag
//      or the end of the block, so prose written after one becomes part
//      of that tag.
//
// Schema (a JSDoc-style /** */ comment block immediately before the
// function):
//
//   /**
//    * @primitive   b.csv.parse
//    * @signature   b.csv.parse(input, opts?)
//    * @since       0.4.0
//    * @status      stable
//    * @compliance  gdpr, soc2
//    * @related     b.csv.stringify, b.guardCsv
//    *
//    * Description prose. Multiple paragraphs separated by blank
//    * lines. Inline `code` and links pass through.
//    *
//    * @example
//    *   var rows = b.csv.parse("name,age");
//    */
//   function parse(input, opts) { ... }
//
// Module-level block (one per file, tagged @module):
//
//   /**
//    * @module b.uuid
//    *
//    * @intro
//    *   Namespace-wide prose.
//    */
//
// Exports:
//   parseBlock(raw)               { kind, tags, prose, ... } for one block
//   parseFile(source, path)       { module, duplicateModule, primitives,
//                                   concepts, abiTemplates, factory }
//   parseTree(rootDir)            the same record for every .js file
//   extractBlocks(source)         the raw blocks of one file
//   factoryTemplates(tree)        @abiTemplate blocks by factory kind
//   factoryPrimitives(rec, ns, templates, documented)
//                                 the blocks a defineGuard / defineParser
//                                   file gets from those templates
//   moduleNamespace(rec)          "csv" for a file tagged @module b.csv

module.exports = require("../../../lib/source-doc-parser");
