// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

var nodeFs         = require("node:fs");
var nodePath       = require("node:path");
var atomicFile     = require("./atomic-file");
var codepointClass = require("./codepoint-class");

var BLOCK_RE = /\/\*\*([\s\S]*?)\*\//g;
var DEFAULT_ABI_SINCE = "0.7.5";

var MULTI_LINE_TAGS = new Set(["intro", "example", "opts", "section", "card"]);

function _trimNewlines(text) { return codepointClass.trimChars(text, "\n"); }

function _dedent(text) {
  if (!text) return text;
  var lines = text.split("\n");
  var minIndent = Infinity;
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];
    if (!line.trim()) continue;
    var m = line.match(/^[ \t]*/);
    var indent = m ? m[0].length : 0;
    if (indent < minIndent) minIndent = indent;
  }
  if (!isFinite(minIndent) || minIndent === 0) return text;
  return lines.map(function (l) {
    return l.length >= minIndent ? l.slice(minIndent) : l;
  }).join("\n");
}

function _stripCommentMarker(line) {
  return line.replace(/\r$/, "").replace(/^\s*\*\s?/, "");
}

function _normalizeBlock(raw) {
  return String(raw).split("\n").map(_stripCommentMarker);
}

function parseBlock(raw) {
  var lines = _normalizeBlock(raw);
  var tags = {};
  var prose = [];
  var current = null;
  var sawMultiLineThenProse = false;
  var openedMultiLine = false;

  function _flushMulti() {
    if (!current) return;
    var key = current.tag;
    var body = _trimNewlines(current.lines.join("\n")).split("\n").map(function (l) { return l.trimEnd(); }).join("\n");
    var value = _dedent(codepointClass.trimChars(body, "\n", { leading: false }));
    if (key === "example") {
      if (!Array.isArray(tags.examples)) tags.examples = [];
      tags.examples.push(value);
    } else if (key === "section") {
      if (!Array.isArray(tags.sections)) tags.sections = [];
      var sectionLines = value.split("\n");
      var heading = sectionLines.shift();
      tags.sections.push({
        heading: (heading || "").trim(),
        body:    _trimNewlines(sectionLines.join("\n")),
      });
    } else {
      tags[key] = value;
    }
    current = null;
  }

  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];
    var unindented = line.trimStart();
    var tagMatch = unindented.match(/^@([a-zA-Z][a-zA-Z0-9]*)\b/);
    if (tagMatch) {
      _flushMulti();
      var tag = tagMatch[1];
      var rest = unindented.slice(tagMatch[0].length).trimStart();
      if (MULTI_LINE_TAGS.has(tag)) {
        current = { tag: tag, lines: rest ? [rest] : [] };
        openedMultiLine = true;
      } else {
        tags[tag] = rest.trim();
      }
      continue;
    }
    if (current) {
      current.lines.push(line);
      var trimmed = line.trim();
      if (openedMultiLine && /^[A-Z]/.test(trimmed) && /[.!?]$/.test(trimmed)) {
        sawMultiLineThenProse = true;
      }
      continue;
    }
    prose.push(line);
  }
  _flushMulti();

  var kindFlags = [];
  if (tags.primitive) kindFlags.push("primitive");
  if (tags.module) kindFlags.push("module");
  if (tags.concept) kindFlags.push("concept");
  if (tags.abiTemplate) kindFlags.push("abiTemplate");

  return {
    kind:                kindFlags[0] || null,
    tags:                tags,
    prose:               _trimNewlines(prose.join("\n")),
    proseAfterMultiLine: sawMultiLineThenProse,
    mixedKind:           kindFlags.length > 1 ? kindFlags : null,
  };
}

function extractBlocks(source) {
  var blocks = [];
  BLOCK_RE.lastIndex = 0;
  var m;
  while ((m = BLOCK_RE.exec(source)) !== null) {
    blocks.push({
      raw:      m[1],
      startIdx: m.index,
    });
  }
  return blocks;
}

function _detectFactory(source) {
  var m = source.match(/module\.exports\s*=\s*(?:[a-zA-Z_$][a-zA-Z0-9_$]*\.)?define(Guard|Parser)\s*\(\s*\{/);
  if (!m) return null;
  var kind = "define" + m[1];
  var openIdx = m.index + m[0].lastIndexOf("{");
  var spec = _sliceObjectLiteral(source, openIdx);
  var errorClass = null;
  var name = null;
  var errCodePrefix = null;
  if (spec) {
    var nameMatch = spec.match(/(^|[\s,{])name\s*:\s*["']([^"']+)["']/);
    if (nameMatch) name = nameMatch[2];
    var ecpMatch = spec.match(/(^|[\s,{])errCodePrefix\s*:\s*["']([^"']+)["']/);
    if (ecpMatch) errCodePrefix = ecpMatch[2];

    var ecMatch = spec.match(/(^|[\s,{])errorClass\s*:\s*([a-zA-Z_$][a-zA-Z0-9_$]*)/);
    if (ecMatch) {
      errorClass = ecMatch[2];
    } else {
      var enMatch = spec.match(/(^|[\s,{])errorName\s*:\s*["']([^"']+)["']/);
      if (enMatch) {
        errorClass = enMatch[2];
      } else if (name) {
        errorClass = _defaultErrorClassName(name);
      }
    }
  }
  return {
    kind:       kind,
    errorClass: errorClass,
    codePrefix: errCodePrefix || name,
  };
}

function _defaultErrorClassName(name) {
  if (!name) return null;
  return "Guard" + name.charAt(0).toUpperCase() + name.slice(1) + "Error";
}

function _sliceObjectLiteral(source, openIdx) {
  var i = openIdx + 1;
  var depth = 1;
  var inStr = null;
  var inSlash = false;
  var inBlock = false;
  var prev = "";
  while (i < source.length && depth > 0) {
    var c = source[i];
    if (inSlash) {
      if (c === "\n") inSlash = false;
    } else if (inBlock) {
      if (prev === "*" && c === "/") inBlock = false;
    } else if (inStr) {
      if (c === "\\") { i += 2; prev = source[i - 1]; continue; }
      if (c === inStr) inStr = null;
    } else if (c === "/" && source[i + 1] === "/") {
      inSlash = true;
    } else if (c === "/" && source[i + 1] === "*") {
      inBlock = true;
    } else if (c === "\"" || c === "'" || c === "`") {
      inStr = c;
    } else if (c === "{") {
      depth++;
    } else if (c === "}") {
      depth--;
    }
    prev = c;
    i++;
  }
  if (depth !== 0) return null;
  return source.slice(openIdx, i);
}

function parseFile(source, sourcePath) {
  var blocks = extractBlocks(source);
  var out = {
    sourcePath:      sourcePath,
    module:          null,
    duplicateModule: false,
    primitives:      [],
    concepts:        [],
    abiTemplates:    [],
    factory:         _detectFactory(source),
  };
  for (var i = 0; i < blocks.length; i++) {
    var parsed = parseBlock(blocks[i].raw);
    if (parsed.kind === "module") {
      if (out.module) out.duplicateModule = true;
      out.module = parsed;
    } else if (parsed.kind === "primitive") {
      out.primitives.push(parsed);
    } else if (parsed.kind === "concept") {
      out.concepts.push(parsed);
    } else if (parsed.kind === "abiTemplate") {
      out.abiTemplates.push(parsed);
    }
  }
  return out;
}

function parseTree(rootDir) {
  var byPath = {};
  function _walk(dir) {
    var names;
    try { names = nodeFs.readdirSync(dir).sort(); } catch (_e) { return; }
    for (var i = 0; i < names.length; i++) {
      var name = names[i];
      if (name === "vendor" || name === "node_modules") continue;
      var full = nodePath.join(dir, name);
      var stat;
      try { stat = nodeFs.statSync(full); } catch (_e) { continue; }
      if (stat.isDirectory()) { _walk(full); continue; }
      if (!stat.isFile() || !name.endsWith(".js")) continue;
      var src;
      try { src = atomicFile.fdSafeReadSync(full, { encoding: "utf8", allowShortRead: true }); }
      catch (_e) { continue; }
      var parsed = parseFile(src, full);
      if (parsed.module || parsed.primitives.length > 0 || parsed.concepts.length > 0) {
        byPath[full] = parsed;
      }
    }
  }
  _walk(rootDir);
  return byPath;
}

function factoryTemplates(byPath) {
  var byKind = { defineGuard: [], defineParser: [] };
  Object.keys(byPath).forEach(function (file) {
    var tpls = byPath[file].abiTemplates || [];
    tpls.forEach(function (t) {
      var kind = t.tags && t.tags.abiTemplate;
      if (!kind) return;
      if (!byKind[kind]) byKind[kind] = [];
      byKind[kind].push(t);
    });
  });
  return byKind;
}

function moduleNamespace(rec) {
  if (rec.module && rec.module.tags && rec.module.tags.module) {
    return rec.module.tags.module.replace(/^\s*b\./, "");
  }
  return null;
}

function _semverLt(a, b) {
  var pa = String(a).split("-")[0].split(".").map(function (n) { return parseInt(n, 10) || 0; });
  var pb = String(b).split("-")[0].split(".").map(function (n) { return parseInt(n, 10) || 0; });
  for (var i = 0; i < 3; i++) {
    var da = pa[i] || 0;
    var db = pb[i] || 0;
    if (da !== db) return da < db;
  }
  return false;
}

function _factorySince(rec) {
  if (rec.module && rec.module.tags && rec.module.tags.since) return rec.module.tags.since;
  var earliest = null;
  rec.primitives.forEach(function (p) {
    var s = p.tags && p.tags.since;
    if (s && (!earliest || _semverLt(s, earliest))) earliest = s;
  });
  return earliest || DEFAULT_ABI_SINCE;
}

function _subAbi(text, ns, factory) {
  if (text === undefined || text === null) return text;
  return String(text)
    .replace(/\{NS\}/g, ns)
    .replace(/\{ERR\}/g, factory.errorClass || "the guard's error class")
    .replace(/\{CODE\}/g, factory.codePrefix || ns);
}

function _instantiateAbiTemplate(tpl, ns, factory, since) {
  var tags = tpl.tags || {};
  var newTags = {
    primitive: "b." + ns + "." + tags.method,
    signature: _subAbi(tags.signature, ns, factory),
    since:     since,
    status:    tags.status || "stable",
  };
  if (tags.compliance) newTags.compliance = tags.compliance;
  if (tags.related) newTags.related = _subAbi(tags.related, ns, factory);
  if (tags.opts !== undefined && tags.opts !== null) newTags.opts = _subAbi(tags.opts, ns, factory);
  if (Array.isArray(tags.examples)) {
    newTags.examples = tags.examples.map(function (ex) { return _subAbi(ex, ns, factory); });
  }
  return {
    kind:                "primitive",
    tags:                newTags,
    prose:               _subAbi(tpl.prose, ns, factory),
    proseAfterMultiLine: false,
    mixedKind:           null,
    abiSynthesized:      true,
  };
}

function factoryPrimitives(rec, ns, templates, documented) {
  if (!rec.factory) return [];
  var since = _factorySince(rec);
  var out = [];
  (templates[rec.factory.kind] || []).forEach(function (tpl) {
    var method = tpl.tags && tpl.tags.method;
    if (!method || documented[method]) return;
    documented[method] = true;
    out.push(_instantiateAbiTemplate(tpl, ns, rec.factory, since));
  });
  return out;
}

module.exports = {
  parseBlock:        parseBlock,
  parseFile:         parseFile,
  parseTree:         parseTree,
  extractBlocks:     extractBlocks,
  factoryTemplates:  factoryTemplates,
  factoryPrimitives: factoryPrimitives,
  moduleNamespace:   moduleNamespace,
};
