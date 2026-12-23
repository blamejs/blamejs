// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     b.mcp.docs
 * @nav        AI
 * @title      MCP Docs Catalog
 * @order      520
 *
 * @intro
 *   The framework's own documentation as MCP definitions. The catalog holds
 *   read-only tools and resources that `b.mcp.server.create` serves, so an
 *   MCP client can search the docs and read the exact signature and options
 *   of a primitive in the installed version.
 *
 *   `blamejs mcp serve` serves this catalog over stdin and stdout. Use the
 *   catalog directly to serve it from an application, alone or next to the
 *   application's own tools.
 *
 *   The text comes from the comment blocks in the framework's `lib/`
 *   directory. It is parsed on the first call that needs it and kept in
 *   memory. The catalog opens no network connection, vault, database or
 *   project file.
 *
 * @card
 *   Read-only MCP tools and resources that serve the installed framework's documentation: search, primitives, namespaces, concepts and the live API surface.
 */

var nodeFs       = require("node:fs");
var nodePath     = require("node:path");
var C            = require("./constants");
var apiSnapshot  = require("./api-snapshot");
var atomicFile   = require("./atomic-file");
var lazyRequire  = require("./lazy-require");
var parser       = require("./source-doc-parser");
var safeJson     = require("./safe-json");
var validateOpts = require("./validate-opts");
var { McpError } = require("./framework-error");

var blamejs = lazyRequire(function () { return require("../"); });

var PACKAGE_NAME       = "@blamejs/core";
var OTHER_GROUP        = "Other";
var DEFAULT_RESULTS    = 10;
var MAX_RESULTS        = 50;
var MAX_TERMS          = 16;
var MAX_QUERY          = 200;
var MAX_NAME           = 200;
var MAX_SUMMARY        = 250;
var MAX_SUGGESTIONS    = 5;
var MAX_API_MEMBERS    = 1000;
var MAX_API_DEPTH      = 3;
var NAMESPACES_PER_PAGE = 50;
var MAX_MANIFEST_BYTES = C.BYTES.kib(256);
var FRAMEWORK_FILES    = ["mcp-docs.js", "source-doc-parser.js", "wiki-concepts.js"];

var ANNOTATIONS = Object.freeze({
  readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false,
});

var STOP_WORDS = new Set([
  "a", "an", "and", "are", "can", "do", "does", "for", "from", "how", "i", "in", "is", "it", "my",
  "of", "on", "or", "the", "this", "to", "use", "using", "what", "when", "which", "with",
]);

var INSTRUCTIONS = "Documentation for the blamejs Node.js framework (" + PACKAGE_NAME + "), read from the installed version. " +
  "Call search_docs to find a primitive, then get_primitive for its signature, options and example before writing code. " +
  "Names start with \"b.\", the variable that holds the loaded " + PACKAGE_NAME + " module.";

function _own(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }

function _oneLine(text) { return String(text || "").replace(/\s+/g, " ").trim(); }

function _summary(text) {
  var line = _oneLine(String(text || "").trim().split(/\n[ \t]*\n/)[0]);
  if (line.length <= MAX_SUMMARY) return line;
  return line.slice(0, line.lastIndexOf(" ", MAX_SUMMARY - 3)) + "...";
}

function _commaList(text) {
  return String(text || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
}

function _byName(a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; }

function _canonicalName(given) {
  var name = String(given).trim();
  var open = name.indexOf("(");
  if (open !== -1) name = name.slice(0, open).trim();
  return name === "b" || name.indexOf("b.") === 0 ? name : "b." + name;
}

function _parentOf(name) { return name.slice(0, name.lastIndexOf(".")); }

function _primitive(block) {
  var tags = block.tags;
  var out = { name: tags.primitive, signature: tags.signature || tags.primitive, namespace: null };
  if (tags.since) out.since = tags.since;
  if (tags.status) out.status = tags.status;
  if (tags.compliance) out.compliance = _commaList(tags.compliance);
  out.related = _commaList(tags.related);
  out.description = block.prose.trim();
  if (tags.opts) out.options = tags.opts;
  out.examples = tags.examples || [];
  return out;
}

function _concept(block) {
  return {
    id:          block.tags.concept,
    title:       block.tags.title || block.tags.concept,
    description: block.prose.trim(),
    sections:    block.tags.sections || [],
    related:     _commaList(block.tags.related),
  };
}

function _words(name) {
  var words = new Set();
  name.slice(2).split(".").forEach(function (segment) {
    words.add(segment.toLowerCase());
    segment.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(" ").forEach(function (w) { words.add(w.toLowerCase()); });
  });
  return words;
}

function _declareNamespaces(index, files) {
  files.forEach(function (rec) {
    var ns = parser.moduleNamespace(rec);
    if (!ns) return;
    var name = "b." + ns;
    var tags = rec.module.tags;
    var known = index.namespaces.get(name);
    if (known) {
      if (tags.intro) known.description += "\n\n" + tags.intro;
      return;
    }
    index.namespaces.set(name, {
      name: name, title: tags.title || name, group: tags.nav || OTHER_GROUP,
      summary: _oneLine(tags.card) || _summary(tags.intro), description: tags.intro || "", primitives: [],
    });
  });
}

function _groupNear(index, name) {
  var family = name.split(".").slice(0, 2).join(".") + ".";
  var near = Array.from(index.namespaces.keys()).filter(function (n) { return n.indexOf(family) === 0; }).sort()[0];
  return near ? index.namespaces.get(near).group : OTHER_GROUP;
}

function _namespaceFor(index, name) {
  for (var at = name; at.length > 1; at = _parentOf(at)) {
    if (index.namespaces.has(at)) return index.namespaces.get(at);
  }
  var parent = _parentOf(name);
  if (parent === "b") parent = name;
  var made = {
    name: parent, title: parent, group: _groupNear(index, parent), summary: "", description: "", primitives: [],
  };
  index.namespaces.set(parent, made);
  return made;
}

function _addPrimitive(index, block) {
  var prim = _primitive(block);
  if (index.primitives.has(prim.name)) return;
  var ns = _namespaceFor(index, prim.name);
  prim.namespace = ns.name;
  ns.primitives.push(prim);
  index.primitives.set(prim.name, prim);
}

function _addFactoryMethods(index, files, templates) {
  files.forEach(function (rec) {
    if (!rec.factory) return;
    var ns = parser.moduleNamespace(rec);
    if (!ns) return;
    var documented = Object.create(null);
    index.namespaces.get("b." + ns).primitives.forEach(function (p) {
      documented[p.name.slice(p.name.lastIndexOf(".") + 1)] = true;
    });
    parser.factoryPrimitives(rec, ns, templates, documented).forEach(function (block) { _addPrimitive(index, block); });
  });
}

function _searchEntry(kind, name, title, summary, body, fields) {
  return {
    kind: kind, name: name, fields: fields, words: _words(kind === "concept" ? "b." + name.replace(/-/g, ".") : name),
    lowerName: name.toLowerCase(), title: title.toLowerCase(), summary: summary.toLowerCase(), body: body.toLowerCase(),
  };
}

function _buildSearch(index) {
  index.primitives.forEach(function (p) {
    var fields = { kind: "primitive", name: p.name, signature: p.signature };
    if (p.status) fields.status = p.status;
    if (p.since) fields.since = p.since;
    fields.summary = _summary(p.description);
    index.search.push(_searchEntry("primitive", p.name, "", fields.summary, p.description + "\n" + (p.options || ""), fields));
  });
  index.namespaces.forEach(function (n) {
    index.search.push(_searchEntry("namespace", n.name, n.title, n.summary, n.description,
      { kind: "namespace", name: n.name, title: n.title, summary: _summary(n.summary) }));
  });
  index.concepts.forEach(function (c) {
    var summary = _summary(c.description);
    var body = c.sections.map(function (s) { return s.heading + "\n" + s.body; }).join("\n");
    index.search.push(_searchEntry("concept", c.id, c.title, summary, c.description + "\n" + body,
      { kind: "concept", name: c.id, title: c.title, summary: summary }));
  });
}

function _installedSourceDir() {
  try {
    var manifest = safeJson.parse(atomicFile.fdSafeReadSync(nodePath.join(__dirname, "..", "package.json"),
      { maxBytes: MAX_MANIFEST_BYTES, encoding: "utf8" }));
    var installed = manifest.name === PACKAGE_NAME && FRAMEWORK_FILES.every(function (file) {
      return nodeFs.existsSync(nodePath.join(__dirname, file));
    });
    return installed ? __dirname : null;
  } catch (_e) { return null; }
}

function _buildIndex(sourceDir) {
  var tree = parser.parseTree(sourceDir);
  var files = Object.keys(tree).sort(function (a, b) {
    return a.length - b.length || (a < b ? -1 : 1);
  }).map(function (file) { return tree[file]; });
  var index = { primitives: new Map(), namespaces: new Map(), concepts: new Map(), search: [] };
  _declareNamespaces(index, files);
  files.forEach(function (rec) {
    rec.primitives.forEach(function (block) { _addPrimitive(index, block); });
    rec.concepts.forEach(function (block) { index.concepts.set(block.tags.concept, _concept(block)); });
  });
  if (index.primitives.size === 0) return null;
  _addFactoryMethods(index, files, parser.factoryTemplates(tree));
  index.namespaces.forEach(function (ns) { ns.primitives.sort(_byName); });
  index.ordered = Array.from(index.namespaces.values()).sort(_byName);
  _buildSearch(index);
  return index;
}

function _terms(query) {
  var all = Array.from(new Set(query.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)));
  var useful = all.filter(function (t) { return !STOP_WORDS.has(t) && t !== "b"; });
  return (useful.length > 0 ? useful : all).slice(0, MAX_TERMS).map(function (term) {
    var forms = [term];
    ["s", "es", "ing", "ed"].forEach(function (ending) {
      if (term.length - ending.length >= 4 && term.endsWith(ending)) forms.push(term.slice(0, -ending.length));
    });
    return forms;
  });
}

function _scoreForm(entry, form) {
  var score = entry.words.has(form) ? 40 : 0;
  if (form.length < 3) return score;
  if (score === 0 && entry.lowerName.indexOf(form) !== -1) score = 14;
  if (entry.title.indexOf(form) !== -1) score += 10;
  if (entry.summary.indexOf(form) !== -1) score += 8;
  if (entry.body.indexOf(form) !== -1) score += 3;
  return score;
}

function _score(entry, terms, exact) {
  var score = entry.lowerName === exact || entry.lowerName === exact.slice(2) ? 1000 : 0;
  var matched = 0;
  terms.forEach(function (forms) {
    var best = forms.reduce(function (top, form) { return Math.max(top, _scoreForm(entry, form)); }, 0);
    if (best > 0) matched += 1;
    score += best;
  });
  if (score === 0) return 0;
  score += matched * 20;
  return entry.fields.status === "deprecated" ? score / 2 : score;
}

function _search(index, query, keep) {
  var terms = _terms(query);
  if (terms.length === 0) return [];
  var exact = _canonicalName(query).toLowerCase();
  return index.search.filter(keep).map(function (entry) {
    return { score: _score(entry, terms, exact), entry: entry };
  }).filter(function (hit) { return hit.score > 0; }).sort(function (a, b) {
    return b.score - a.score || _byName(a.entry, b.entry) || (a.entry.kind < b.entry.kind ? -1 : 1);
  }).map(function (hit) { return hit.entry.fields; });
}

function _suggest(index, name, kind) {
  var near = _search(index, name, function (entry) { return entry.kind === kind; }).slice(0, MAX_SUGGESTIONS);
  return near.length === 0 ? "" : " Similar names: " + near.map(function (f) { return f.name; }).join(", ") + ".";
}

function _failure(text) { return { content: [{ type: "text", text: text }], isError: true }; }

function _answer(value) { return { structuredContent: value }; }

function _childNamespaces(index, name) {
  return index.ordered.filter(function (n) { return n.name.indexOf(name + ".") === 0; }).map(function (n) { return n.name; });
}

function _primitiveLine(p) {
  var line = { name: p.name, signature: p.signature };
  if (p.status) line.status = p.status;
  if (p.since) line.since = p.since;
  line.summary = _summary(p.description);
  return line;
}

function _namespaceRecord(index, name) {
  var ns = index.namespaces.get(name);
  var children = _childNamespaces(index, name);
  if (!ns && children.length === 0) return null;
  if (!ns) ns = { name: name, title: name, group: _groupNear(index, name), description: "", primitives: [] };
  return {
    name: ns.name, title: ns.title, group: ns.group, description: ns.description,
    primitives: ns.primitives.map(_primitiveLine), namespaces: children,
  };
}

function _searchDocs(index, args) {
  var within = args.namespace === undefined ? null : _canonicalName(args.namespace);
  if (within !== null && _namespaceRecord(index, within) === null) {
    return _failure("No namespace is named " + JSON.stringify(args.namespace) + "." + _suggest(index, args.namespace, "namespace"));
  }
  var found = _search(index, args.query, function (entry) {
    if (args.status !== undefined && entry.fields.status !== args.status) return false;
    if (within === null) return true;
    return entry.kind !== "concept" && (entry.name === within || entry.name.indexOf(within + ".") === 0);
  });
  return _answer({ query: args.query, total: found.length, results: found.slice(0, args.limit || DEFAULT_RESULTS) });
}

function _getPrimitive(index, args) {
  var found = index.primitives.get(_canonicalName(args.name));
  if (found) return _answer(found);
  return _failure("No documented primitive is named " + JSON.stringify(args.name) + "." + _suggest(index, args.name, "primitive"));
}

function _listNamespaces(index, args) {
  var list = index.ordered;
  if (args.group !== undefined) {
    var wanted = args.group.toLowerCase();
    list = list.filter(function (n) { return n.group.toLowerCase() === wanted; });
    if (list.length === 0) {
      var groups = Array.from(new Set(index.ordered.map(function (n) { return n.group; }))).sort();
      return _failure("No group is named " + JSON.stringify(args.group) + ". The groups are " + groups.join(", ") + ".");
    }
  }
  var start = 0;
  if (args.cursor !== undefined) {
    start = list.findIndex(function (n) { return n.name === args.cursor; });
    if (start === -1) return _failure("The cursor is not one this list returned.");
  }
  var out = {
    total: list.length,
    namespaces: list.slice(start, start + NAMESPACES_PER_PAGE).map(function (n) {
      return { name: n.name, title: n.title, group: n.group, summary: _summary(n.summary), primitives: n.primitives.length };
    }),
  };
  if (start + NAMESPACES_PER_PAGE < list.length) out.nextCursor = list[start + NAMESPACES_PER_PAGE].name;
  return _answer(out);
}

function _getNamespace(index, args) {
  var found = _namespaceRecord(index, _canonicalName(args.namespace));
  if (found) return _answer(found);
  return _failure("No namespace is named " + JSON.stringify(args.namespace) + "." + _suggest(index, args.namespace, "namespace"));
}

function _getConcept(index, args) {
  var found = index.concepts.get(args.id);
  if (found) return _answer(found);
  return _failure("No concept is named " + JSON.stringify(args.id) + ". The concepts are " +
    Array.from(index.concepts.keys()).join(", ") + ".");
}

function _apiEntry(path, node, index) {
  var out = { path: path, type: node.type };
  if (node.type === "function") out.arity = node.arity;
  if (node.type === "primitive") out.valueType = node.valueType;
  if (node.type === "instance") out.className = node.ctorName;
  if (index !== null && index.primitives.has(path)) out.documented = true;
  return out;
}

function _apiMembers(parent) {
  return Object.keys(parent.node.members || {}).map(function (key) {
    return { path: parent.path + "." + key, node: parent.node.members[key] };
  });
}

function _notExported(index, args, name, parent) {
  if (index !== null && index.primitives.has(name)) {
    return _answer({
      path: name, exported: false, documented: true,
      note: "This is a documented method of an object that the framework returns, not a module export. The closest exported " +
        "parent is " + parent + ". Call get_primitive for its signature and an example.",
    });
  }
  return _failure(JSON.stringify(args.path) + " is not a module export" +
    (index === null ? ", and the documentation is not available to check for a method of that name" : " and is not documented") +
    ". The closest exported parent is " + parent + "." + (index === null ? "" : _suggest(index, args.path, "primitive")));
}

function _lookupApi(root, index, args) {
  var path = "b";
  var node = root;
  var name = _canonicalName(args.path);
  var segments = name.split(".").slice(1);
  for (var i = 0; i < segments.length; i += 1) {
    if (!node.members || !_own(node.members, segments[i])) return _notExported(index, args, name, path);
    node = node.members[segments[i]];
    path += "." + segments[i];
  }
  var out = _apiEntry(path, node, index);
  out.exported = true;
  if (!node.members) return args.cursor === undefined ? _answer(out) : _failure("The cursor is not one this lookup returned.");
  var members = [];
  var level = [{ path: path, node: node }];
  for (var depth = args.depth || 1; depth > 0; depth -= 1) {
    level = level.flatMap(_apiMembers);
    members = members.concat(level);
  }
  var start = 0;
  if (args.cursor !== undefined) {
    start = members.findIndex(function (m) { return m.path === args.cursor; });
    if (start === -1) return _failure("The cursor is not one this lookup returned.");
  }
  var end = start + MAX_API_MEMBERS;
  out.total = members.length;
  out.members = members.slice(start, end).map(function (m) { return _apiEntry(m.path, m.node, index); });
  if (end < members.length) out.nextCursor = members[end].path;
  return _answer(out);
}

function _fence(language, text) { return "```" + language + "\n" + text + "\n```"; }

function _relatedLine(related) {
  return "Related: " + related.map(function (r) { return "`" + r + "`"; }).join(", ");
}

function _primitiveMarkdown(p) {
  var facts = ["Namespace: `" + p.namespace + "`"];
  if (p.since) facts.push("Since: " + p.since);
  if (p.status) facts.push("Status: " + p.status);
  if (p.compliance) facts.push("Compliance: " + p.compliance.join(", "));
  var parts = ["# " + p.name, "`" + p.signature + "`", facts.join("  \n"), p.description];
  if (p.options) parts.push("## Options", _fence("text", p.options));
  p.examples.forEach(function (example) { parts.push("## Example", _fence("javascript", example)); });
  if (p.related.length > 0) parts.push(_relatedLine(p.related));
  return parts.join("\n\n") + "\n";
}

function _namespaceMarkdown(ns) {
  var parts = ["# " + ns.name, ns.description || ns.title];
  if (ns.primitives.length > 0) {
    parts.push("## Primitives", ns.primitives.map(function (p) { return "- `" + p.signature + "`: " + p.summary; }).join("\n"));
  }
  if (ns.namespaces.length > 0) {
    parts.push("## Namespaces", ns.namespaces.map(function (n) { return "- `" + n + "`"; }).join("\n"));
  }
  return parts.join("\n\n") + "\n";
}

function _conceptMarkdown(c) {
  var parts = ["# " + c.title, c.description];
  c.sections.forEach(function (s) { parts.push("## " + s.heading, s.body); });
  if (c.related.length > 0) parts.push(_relatedLine(c.related));
  return parts.join("\n\n") + "\n";
}

/**
 * @primitive b.mcp.docs.catalog
 * @signature b.mcp.docs.catalog(opts?)
 * @since     0.21.10
 * @status    stable
 * @related   b.mcp.server.create, b.mcp.toolResult.sanitize, b.cli.main
 *
 * Return MCP definitions that serve the framework's documentation. The
 * result is `{ instructions, tools, resources, resourceTemplates }`, the
 * members `b.mcp.server.create` takes under the same names.
 *
 * Every tool is read-only and declares `annotations.readOnlyHint: true`, so
 * a server that holds only this catalog can be mounted with `public: true`.
 * A lookup matches a name exactly and an unknown name returns an `isError`
 * result with similar names. No argument is used as a file path or as a
 * regular expression.
 *
 * - `search_docs` ranks primitives, namespaces and concepts for a query. It returns 10 results by default and at most 50.
 * - `get_primitive` returns one primitive: signature, version, status, description, options and examples.
 * - `list_namespaces` lists the namespaces 50 at a time, optionally for one group.
 * - `get_namespace` returns a namespace, its primitives and the namespaces under it.
 * - `lookup_api` reads the module exports of the loaded framework. It returns the members of an object or the arity of a function. Members come 1000 at a time, and `nextCursor` reads the next page. A documented method of an object that the framework returns, for example `b.auth.oauth.exchangeCode`, is not a module export. For such a name the result has `exported: false` and `documented: true`.
 * - `get_concept` returns one of the concept pages.
 *
 * The resources are `blamejs://version`, `blamejs://primitive/{name}`,
 * `blamejs://namespace/{name}` and `blamejs://concept/{id}`. The last three
 * return Markdown.
 *
 * The documentation is read from the JavaScript files in `sourceDir`.
 * Without that option the catalog reads the `lib/` directory of the
 * installed `@blamejs/core` package. It checks first that the directory
 * belongs to the package, and otherwise reads nothing. A bundled or
 * single-executable build has no such directory. Every tool except
 * `lookup_api` then returns an `isError` result that says so, a read of a
 * resource template fails with -32603, and `blamejs://version` reports
 * zero documented entries.
 *
 * With `sourceDir`, the comment blocks of every JavaScript file under that
 * directory are served, so point it only at a copy of the framework's
 * `lib/` directory.
 *
 * Pass `sanitize: { posture: "audit-only" }` to `b.mcp.server.create`. The
 * documentation describes attacks, and the default posture refuses pages
 * that quote a script tag or a prompt-injection phrase. To serve your own
 * tools under the default posture, put them on a second server.
 *
 * @opts
 *   sourceDir: string,   // directory with the framework's source files; default: the installed lib/
 *
 * @example
 *   var server = b.mcp.server.create(Object.assign({
 *     name: "blamejs-docs", version: b.version,
 *     sanitize: { posture: "audit-only" },
 *   }, b.mcp.docs.catalog()));
 *   var reply = await server.handle({
 *     jsonrpc: "2.0", id: 1, method: "tools/call",
 *     params: { name: "get_primitive", arguments: { name: "b.csv.parse" } },
 *   }, { protocolVersion: "2025-11-25" });
 *   reply.result.structuredContent.signature;
 *   // → "b.csv.parse(input, opts?)"
 *   await server.close();
 */
function catalog(opts) {
  validateOpts.optionalPlainObject(opts, "mcp.docs.catalog", McpError, "mcp/bad-opts");
  validateOpts.checkOrThrow(opts, ["sourceDir"], "mcp.docs.catalog", McpError, "mcp/bad-opts");
  var sourceDir = opts ? opts.sourceDir : undefined;
  validateOpts.optionalNonEmptyString(sourceDir, "mcp.docs.catalog: sourceDir", McpError, "mcp/bad-opts");
  var built = null;
  var installedChecked = false;
  var api = null;

  function index() {
    if (built !== null) return built;
    if (sourceDir) {
      built = _buildIndex(sourceDir);
    } else if (!installedChecked) {
      installedChecked = true;
      var installed = _installedSourceDir();
      if (installed !== null) built = _buildIndex(installed);
    }
    return built;
  }

  function fromDocs(run) {
    return function (args) {
      var docs = index();
      if (docs === null) {
        return _failure("The documentation is not available because the framework's source files could not be read. " +
          "Run from an installed " + PACKAGE_NAME + " package, or pass sourceDir to b.mcp.docs.catalog. lookup_api still works.");
      }
      return run(docs, args);
    };
  }

  function markdown(find, render) {
    return function (params) {
      var docs = index();
      if (docs === null) throw new McpError("mcp/docs-unavailable", "the framework's source files could not be read");
      var record = find(docs, params);
      return record ? render(record) : null;
    };
  }

  function tool(name, title, description, properties, required, handler) {
    var inputSchema = { type: "object", additionalProperties: false, properties: properties };
    if (required.length > 0) inputSchema.required = required;
    return {
      name: name, title: title, description: description, inputSchema: inputSchema,
      annotations: ANNOTATIONS, handler: handler,
    };
  }

  function text(maxLength, description) {
    return { type: "string", minLength: 1, maxLength: maxLength, description: description };
  }

  return {
    instructions: INSTRUCTIONS,
    tools: [
      tool("search_docs", "Search the documentation",
        "Search the blamejs documentation. Returns matching primitives, namespaces and concepts with a one-paragraph " +
        "summary, best match first. Each result has a kind. Read its full text with get_primitive for a primitive, " +
        "get_namespace for a namespace or get_concept for a concept.",
        {
          query:     text(MAX_QUERY, "Words or a name, for example \"hash a password\" or \"b.csv.parse\"."),
          namespace: text(MAX_NAME, "Search only this namespace and those under it, for example \"b.auth\"."),
          status:    { enum: ["stable", "experimental", "deprecated"], description: "Return only primitives with this status." },
          limit:     { type: "integer", minimum: 1, maximum: MAX_RESULTS, description: "Number of results, 10 by default." },
        }, ["query"], fromDocs(_searchDocs)),
      tool("get_primitive", "Read one primitive",
        "Get the complete documentation of one blamejs primitive: signature, description, options, examples, the " +
        "version it was added in and related primitives.",
        { name: text(MAX_NAME, "The full name, for example \"b.auth.password.hash\".") }, ["name"], fromDocs(_getPrimitive)),
      tool("list_namespaces", "List namespaces",
        "List the blamejs namespaces with a summary of each, " + NAMESPACES_PER_PAGE + " at a time in name order.",
        {
          group:  text(MAX_NAME, "Return only this group, for example \"Crypto\" or \"HTTP\"."),
          cursor: text(MAX_NAME, "The nextCursor of the previous page."),
        }, [], fromDocs(_listNamespaces)),
      tool("get_namespace", "Read one namespace",
        "Get the introduction of one blamejs namespace, the signature and summary of each primitive in it, and the " +
        "namespaces under it.",
        { namespace: text(MAX_NAME, "The namespace, for example \"b.session\".") }, ["namespace"], fromDocs(_getNamespace)),
      tool("lookup_api", "Inspect the exported API",
        "Check what the installed blamejs version exports at a path. Returns the type, the arity of a function, or the " +
        "members of an object. It covers module exports only. A method of an object that a call returns, such as the " +
        "client from b.auth.oauth.create, is reported with exported: false when it is documented, and get_primitive describes it.",
        {
          path:  text(MAX_NAME, "The path, for example \"b.crypto\". \"b\" lists the top level."),
          depth: { type: "integer", minimum: 1, maximum: MAX_API_DEPTH, description: "Levels of members to return, 1 by default." },
          cursor: text(MAX_NAME, "The nextCursor of the previous page. Send the same path and depth with it."),
        }, ["path"], function (args) {
          if (api === null) api = { type: "object", members: apiSnapshot.capture(blamejs()).exports };
          return _lookupApi(api, index(), args);
        }),
      tool("get_concept", "Read one concept page",
        "Get a page about how blamejs works as a whole, for example its security defaults or how it validates input. " +
        "An unknown id returns the list of ids.",
        { id: text(MAX_NAME, "The concept id, for example \"security-defaults\".") }, ["id"], fromDocs(_getConcept)),
    ],
    resources: [{
      uri: "blamejs://version", name: "version", title: "Framework version", mimeType: "application/json",
      description: "The version of the installed framework and the number of documented entries.",
      read: function () {
        var docs = index();
        return JSON.stringify({
          package: PACKAGE_NAME, version: C.version,
          primitives: docs ? docs.primitives.size : 0,
          namespaces: docs ? docs.namespaces.size : 0,
          concepts:   docs ? docs.concepts.size : 0,
        });
      },
    }],
    resourceTemplates: [
      {
        uriTemplate: "blamejs://primitive/{name}", name: "primitive", title: "Primitive", mimeType: "text/markdown",
        description: "The documentation of one primitive, for example blamejs://primitive/b.csv.parse.",
        read: markdown(function (docs, params) { return docs.primitives.get(params.name); }, _primitiveMarkdown),
      },
      {
        uriTemplate: "blamejs://namespace/{name}", name: "namespace", title: "Namespace", mimeType: "text/markdown",
        description: "One namespace and its primitives, for example blamejs://namespace/b.csv.",
        read: markdown(function (docs, params) { return _namespaceRecord(docs, params.name); }, _namespaceMarkdown),
      },
      {
        uriTemplate: "blamejs://concept/{id}", name: "concept", title: "Concept", mimeType: "text/markdown",
        description: "One concept page, for example blamejs://concept/security-defaults.",
        read: markdown(function (docs, params) { return docs.concepts.get(params.id); }, _conceptMarkdown),
      },
    ],
  };
}

module.exports = {
  catalog: catalog,
};
