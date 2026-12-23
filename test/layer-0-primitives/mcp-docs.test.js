// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.mcp.docs.catalog — driven through b.mcp.server.create, which is how the
 * CLI and the wiki use it: every documented record is retrievable and under
 * the result cap, lookups are by exact name, output is deterministic, and a
 * missing source tree is reported as a tool error.
 */

var childProcess = require("node:child_process");
var fs      = require("node:fs");
var os      = require("node:os");
var path    = require("node:path");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;
var parser  = require("../../lib/source-doc-parser");

var LIB = path.join(__dirname, "..", "..", "lib");
var CTX = { protocolVersion: "2025-11-25" };

function codeOf(fn) {
  try { fn(); return null; }
  catch (e) { return (e && e.code) || String(e); }
}

function start(opts) {
  var catalog = b.mcp.docs.catalog(opts);
  var server = b.mcp.server.create(Object.assign({
    name: "docs", version: "1", audit: false, sanitize: { posture: "audit-only" },
  }, catalog));
  var id = 0;
  async function rpc(method, params) {
    id += 1;
    return server.handle({ jsonrpc: "2.0", id: id, method: method, params: params || {} }, CTX);
  }
  return {
    catalog: catalog,
    server:  server,
    rpc:     rpc,
    call: async function (name, args) {
      return (await rpc("tools/call", { name: name, arguments: args || {} })).result;
    },
    read: async function (uri) { return rpc("resources/read", { uri: uri }); },
  };
}

function names(result) { return result.structuredContent.results.map(function (r) { return r.name; }); }

async function testDefinitions(t) {
  var tools = (await t.rpc("tools/list")).result.tools;
  check("mcp docs: the six tools are listed", tools.map(function (x) { return x.name; }).join() ===
    "search_docs,get_primitive,list_namespaces,get_namespace,lookup_api,get_concept");
  check("mcp docs: every tool is declared read-only, idempotent and closed-world", tools.every(function (x) {
    return x.annotations.readOnlyHint === true && x.annotations.destructiveHint === false &&
      x.annotations.idempotentHint === true && x.annotations.openWorldHint === false;
  }));
  check("mcp docs: every tool refuses an unknown argument", (await Promise.all(tools.map(function (x) {
    return t.call(x.name, { nope: 1 });
  }))).every(function (r) { return r.isError === true; }));
  check("mcp docs: a public middleware accepts the catalog",
    typeof t.server.middleware({ public: true }) === "function");
  var templates = (await t.rpc("resources/templates/list")).result.resourceTemplates;
  check("mcp docs: the resource templates are listed", templates.map(function (x) { return x.uriTemplate; }).join() ===
    "blamejs://primitive/{name},blamejs://namespace/{name},blamejs://concept/{id}");
  check("mcp docs: an unknown option throws", codeOf(function () { b.mcp.docs.catalog({ dir: "x" }); }) === "mcp/bad-opts");
  check("mcp docs: a sourceDir that is not a string throws", codeOf(function () { b.mcp.docs.catalog({ sourceDir: 7 }); }) === "mcp/bad-opts");
}

async function testEveryRecord(t) {
  var tree = parser.parseTree(LIB);
  var documented = [];
  var modules = {};
  var concepts = [];
  Object.keys(tree).forEach(function (file) {
    var ns = parser.moduleNamespace(tree[file]);
    if (ns) modules["b." + ns] = true;
    tree[file].primitives.forEach(function (p) { documented.push(p); });
    tree[file].concepts.forEach(function (c) { concepts.push(c.tags.concept); });
  });
  check("mcp docs: the source tree has documented primitives", documented.length > 1800);

  var failed = [];
  for (var i = 0; i < documented.length; i += 1) {
    var name = documented[i].tags.primitive;
    var r = await t.call("get_primitive", { name: name });
    if (r.isError || r.structuredContent.name !== name || !r.structuredContent.description ||
        r.structuredContent.signature !== documented[i].tags.signature) failed.push(name);
  }
  check("mcp docs: every documented primitive is returned under the result cap", failed.length === 0, failed.slice(0, 5).join());

  var listed = [];
  var pages = 0;
  var cursor;
  do {
    var page = (await t.call("list_namespaces", cursor ? { cursor: cursor } : {})).structuredContent;
    page.namespaces.forEach(function (n) { listed.push(n.name); });
    cursor = page.nextCursor;
    pages += 1;
  } while (cursor && pages < 100);
  check("mcp docs: paging lists every namespace once, in order", pages > 1 &&
    new Set(listed).size === listed.length && listed.slice().sort().join() === listed.join() &&
    Object.keys(modules).every(function (m) { return listed.indexOf(m) !== -1; }));

  var total = 0;
  var bad = [];
  for (var n = 0; n < listed.length; n += 1) {
    var ns = await t.call("get_namespace", { namespace: listed[n] });
    if (ns.isError || ns.structuredContent.primitives.length === 0) bad.push(listed[n]);
    else total += ns.structuredContent.primitives.length;
  }
  check("mcp docs: every namespace is returned under the result cap with its primitives", bad.length === 0, bad.join());
  check("mcp docs: the namespaces hold every primitive, factory-built guard methods included", total > documented.length);

  var missing = [];
  for (var c = 0; c < concepts.length; c += 1) {
    var concept = await t.call("get_concept", { id: concepts[c] });
    if (concept.isError || concept.structuredContent.sections.length === 0) missing.push(concepts[c]);
  }
  check("mcp docs: every concept is returned with its sections", concepts.length >= 6 && missing.length === 0, missing.join());
}

async function testLookups(t) {
  var hash = (await t.call("get_primitive", { name: "b.auth.password.hash" })).structuredContent;
  check("mcp docs: a primitive carries its signature, version, options and examples",
    /^b\.auth\.password\.hash\(/.test(hash.signature) && /^\d+\.\d+\.\d+$/.test(hash.since) &&
    hash.examples.length > 0 && Array.isArray(hash.related) && hash.namespace.indexOf("b.auth") === 0);
  check("mcp docs: the b. prefix and a call suffix are optional",
    (await t.call("get_primitive", { name: "auth.password.hash()" })).structuredContent.name === "b.auth.password.hash");
  var gate = (await t.call("get_primitive", { name: "b.guardCsv.compliancePosture" })).structuredContent;
  check("mcp docs: a factory-built guard method is documented with its own names",
    gate.namespace === "b.guardCsv" && JSON.stringify(gate).indexOf("{NS}") === -1);
  var miss = await t.call("get_primitive", { name: "b.auth.password.hsh" });
  check("mcp docs: an unknown primitive is an error that names near matches",
    miss.isError === true && /b\.auth\.password\./.test(miss.content[0].text));
  var hostile = ["__proto__", "constructor", "b.__proto__", "b.constructor", "toString", "../../package.json", "b.crypto\u0000"];
  var refused = [];
  for (var i = 0; i < hostile.length; i += 1) {
    refused.push((await t.call("get_primitive", { name: hostile[i] })).isError === true);
    refused.push((await t.call("get_namespace", { namespace: hostile[i] })).isError === true);
    refused.push((await t.call("get_concept", { id: hostile[i] })).isError === true);
    refused.push((await t.call("lookup_api", { path: hostile[i] })).isError === true);
  }
  check("mcp docs: inherited names, paths and control characters match nothing", refused.every(Boolean));
  var auth = (await t.call("get_namespace", { namespace: "b.auth" })).structuredContent;
  check("mcp docs: a parent without its own page lists the namespaces under it",
    auth.namespaces.indexOf("b.auth.password") !== -1);
  var group = (await t.call("list_namespaces", { group: "ai" })).structuredContent;
  check("mcp docs: the group filter ignores case", group.namespaces.length > 0 &&
    group.namespaces.every(function (n) { return n.group === "AI"; }) &&
    group.namespaces.some(function (n) { return n.name === "b.mcp.docs"; }));
  check("mcp docs: an unknown group and an unknown cursor are errors",
    (await t.call("list_namespaces", { group: "nope" })).isError === true &&
    (await t.call("list_namespaces", { cursor: "b.nope" })).isError === true);
}

async function testSearch(t) {
  var first = await t.call("search_docs", { query: "how do I hash passwords" });
  check("mcp docs: a question finds the primitive", names(first).slice(0, 3).indexOf("b.auth.password.hash") !== -1, names(first).join());
  check("mcp docs: the result is mirrored as text", JSON.stringify(first.structuredContent) === first.content[0].text);
  check("mcp docs: the same query returns the same bytes on another catalog",
    (await start().call("search_docs", { query: "how do I hash passwords" })).content[0].text === first.content[0].text);
  check("mcp docs: an exact name ranks first", names(await t.call("search_docs", { query: "b.csv.parse" }))[0] === "b.csv.parse");
  check("mcp docs: a camel-case name matches its words",
    names(await t.call("search_docs", { query: "rate limit" })).indexOf("b.middleware.rateLimit") !== -1);
  check("mcp docs: the default and maximum limits hold",
    names(await t.call("search_docs", { query: "create" })).length === 10 &&
    names(await t.call("search_docs", { query: "create", limit: 50 })).length === 50 &&
    (await t.call("search_docs", { query: "create", limit: 51 })).isError === true);
  var scoped = await t.call("search_docs", { query: "verify", namespace: "auth", limit: 50 });
  check("mcp docs: the namespace filter covers nested namespaces only",
    names(scoped).length > 5 && names(scoped).every(function (n) { return n.indexOf("b.auth") === 0; }));
  var old = (await t.call("search_docs", { query: "create", status: "experimental", limit: 50 })).structuredContent;
  check("mcp docs: the status filter holds", old.results.length > 0 && old.results.every(function (r) { return r.status === "experimental"; }));
  var none = (await t.call("search_docs", { query: "\ud83d\ude00" })).structuredContent;
  check("mcp docs: a query with no words returns no results", none.total === 0 && none.results.length === 0);
}

// The description of search_docs names the tool that reads each kind of result.
async function testSearchNamesTheReader(t) {
  var described = b.mcp.docs.catalog().tools[0].description;
  var argument = { get_primitive: "name", get_namespace: "namespace", get_concept: "id" };
  for (var kind of ["primitive", "namespace", "concept"]) {
    var hit = null;
    for (var query of ["b.csv", "security defaults"]) {
      hit = hit || (await t.call("search_docs", { query: query, limit: 50 })).structuredContent.results
        .find(function (r) { return r.kind === kind; });
    }
    var named = new RegExp("(get_\\w+) for a " + kind + "\\b").exec(described);
    check("mcp docs: search_docs names a tool for a " + kind + " result", !!hit && named !== null, described);
    var args = {};
    args[argument[named[1]]] = hit.name;
    var read = await t.call(named[1], args);
    check("mcp docs: that tool reads the " + kind + " result", read.isError !== true, JSON.stringify(read).slice(0, 200));
  }
}

async function testApi(t) {
  var root = (await t.call("lookup_api", { path: "b" })).structuredContent;
  check("mcp docs: the root lists the top-level names", root.type === "object" &&
    root.members.some(function (m) { return m.path === "b.crypto" && m.type === "object"; }) &&
    root.members.every(function (m) { return m.path.split(".").length === 2; }));
  var deep = (await t.call("lookup_api", { path: "b", depth: 3 })).structuredContent;
  check("mcp docs: a large answer is bounded and has a cursor for the rest",
    deep.members.length === 1000 && deep.total > 1000 && typeof deep.nextCursor === "string");
  var paths = [];
  for (var page = deep; page; ) {
    paths = paths.concat(page.members.map(function (m) { return m.path; }));
    page = page.nextCursor === undefined || paths.length > deep.total ? null
      : (await t.call("lookup_api", { path: "b", depth: 3, cursor: page.nextCursor })).structuredContent;
  }
  check("mcp docs: the pages hold every member once",
    paths.length === deep.total && new Set(paths).size === deep.total, paths.length + " of " + deep.total);
  check("mcp docs: a small answer has no cursor", root.nextCursor === undefined);
  check("mcp docs: a lookup refuses a cursor it did not return",
    (await t.call("lookup_api", { path: "b", cursor: "b.nope" })).isError === true &&
    (await t.call("lookup_api", { path: "b.csv.parse", cursor: "b.csv" })).isError === true);
  var fn = (await t.call("lookup_api", { path: "b.csv.parse()" })).structuredContent;
  check("mcp docs: a function reports its arity and that it is documented",
    fn.type === "function" && fn.arity === b.csv.parse.length && fn.documented === true && fn.path === "b.csv.parse");
  check("mcp docs: a member that does not exist is an error naming the closest parent",
    /b\.csv\b/.test((await t.call("lookup_api", { path: "b.csv.nope" })).content[0].text));
}

async function testDocumentedMethods(t) {
  var documented = [];
  var tree = parser.parseTree(LIB);
  Object.keys(tree).forEach(function (file) {
    tree[file].primitives.forEach(function (p) { documented.push(p.tags.primitive); });
  });
  var denied = [];
  var methods = 0;
  for (var i = 0; i < documented.length; i += 1) {
    var answer = await t.call("lookup_api", { path: documented[i] });
    if (answer.isError) denied.push(documented[i]);
    else if (answer.structuredContent.exported === false) methods += 1;
  }
  check("mcp docs: lookup_api denies no documented name", denied.length === 0, denied.slice(0, 5).join());
  check("mcp docs: some documented names are methods of returned objects", methods > 0);
  var method = (await t.call("lookup_api", { path: "auth.oauth.exchangeCode()" })).structuredContent;
  check("mcp docs: a documented method is reported as not exported and points at get_primitive", !!method &&
    method.path === "b.auth.oauth.exchangeCode" && method.exported === false && method.documented === true &&
    method.type === undefined && /b\.auth\.oauth\b/.test(method.note) && /get_primitive/.test(method.note));
  check("mcp docs: a path that is exported says so",
    (await t.call("lookup_api", { path: "b.csv.parse" })).structuredContent.exported === true);
  var unknown = await t.call("lookup_api", { path: "b.auth.oauth.exchangeCod" });
  check("mcp docs: a name that is neither exported nor documented is an error with similar names",
    unknown.isError === true && /b\.auth\.oauth\.exchangeCode\b/.test(unknown.content[0].text));
  var tool = (await t.rpc("tools/list")).result.tools.filter(function (x) { return x.name === "lookup_api"; })[0];
  check("mcp docs: the lookup_api description says it covers module exports",
    /exports/.test(tool.description) && !/confirm that a name exists/.test(tool.description));
}

async function testResources(t) {
  var prim = (await t.read("blamejs://primitive/b.csv.parse")).result.contents[0];
  check("mcp docs: a primitive resource is Markdown", prim.mimeType === "text/markdown" &&
    prim.text.indexOf("# b.csv.parse") === 0 && prim.text.indexOf("```javascript") !== -1);
  check("mcp docs: a namespace resource lists its primitives",
    (await t.read("blamejs://namespace/b.csv")).result.contents[0].text.indexOf("`b.csv.parse(") !== -1);
  check("mcp docs: a concept resource has its sections",
    (await t.read("blamejs://concept/security-defaults")).result.contents[0].text.indexOf("\n## ") !== -1);
  var version = JSON.parse((await t.read("blamejs://version")).result.contents[0].text);
  check("mcp docs: the version resource reports the loaded framework", version.version === b.version && version.primitives > 1800);
  check("mcp docs: an unknown resource is -32002 for a client that sent initialize",
    (await t.read("blamejs://primitive/b.nope")).error.code === -32002 &&
    (await t.read("blamejs://concept/..%2f..%2fpackage.json")).error.code === -32002);
}

async function testNoSource() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-mcp-docs-"));
  try {
    var t = start({ sourceDir: dir });
    var answers = [
      await t.call("search_docs", { query: "hash" }),
      await t.call("get_primitive", { name: "b.csv.parse" }),
      await t.call("list_namespaces"),
      await t.call("get_namespace", { namespace: "b.csv" }),
      await t.call("get_concept", { id: "welcome" }),
    ];
    check("mcp docs: without source files the docs tools return an error that names sourceDir", answers.every(function (r) {
      return r.isError === true && /source files/.test(r.content[0].text) && /sourceDir/.test(r.content[0].text) &&
        r.content[0].text.indexOf(dir) === -1;
    }));
    check("mcp docs: lookup_api answers without source files",
      (await t.call("lookup_api", { path: "b.csv.parse" })).structuredContent.type === "function");
    fs.writeFileSync(path.join(dir, "one.js"), "/**\n * @primitive b.one.go\n * @signature b.one.go()\n *\n * Goes.\n */\n");
    check("mcp docs: source files that appear later are read",
      (await t.call("get_primitive", { name: "b.one.go" })).structuredContent.description === "Goes.");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

var BUNDLED_APP = [
  "var fs = require('node:fs');",
  "var path = require('node:path');",
  "var ROOT = __dirname;",
  "var reads = [];",
  "var readdirSync = fs.readdirSync;",
  "fs.readdirSync = function (dir) { reads.push(String(dir)); return readdirSync.apply(fs, arguments); };",
  "var b = require(FRAMEWORK);",
  "function start(opts) {",
  "  return b.mcp.server.create(Object.assign({ name: 'd', version: '1', audit: false, sanitize: { posture: 'audit-only' } },",
  "    b.mcp.docs.catalog(opts)));",
  "}",
  "async function call(server, name, args) {",
  "  var reply = await server.handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: name, arguments: args } },",
  "    { protocolVersion: '2025-11-25' });",
  "  return { isError: reply.result.isError === true, text: reply.result.content[0].text };",
  "}",
  "(async function () {",
  "  var server = start();",
  "  var out = {",
  "    search:     await call(server, 'search_docs', { query: 'payment' }),",
  "    ownName:    await call(server, 'get_primitive', { name: 'b.pay.run' }),",
  "    primitive:  await call(server, 'get_primitive', { name: 'b.csv.parse' }),",
  "    namespaces: await call(server, 'list_namespaces', {}),",
  "    api:        await call(server, 'lookup_api', { path: 'b.csv.parse' }),",
  "  };",
  "  out.reads = reads.filter(function (dir) { return path.resolve(dir).indexOf(path.resolve(ROOT)) === 0; });",
  "  out.fromSource = await call(start({ sourceDir: SOURCE }), 'get_primitive', { name: 'b.csv.parse' });",
  "  out.snapshotCode = await b.cli.main(['api-snapshot', 'capture', '--file', path.join(ROOT, 'snap.json')], {",
  "    stdout: { write: function () {} }, stderr: { write: function () {} }, env: {}, cwd: ROOT,",
  "  });",
  "  out.snapshotHasFramework = /\"csv\"/.test(fs.readFileSync(path.join(ROOT, 'snap.json'), 'utf8'));",
  "  out.ranAppIndex = fs.existsSync(path.join(ROOT, 'app-index-ran'));",
  "  console.log('RESULT ' + JSON.stringify(out));",
  "  process.exit(0);",
  "})().catch(function (e) { console.error(e.stack); process.exit(1); });",
].join("\n");

function esbuildForThisPlatform() {
  try {
    require.resolve("@esbuild/" + process.platform + "-" + process.arch + "/package.json");
    return require("esbuild");
  } catch (_e) { return null; }
}

function runBundledApp(esbuild, minify, packageName) {
  var app = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-mcp-bundle-"));
  try {
    var dist = path.join(app, "dist");
    fs.mkdirSync(path.join(dist, "secret"), { recursive: true });
    fs.writeFileSync(path.join(app, "package.json"), JSON.stringify({ name: packageName, version: "1.0.0" }));
    fs.writeFileSync(path.join(app, "index.js"),
      "require('node:fs').writeFileSync(require('node:path').join(__dirname, 'dist', 'app-index-ran'), 'x');\n" +
      "module.exports = { application: true };\n");
    fs.writeFileSync(path.join(dist, "secret", "pay.js"),
      "/**\n * @primitive b.pay.run\n * @signature b.pay.run()\n *\n * APPLICATION-TEXT about payment.\n */\n");
    var entry = path.join(app, "entry.js");
    fs.writeFileSync(entry, BUNDLED_APP
      .replace("FRAMEWORK", JSON.stringify(path.join(LIB, "..")))
      .replace("SOURCE", JSON.stringify(LIB)));
    var bundle = path.join(dist, "server.cjs");
    esbuild.buildSync({
      entryPoints: [entry], bundle: true, minify: minify, platform: "node", format: "cjs", outfile: bundle, logLevel: "error",
    });
    var ran = childProcess.spawnSync(process.execPath, [bundle], { cwd: dist, encoding: "utf8" });
    var line = /^RESULT (.*)$/m.exec(ran.stdout || "");
    return line ? JSON.parse(line[1]) : { failure: ran.stderr };
  } finally {
    fs.rmSync(app, { recursive: true, force: true });
  }
}

function testBundledApp() {
  var esbuild = esbuildForThisPlatform();
  if (esbuild === null) {
    helpers.unavailable("mcp docs: bundled application", "esbuild is not installed for this platform");
    return;
  }
  [[false, "an-application"], [true, "@blamejs/core"]].forEach(function (variant) {
    var label = "mcp docs: " + (variant[0] ? "minified" : "plain") + " bundle: ";
    var out = runBundledApp(esbuild, variant[0], variant[1]);
    check(label + "the application starts", out.failure === undefined, out.failure);
    if (out.failure !== undefined) return;
    var docs = [out.search, out.ownName, out.primitive, out.namespaces];
    check(label + "no application comment is served", docs.every(function (r) {
      return r.text.indexOf("APPLICATION-TEXT") === -1 && r.text.indexOf("b.pay.run") === -1;
    }), JSON.stringify(docs));
    check(label + "every docs tool says the documentation is not available", docs.every(function (r) {
      return r.isError && /source files/.test(r.text) && /sourceDir/.test(r.text);
    }), JSON.stringify(docs));
    check(label + "the application's directories are not read", out.reads.length === 0, out.reads.join());
    check(label + "lookup_api still answers", out.api.isError === false);
    check(label + "an explicit sourceDir is read", out.fromSource.isError === false && /b\.csv\.parse/.test(out.fromSource.text));
    check(label + "api-snapshot captures the framework, not the application's index.js",
      out.snapshotCode === 0 && out.snapshotHasFramework === true && out.ranAppIndex === false, JSON.stringify(out));
  });
}

function testOneParser() {
  check("source-doc-parser: the wiki loads the framework's parser",
    require("../../examples/wiki/lib/source-doc-parser") === parser);
  var twice = parser.parseFile("/**\n * @module b.x\n */\n/**\n * @module b.y\n */\n", "x.js");
  check("source-doc-parser: a second @module block is reported", twice.duplicateModule === true &&
    parser.parseFile("/**\n * @module b.x\n */\n", "x.js").duplicateModule === false);
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "blamejs-two-modules-"));
  try {
    var libDir = path.join(dir, "lib");
    fs.mkdirSync(libDir);
    fs.writeFileSync(path.join(dir, "api-snapshot.json"), JSON.stringify({ exports: {} }));
    fs.writeFileSync(path.join(libDir, "x.js"), "/**\n * @module b.x\n */\n/**\n * @module b.y\n */\n");
    var findings = require("../../examples/wiki/lib/source-comment-block-validator")
      .validate({ libDir: libDir, parser: parser });
    check("source-doc-parser: the comment-block validator refuses a second @module block",
      findings.some(function (f) { return f.file === "x.js" && /more than one @module/.test(f.msg); }));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function run() {
  testOneParser();
  testBundledApp();
  var t = start();
  await testDefinitions(t);
  await testEveryRecord(t);
  await testLookups(t);
  await testSearch(t);
  await testSearchNamesTheReader(t);
  await testApi(t);
  await testResources(t);
  await testDocumentedMethods(t);
  await testNoSource();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error(e.stack || e); process.exit(1); }
  );
}
