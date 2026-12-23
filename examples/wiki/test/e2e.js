// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// Wiki app e2e — boots the same wiring as server.js (via shared
// lib/build-app.js) on an ephemeral port, hits each route via node:http
// with realistic browser headers, asserts response codes and body
// content, then shuts down. The bot-guard / Sec-Fetch / rate-limit
// middleware run unmodified; the test sends the headers a real browser
// would. Accept-Encoding: identity opts out of compression so substring
// assertions don't have to decompress.

var http = require("node:http");
var path = require("node:path");
var fs = require("node:fs");
var { DatabaseSync } = require("node:sqlite");
var migration0001 = require("../migrations/0001-pages-schema");
var migration0002 = require("../migrations/0002-pages-body-text");
var { buildApp } = require("../lib/build-app");
var {
  unescapeBuiltinEntities: _unescapeBuiltinEntities,
  htmlToSearchText: _htmlToSearchText,
} = require("../lib/html-entities");

// Persistent output to .test-output/wiki-e2e.log at the framework
// repo root so agents iterating on a failing run can grep the file
// instead of re-running. The .test-output/ dir is gitignored.
// Tee semantics — original stdout/stderr passthrough preserved so
// CI annotations + npm exit-code propagation work unchanged.
(function () {
  var REPO_ROOT_FOR_LOG = path.resolve(__dirname, "..", "..", "..");
  var LOG_DIR = path.join(REPO_ROOT_FOR_LOG, ".test-output");
  try { fs.mkdirSync(LOG_DIR, { recursive: true }); } catch (_e) { /* best-effort */ }
  var stream;
  try { stream = fs.createWriteStream(path.join(LOG_DIR, "wiki-e2e.log"), { flags: "w" }); }
  catch (_e) { return; /* CI runners with read-only checkout: skip log */ }
  var origStdout = process.stdout.write.bind(process.stdout);
  var origStderr = process.stderr.write.bind(process.stderr);
  process.stdout.write = function (c, enc, cb) {
    try { stream.write(c, enc); } catch (_e) { /* best-effort */ }
    return origStdout(c, enc, cb);
  };
  process.stderr.write = function (c, enc, cb) {
    try { stream.write(c, enc); } catch (_e) { /* best-effort */ }
    return origStderr(c, enc, cb);
  };
})();
var envSnapshotValidator = require("./validate-env-snapshot");
var cliSnapshotValidator = require("./validate-cli-snapshot");
var codebasePatterns = require("./codebase-patterns.test");
var sourceCommentBlocksValidator = require("./validate-source-comment-blocks");
var navCoverageValidator = require("./validate-nav-coverage");
var siteCoverageValidator = require("./validate-site-coverage");
var mcpEndpoint = require("./mcp-endpoint");
var shutdownExit = require("./shutdown-exit");

// DATA_DIR honors a BLAMEJS_E2E_DATA_DIR override so the host e2e and
// the Linux-container e2e can run in parallel without colliding on
// the same disk path. Container invocations set BLAMEJS_E2E_DATA_DIR=
// /tmp/data-e2e (a path inside the container's overlay FS, not the
// host-mounted source tree).
//
// The override MUST be absolute, and this refuses it otherwise instead of
// resolving it against cwd. A relative value defeats the only thing the
// variable is for: it lands inside the host-mounted source tree, which is
// the very collision the flag exists to prevent, and it does so silently.
//
// This is not hypothetical. Git Bash rewrites a POSIX-looking argument into
// a Windows path before Docker sees it, so `-e BLAMEJS_E2E_DATA_DIR=/tmp/
// data-e2e` reaches the Linux container as `C:/Users/...`, which is relative
// there — and every run wrote its database into examples/wiki/C:/Users/...
// A .gitignore rule was added to hide the debris rather than fail the run.
// Pass the value inside the container's own `sh -c`, or set
// MSYS_NO_PATHCONV=1, so the path arrives intact.
var DATA_DIR = process.env.BLAMEJS_E2E_DATA_DIR ||
               path.join(__dirname, "..", "data-e2e");
if (process.env.BLAMEJS_E2E_DATA_DIR && !path.isAbsolute(DATA_DIR)) {
  throw new Error(
    "BLAMEJS_E2E_DATA_DIR must be an absolute path on this platform, got " +
    JSON.stringify(DATA_DIR) + ". A relative value resolves against the wiki " +
    "source tree, which is what the override exists to avoid. If this came " +
    "from a Git Bash docker invocation, the shell rewrote the path: set it " +
    "inside the container's own `sh -c`, or prefix the command with " +
    "MSYS_NO_PATHCONV=1.");
}
var ADMIN_EMAIL = "admin-e2e@blamejs.com";
var ADMIN_PASSWORD = "e2e-test-password-x9k2";
var SITE_URL = "https://blamejs.com";

// Browser-shaped headers — see test docstring above.
var BROWSER_HEADERS = {
  "user-agent":       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "accept":           "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "accept-language":  "en-US,en;q=0.9",
  "accept-encoding":  "identity",
  "sec-fetch-dest":   "document",
  "sec-fetch-mode":   "navigate",
  "sec-fetch-site":   "none",
};

// An agent this file owns, rather than http.globalAgent, so the pool can be
// closed deterministically at teardown.
var AGENT = new http.Agent({ keepAlive: true, maxSockets: 64 });

// The crawler reads every page in a tight loop, far above the rate one visitor
// may use. Each request therefore names its own client address, which the wiki
// believes because _bootApp declares the loopback address a trusted proxy. The
// rate limits keep their production values.
var requestsSent = 0;
function _nextClientAddress() {
  requestsSent += 1;
  return "198.18." + ((requestsSent >> 8) & 255) + "." + (requestsSent & 255);
}

function _request(opts, body) {
  return new Promise(function (resolve, reject) {
    if (opts && opts.agent === undefined) opts.agent = AGENT;
    opts.headers = Object.assign({ "x-forwarded-for": _nextClientAddress() }, opts.headers);
    var req = http.request(opts, function (res) {
      var chunks = [];
      res.on("data", function (c) { chunks.push(c); });
      res.on("end", function () {
        var raw = Buffer.concat(chunks);
        resolve({
          statusCode: res.statusCode,
          headers:    res.headers,
          body:       raw.toString("utf8"),
          rawBuffer:  raw,
        });
      });
    });
    req.on("error", reject);
    req.setTimeout(5000, function () { req.destroy(new Error("request timed out — server stalled")); });
    if (body) req.write(body);
    req.end();
  });
}

async function _bootApp() {
  if (fs.existsSync(DATA_DIR)) fs.rmSync(DATA_DIR, { recursive: true, force: true });
  // Trust the loopback peer as a reverse proxy so the HSTS-behind-proxy check
  // below can forward X-Forwarded-Proto: https and see the app emit its strong
  // HSTS (production always runs behind Caddy/nginx). Requests that don't send
  // X-Forwarded-* are unaffected — clientIp/proto still resolve from the socket.
  // Append (never merely default) loopback so the check is isolated from any
  // inherited production CIDR list — a preset value without loopback would
  // otherwise leave the forwarded-https request from 127.0.0.1 untrusted.
  var _tp = process.env.WIKI_ADMIN_TRUSTED_PROXIES;
  process.env.WIKI_ADMIN_TRUSTED_PROXIES = (_tp ? _tp + "," : "") + "127.0.0.0/8,::1/128";
  return buildApp({
    dataDir:       DATA_DIR,
    port:          0,                 // ephemeral
    adminEmail:    ADMIN_EMAIL,
    adminPassword: ADMIN_PASSWORD,
    siteUrl:       SITE_URL,
  });
}

var checks = 0;
var failures = [];
function assert(name, cond) {
  checks++;
  if (!cond) { failures.push(name); console.error("  ✗ " + name); }
  else       { console.log("  ✓ " + name); }
}

// A deploy runs the search-text migration against a database that already
// holds pages. A fresh boot runs it against an empty one, which is the
// configuration where a backfill that writes nothing still looks correct.
// This drives the two migration modules a deploy runs, in order, over a
// populated table, and checks the old index first so a migration that did
// nothing would fail here rather than pass quietly.
function _assertMigrationUpgradePath() {
  var db = new DatabaseSync(":memory:");
  try {
    migration0001.up(db);
    db.prepare(
      "INSERT INTO pages (groupName, slug, title, body, updatedAt, updatedBy) " +
      "VALUES (?, ?, ?, ?, ?, ?)"
    ).run("csv", "index", "CSV",
          "<p class=\"pill\">Parse <a href=\"/csv\">csv</a> text</p>", 1, "seeder");

    var markupBefore = db.prepare(
      "SELECT slug FROM pages_fts WHERE pages_fts MATCH ?").all("\"class pill\"");
    assert("control: the pre-migration index matched a phrase from the markup",
           markupBefore.length === 1);

    migration0002.up(db);

    var row = db.prepare(
      "SELECT bodyText FROM pages WHERE groupName = ? AND slug = ?").get("csv", "index");
    assert("migration backfills bodyText for a row written before it",
           !!row && row.bodyText === "Parse csv text");
    var prose = db.prepare(
      "SELECT slug FROM pages_fts WHERE pages_fts MATCH ?").all("parse");
    assert("a page stored before the migration is searchable after it",
           prose.length === 1);
    var markupAfter = db.prepare(
      "SELECT slug FROM pages_fts WHERE pages_fts MATCH ?").all("\"class pill\"");
    assert("the rebuilt index carries no markup from the stored page",
           markupAfter.length === 0);
  } finally {
    db.close();
  }
}

async function run() {
  // Step 0a-pre — source-driven comment-block validator. Runs before
  // the primitive-section validator because a malformed @primitive
  // block would feed bad bodies into the seeder (and thus into the
  // section validator's input). Cheaper to fail fast at the source.
  var sourceFindings = sourceCommentBlocksValidator.validate();
  if (sourceFindings.length > 0) {
    console.error("[wiki-e2e] source comment-block validator: " + sourceFindings.length + " finding(s):");
    sourceFindings.forEach(function (f, i) {
      console.error("  " + (i + 1) + ". " + f.file + (f.primitive ? " :: " + f.primitive : ""));
      console.error("     " + f.msg);
    });
    console.error("[wiki-e2e] aborted — fix the @primitive blocks or add to the e2e --report bypass.");
    process.exit(1);
  }
  console.log("[wiki-e2e] source comment-block validator: OK");

  // Step 0b — wiki codebase-patterns gate. Same bug-class detectors as
  // the framework's test/layer-0-primitives/codebase-patterns.test.js,
  // applied to the wiki app's own JS surface. Catches drift in
  // operator-shipped code on the same patterns that bit the framework.
  var patternsExit = codebasePatterns.run();
  if (patternsExit !== 0) {
    console.error("[wiki-e2e] aborted — codebase-patterns gate failed " +
      "(see lines above). Fix violations or add documented allow markers.");
    process.exit(patternsExit);
  }

  console.log("[wiki-e2e] booting…");
  var built = await _bootApp();
  // Don't call scheduler.start() in tests — would ref the event loop
  // and prevent clean exit.
  var info = await built.app.listen({ port: 0 });
  var port = info.port;
  console.log("[wiki-e2e] listening on :" + port);
  var subscription = null;

  try {
    var home = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/",
      headers: BROWSER_HEADERS,
    });
    assert("GET / → 200",                    home.statusCode === 200);
    // #76 — the shared entity decoder is single-pass: a doubly-encoded
    // `&amp;lt;` stays `&lt;` rather than double-decoding to `<` (the chained
    // &amp;-first .replace() form the nav-coverage h1 check used to hand-roll).
    assert("html-entities decode is single-pass (no &amp;lt; double-decode)",
           _unescapeBuiltinEntities("&amp;lt;tag&amp;gt;") === "&lt;tag&gt;");
    assert("html-entities decode handles normal entities",
           _unescapeBuiltinEntities("Tom &amp; Jerry &lt; 5") === "Tom & Jerry < 5");
    // The search index holds a text rendition of each page, so a query
    // matches what a reader can see and a cut excerpt carries no markup.
    assert("search text drops attribute values",
           _htmlToSearchText("<a href=\"/csv\" class=\"pill\">CSV</a>") === "CSV");
    assert("search text drops script contents",
           _htmlToSearchText("a<script>var x = 1;</script>b") === "a b");
    assert("search text drops style contents",
           _htmlToSearchText("a<style>p { color: red; }</style>b") === "a b");
    assert("search text separates adjacent elements",
           _htmlToSearchText("<li>csv</li><li>json</li>") === "csv json");
    assert("search text keeps code sample text",
           _htmlToSearchText("<pre><code>b.csv.parse(\"a,b\")</code></pre>") ===
             "b.csv.parse(\"a,b\")");
    assert("search text decode is single-pass (no &amp;lt; double-decode)",
           _htmlToSearchText("<p>&amp;lt;tag&amp;gt;</p>") === "&lt;tag&gt;");
    assert("search text keeps a decoded entity from a code sample",
           _htmlToSearchText("<code>&lt;h1&gt;</code>") === "<h1>");
    // The generated pages carry entities beyond the five that spell markup:
    // `UTS&nbsp;#39` on /codepoint-class, `&mdash;` and `&rarr;` in prose.
    // Left encoded they reached the index as the word `nbsp`, and the search
    // view escapes what it renders, so the reader saw the spelling.
    assert("search text decodes a named entity the generator emits",
           _htmlToSearchText("<p>UTS&nbsp;#39 &mdash; see &rarr; here</p>") ===
             "UTS #39 — see → here");
    assert("search text decodes a numeric reference",
           _htmlToSearchText("<p>&#65;&#x42;</p>") === "AB");
    // Single pass: a code sample showing a reference is written `&amp;#xD;`,
    // whose `&amp;` is consumed first and whose tail is never re-scanned, so
    // the reader keeps seeing the reference rather than a carriage return.
    assert("search text does not re-scan what a decode produced",
           _htmlToSearchText("<code>&amp;#xD;</code>") === "&#xD;");
    // A reference naming a control character resolves and is then removed,
    // so neither it nor a highlight delimiter can enter the index.
    assert("search text drops a control character a reference resolves to",
           _htmlToSearchText("<p>a&#xD;b&#1;c</p>") === "a b c");
    // A surrogate half and an out-of-range code point are left as written.
    assert("search text leaves an unusable numeric reference as text",
           _htmlToSearchText("<p>&#xD800;</p>") === "&#xD800;");
    // The editor accepts any balanced HTML, so the stripper meets attribute
    // values holding a `>` and prose holding a `<`. Matching `<[^>]*>` ended
    // a tag at the first and swallowed everything after the second.
    assert("search text keeps a `>` inside an attribute out of the index",
           _htmlToSearchText("<p title=\"hidden > keyword\">Visible</p>") === "Visible");
    assert("search text keeps prose that contains a bare `<`",
           _htmlToSearchText("<p>2 < 3 and 5 > 4</p>") === "2 < 3 and 5 > 4");
    // An author writes entities the generated pages never use. Left encoded,
    // `&copy;` makes `copy` a word a reader can match and never see.
    assert("search text decodes an entity an author is likely to write",
           _htmlToSearchText("<p>caf&eacute; &mdash; 20&deg;C</p>") ===
             "café — 20°C");
    assert("search text drops a named reference it cannot decode",
           _htmlToSearchText("<p>&notarealentity; here</p>") === "here");
    assert("search text keeps an escaped reference from a code sample",
           _htmlToSearchText("<code>&amp;copy;</code>") === "&copy;");
    // The title path keeps what it was given: dropping is the index's rule.
    assert("the shared decoder leaves an unknown reference alone",
           _unescapeBuiltinEntities("&notarealentity; x") === "&notarealentity; x");
    _assertMigrationUpgradePath();

    // Each wiki codebase-patterns matcher, run against the shape it guards
    // and against the shape that replaced it. Both samples are the code as
    // it was and as it is; a matcher that fires on neither is dead and
    // reports a clean scan forever.
    assert("scrolling-<pre> matcher fires on a control appended to the pre",
           codebasePatterns._scrollingPreMatchesForTest(
             "        pre.appendChild(btn);\n").length === 1);
    assert("scrolling-<pre> matcher is silent on a control in the wrapper",
           codebasePatterns._scrollingPreMatchesForTest(
             "        host.appendChild(btn);\n").length === 0);
    assert("hover-gate matcher fires on an ungated hidden control",
           codebasePatterns._hoverGateFindingsForTest(
             ".anchor {\n  margin-left: 4px;\n  opacity: 0;\n}\n").length === 1);
    assert("hover-gate matcher is silent when the default is hover-gated",
           codebasePatterns._hoverGateFindingsForTest(
             ".anchor {\n  margin-left: 4px;\n}\n" +
             "@media (hover: hover) {\n  .anchor { opacity: 0; }\n}\n").length === 0);
    assert("hover-gate matcher still reads rules after a hover block",
           codebasePatterns._hoverGateFindingsForTest(
             "@media (hover: hover) {\n  .anchor { opacity: 0; }\n}\n" +
             ".copy-btn { opacity: 0; }\n").length === 1);
    assert("table matcher fires when only narrow windows get a scrollbar",
           codebasePatterns._unscrollableTableFindingsForTest(
             "main table {\n  width: 100%;\n}\n" +
             "@media (max-width: 768px) {\n  main table { display: block; overflow-x: auto; }\n}\n"
           ).length === 1);
    assert("table matcher is silent when every window gets one",
           codebasePatterns._unscrollableTableFindingsForTest(
             "main table {\n  display: block;\n  overflow-x: auto;\n  width: 100%;\n}\n"
           ).length === 0);
    assert("wrapper matcher fires on a copy-button wrapper with no containing block",
           codebasePatterns._unpositionedWrapperFindingsForTest(
             ".code-block { position: relative; }\n.code-chrome { margin: 0; }\n"
           ).length === 1);
    assert("wrapper matcher is silent when both wrappers position themselves",
           codebasePatterns._unpositionedWrapperFindingsForTest(
             ".code-block { position: relative; }\n.code-chrome { position: relative; margin: 0; }\n"
           ).length === 0);
    assert("GET / body has 'blamejs'",       /blamejs/i.test(home.body));
    assert("GET / body has nav",             /rail-nav/i.test(home.body));
    // Both link lists are navigation landmarks, so a reader moving by
    // landmark finds them. As <aside> they were announced as complementary
    // content and the page offered no navigation landmark at all.
    assert("the sidebar is a navigation landmark",
           /<nav class="rail" aria-label="Site navigation">/.test(home.body));
    assert("the on-this-page list is a navigation landmark",
           /<nav class="onthispage" aria-labelledby="onthispage-title">/.test(home.body));
    assert("GET / loads strict CSP (no unsafe-inline)",
           home.headers["content-security-policy"] &&
           home.headers["content-security-policy"].indexOf("'unsafe-inline'") === -1);
    // HSTS is protocol-gated. The direct http crawl request gets none; a request
    // forwarding X-Forwarded-Proto: https from the trusted-loopback proxy gets
    // the framework's strong HSTS — proving build-app wires trustedProxies into
    // securityHeaders. Reverting that wiring drops the header and fails this.
    assert("GET / over plain http emits no HSTS",
           home.headers["strict-transport-security"] === undefined);
    var homeHttps = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/",
      headers: Object.assign({}, BROWSER_HEADERS, { "x-forwarded-proto": "https" }),
    });
    assert("GET / behind a trusted proxy forwarding https emits strong HSTS",
           homeHttps.headers["strict-transport-security"] === "max-age=63072000; includeSubDomains; preload");
    // A browser posts the page's https origin while the proxy reaches the app
    // over http, so the origin check has to read the forwarded scheme.
    var proxiedOrigin = { "x-forwarded-proto": "https", origin: "https://127.0.0.1:" + port };
    var postHttps = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, proxiedOrigin, { "content-type": "application/x-www-form-urlencoded" }),
    }, "email=nobody%40example.com&password=wrong");
    assert("a same-origin https POST behind a trusted proxy passes the origin check",
           !/CORS/.test(postHttps.body));
    var foreignPost = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, proxiedOrigin,
        { origin: "https://other.example", "content-type": "application/x-www-form-urlencoded" }),
    }, "email=nobody%40example.com&password=wrong");
    assert("a foreign origin behind the same proxy is refused",
           foreignPost.statusCode === 403 && /CORS/.test(foreignPost.body));
    // This origin is not the configured site address, so the CSRF check also has
    // to work it out from Host and the forwarded scheme.
    var csrfToken = "ab".repeat(32);
    async function loginThroughProxy(headers) {
      return _request({
        method: "POST", host: "127.0.0.1", port: port, path: "/login",
        headers: Object.assign({}, BROWSER_HEADERS, {
          cookie: "wiki_csrf=" + csrfToken, "content-type": "application/x-www-form-urlencoded",
        }, headers),
      }, "email=nobody%40example.com&password=wrong&csrf=" + csrfToken);
    }
    var proxiedLogin = await loginThroughProxy(proxiedOrigin);
    assert("a form POST passes when the proxy keeps Host and the origin is not the configured one (" + proxiedLogin.statusCode + ")",
           proxiedLogin.statusCode !== 403);
    // A proxy that rewrites Host leaves the configured site address as the only
    // sign that the page's origin is this site.
    async function loginThroughRewrittenHost(origin) {
      return loginThroughProxy({ host: "upstream.internal:3000", origin: origin });
    }
    var rewrittenPost = await loginThroughRewrittenHost(SITE_URL);
    assert("a form POST from the site's own origin passes when the proxy rewrites Host (" + rewrittenPost.statusCode + ")",
           rewrittenPost.statusCode !== 403);
    assert("a foreign origin is still refused when the proxy rewrites Host",
           (await loginThroughRewrittenHost("https://other.example")).statusCode === 403);
    assert("GET / links Prism CSS",          /\/vendor\/prism\.css/.test(home.body));
    // Bundler emits hashed filenames: /dist/wiki.<16-hex>.js
    assert("GET / links bundled wiki.js",
           /\/dist\/wiki\.[a-f0-9]{16}\.js/.test(home.body));
    assert("GET / links logo PNG",           /\/img\/blamejs-logo\.png/.test(home.body));

    var health = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/healthz",
      headers: BROWSER_HEADERS,
    });
    assert("GET /healthz → 200",             health.statusCode === 200);
    assert("GET /healthz JSON has status:ok", /"status"\s*:\s*"ok"/.test(health.body));

    var ready = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/readyz",
      headers: BROWSER_HEADERS,
    });
    assert("GET /readyz → 200 (db check passes)", ready.statusCode === 200);

    await shutdownExit.check(assert);

    await mcpEndpoint.check({
      port: port, request: _request, assert: assert, browserHeaders: BROWSER_HEADERS, siteUrl: SITE_URL,
    });

    var welcome = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome",
      headers: BROWSER_HEADERS,
    });
    assert("GET /welcome → 200",       welcome.statusCode === 200);
    assert("welcome page mentions blamejs",  /blamejs/i.test(welcome.body));
    // The last-updated stamp is set off from the body with a rule and a
    // wide top margin. It carries its own class for that: while it shared
    // `muted` with the secondary text in other views, every search result's
    // path label and every form hint drew the same rule and margin.
    assert("the last-updated stamp carries its own class",
           /<p class="page-meta">Last updated/.test(welcome.body));

    // Canonicalization: /<group>/index 301-redirects to /<group> so
    // there's one canonical URL for the landing page.
    var redirect = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome/index",
      headers: BROWSER_HEADERS,
    });
    assert("GET /welcome/index → 301 to /welcome",
           redirect.statusCode === 301 && (redirect.headers.location || "") === "/welcome");

    var search = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/search?q=blamejs",
      headers: BROWSER_HEADERS,
    });
    assert("GET /search?q=blamejs → 200",    search.statusCode === 200);
    assert("search shows query echo",        /blamejs/i.test(search.body));

    // A snippet is a window cut out of a stored page at a token boundary,
    // so it is never valid markup on its own: a cut can land inside a tag
    // or inside an attribute value. The only tags a snippet may carry are
    // the highlight marks around the matched terms.
    //
    // Both assertions failed before the index held text: of 18 snippets for
    // this query, 7 carried foreign tags (`</td><td>`, a stray `<final>`,
    // an opening `<script src=`), and one result linked to
    // `/<mark>csv</mark>` because the highlighter rewrote the term inside
    // an href.
    var searchCsv = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/search?q=csv",
      headers: BROWSER_HEADERS,
    });
    assert("GET /search?q=csv → 200",        searchCsv.statusCode === 200);
    var snippets = searchCsv.body.match(/<p class="snippet">[\s\S]*?<\/p>/g) || [];
    assert("search?q=csv returns at least one snippet", snippets.length > 0);
    var foreignTagSnippets = snippets.filter(function (s) {
      var inner = s.replace(/^<p class="snippet">/, "").replace(/<\/p>$/, "");
      return inner.replace(/<\/?mark>/g, "").indexOf("<") !== -1;
    });
    assert("no snippet carries a tag other than <mark>",
           foreignTagSnippets.length === 0);
    assert("every snippet highlights the matched term",
           snippets.some(function (s) { return /<mark>/.test(s); }));
    var markedHrefs = searchCsv.body.match(/href="[^"]*<mark>/g) || [];
    assert("no result link carries a highlight mark in its href",
           markedHrefs.length === 0);
    // `class="pill …"` is what the page generator emits on every status
    // badge, so the phrase `class pill` exists in the markup and in no
    // page's text. Indexing the HTML made it match fifty pages.
    //
    // A phrase rather than a bare word, because a bare word cannot
    // separate the two: `pill` matches one page on its prose ("0000-01-01
    // poison pills" on /guard-time), so asserting that it finds nothing
    // would be asserting something false. A phrase from attribute text
    // tests the index, not the vocabulary. Not a hyphenated token either:
    // FTS5 reads `pill-stable` as a column filter and raises "no such
    // column: stable", the route catches that and returns no hits, and the
    // assertion would pass for a reason unrelated to what it tests.
    var searchMarkupPhrase = await _request({
      method: "GET", host: "127.0.0.1", port: port,
      path: "/search?q=%22class%20pill%22",
      headers: BROWSER_HEADERS,
    });
    assert("GET /search?q=\"class pill\" → 200",
           searchMarkupPhrase.statusCode === 200);
    assert("a phrase that exists only in markup is not a search term",
           /No matches\./.test(searchMarkupPhrase.body));

    var noPage = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/missing/missing",
      headers: BROWSER_HEADERS,
    });
    assert("GET /missing/missing → 404",     noPage.statusCode === 404);
    // The 404 renders in the site layout. As a bare string it had no
    // title, no viewport meta and no way for the reader to search for the
    // page they wanted.
    assert("the 404 page has a title",       /<title>Page not found/.test(noPage.body));
    assert("the 404 page carries the sidebar and its search box",
           /<nav class="rail"/.test(noPage.body) && /rail-search/.test(noPage.body));
    assert("the 404 page names the path that missed",
           /Nothing is published at <code>\/missing\/missing<\/code>/.test(noPage.body));
    // A path long enough to flood the page is cut before it is echoed.
    var longPath = "/" + "a".repeat(400);
    var longMiss = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: longPath,
      headers: BROWSER_HEADERS,
    });
    assert("a very long missing path → 404", longMiss.statusCode === 404);
    var echoed = longMiss.body.match(/Nothing is published at <code>([^<]*)<\/code>/);
    assert("the 404 page caps the path it echoes",
           !!echoed && echoed[1].length <= 125);

    var anonAdmin = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/admin",
      headers: BROWSER_HEADERS,
    });
    assert("anon GET /admin → 401",          anonAdmin.statusCode === 401);

    var loginGet = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/login",
      headers: BROWSER_HEADERS,
    });
    assert("GET /login → 200",               loginGet.statusCode === 200);
    assert("login form has csrf hidden field", /name="csrf"/.test(loginGet.body));

    // ---- POST /login + authenticated /admin ---- (the missing leg
    // that previously hid the session-cookie return-shape bug).
    var csrfMatch = loginGet.body.match(/name="csrf"\s+value="([0-9a-f]+)"/);
    assert("login form has populated csrf token", !!(csrfMatch && csrfMatch[1]));
    var csrf = csrfMatch ? csrfMatch[1] : "";
    // Pull the wiki_csrf cookie off the GET response so the POST carries it.
    var setCookieRaw = loginGet.headers["set-cookie"] || [];
    var cookieHeader = (Array.isArray(setCookieRaw) ? setCookieRaw : [setCookieRaw])
      .map(function (sc) { return String(sc).split(";")[0]; })
      .join("; ");
    assert("GET /login set wiki_csrf cookie", /wiki_csrf=/.test(cookieHeader));

    var loginPostBody = "csrf=" + encodeURIComponent(csrf) +
      "&email=" + encodeURIComponent(ADMIN_EMAIL) +
      "&password=" + encodeURIComponent(ADMIN_PASSWORD);
    var loginPost = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "content-type":   "application/x-www-form-urlencoded",
        "content-length": Buffer.byteLength(loginPostBody),
        "origin":         "http://127.0.0.1:" + port,
        "sec-fetch-site": "same-origin",
        "cookie":         cookieHeader,
      }),
    }, loginPostBody);
    assert("POST /login redirects to /admin (302)",
           loginPost.statusCode === 302 && /\/admin/.test(loginPost.headers.location || ""));
    var sessionSetCookie = loginPost.headers["set-cookie"] || [];
    var sessionCookie = (Array.isArray(sessionSetCookie) ? sessionSetCookie : [sessionSetCookie])
      .map(function (sc) { return String(sc); })
      .find(function (sc) { return /^wiki_sid=/.test(sc); }) || "";
    assert("POST /login sets wiki_sid cookie", /^wiki_sid=[^;]+/.test(sessionCookie));
    // Since v0.8.61 the framework's sid is wrapped in b.vault.seal, so the
    // cookie value is `vault:<base64-envelope>`, not the pre-v0.8.61 hex form.
    // The route writes it with b.cookies.serialize, which percent-encodes the
    // value per RFC 6265 — `:` `+` `/` `=` all escape — so assert the DECODED
    // value rather than the raw header, which is what b.cookies.parse hands
    // any reader. Defend against the [object Object] / undefined / null
    // stringification regressions on the decoded form too.
    var rawCookieValue = sessionCookie.split(";")[0].slice("wiki_sid=".length);
    var decodedCookieValue = decodeURIComponent(rawCookieValue);
    assert("wiki_sid value is percent-encoded on the wire",
           !/[:+]/.test(rawCookieValue) && /%3A/i.test(rawCookieValue));
    assert("wiki_sid value is a non-empty token (not '[object Object]')",
           !/^(\[object|undefined|null|\s*$)/.test(decodedCookieValue) &&
           /^vault:[A-Za-z0-9+/=_-]{16,}$/.test(decodedCookieValue));

    // ---- the login POST a real browser sends ----
    // A browser puts an Origin header on a form POST, and which value it
    // puts there follows the page's referrer policy: under `no-referrer`
    // Chrome opaques it to the literal `null`. Both origin gates read that
    // as foreign, so Chrome's own login POST was refused with
    // `403 CORS: origin not allowed` before its CSRF token was ever read,
    // here and on the deployed site, and nobody could sign in from a
    // browser. The POST above sends no Origin at all, which is the one
    // shape that cannot show this.
    //
    // `same-origin` keeps the page from naming itself to any other site
    // and keeps the real origin on its own requests, so the gates below
    // stay at their strict defaults.
    assert("a page does not opaque the origin of its own form posts",
           (loginGet.headers["referrer-policy"] || "") === "same-origin");
    var browserLoginGet = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/login",
      headers: BROWSER_HEADERS,
    });
    var browserCsrf = (browserLoginGet.body.match(/name="csrf"\s+value="([0-9a-f]+)"/) || [])[1] || "";
    var browserCookie = (browserLoginGet.headers["set-cookie"] || [])
      .map(function (sc) { return String(sc).split(";")[0]; })
      .join("; ");
    var browserLoginBody = "csrf=" + encodeURIComponent(browserCsrf) +
      "&email=" + encodeURIComponent(ADMIN_EMAIL) +
      "&password=" + encodeURIComponent(ADMIN_PASSWORD);
    var browserLoginPost = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "content-type":   "application/x-www-form-urlencoded",
        "content-length": Buffer.byteLength(browserLoginBody),
        "cookie":         browserCookie,
        "origin":         "http://127.0.0.1:" + port,
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
      }),
    }, browserLoginBody);
    assert("a browser's own form POST reaches the login handler",
           browserLoginPost.statusCode === 302 &&
           /\/admin/.test(browserLoginPost.headers.location || ""));
    // The gate still holds for an origin that names someone else.
    var foreignOriginPost = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "content-type":   "application/x-www-form-urlencoded",
        "content-length": Buffer.byteLength(browserLoginBody),
        "cookie":         browserCookie,
        "origin":         "https://attacker.example",
        "sec-fetch-site": "cross-site",
      }),
    }, browserLoginBody);
    assert("a POST from a foreign origin is still refused",
           foreignOriginPost.statusCode === 403);
    // An opaque origin is still refused: nothing this app serves produces
    // one now, so a POST carrying it did not come from one of its pages.
    var opaqueOriginPost = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "content-type":   "application/x-www-form-urlencoded",
        "content-length": Buffer.byteLength(browserLoginBody),
        "cookie":         browserCookie,
        "origin":         "null",
        "sec-fetch-site": "same-origin",
      }),
    }, browserLoginBody);
    assert("an opaque origin is still refused", opaqueOriginPost.statusCode === 403);

    var sessionCookieValue = sessionCookie.split(";")[0]; // wiki_sid=<token>
    var fullCookie = cookieHeader + "; " + sessionCookieValue;
    var authedAdmin = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/admin",
      headers: Object.assign({}, BROWSER_HEADERS, { cookie: fullCookie }),
    });
    assert("authenticated GET /admin → 200",
           authedAdmin.statusCode === 200);
    assert("authenticated /admin renders admin dashboard",
           /admin/i.test(authedAdmin.body) && !/missing_actor/.test(authedAdmin.body));

    // Walk every authenticated admin route reachable via GET — this
    // catches template syntax errors / handler-side regressions that
    // would otherwise only surface when an operator clicks the link.
    var authedRoutes = [
      { path: "/admin/edit",                   needle: /name="title"/i },
      { path: "/admin/edit/welcome/index",     needle: /welcome/i },
      { path: "/admin/api-keys",               needle: /api keys/i },
    ];
    for (var ar = 0; ar < authedRoutes.length; ar++) {
      var rt = authedRoutes[ar];
      var routeResp = await _request({
        method: "GET", host: "127.0.0.1", port: port, path: rt.path,
        headers: Object.assign({}, BROWSER_HEADERS, { cookie: fullCookie }),
      });
      assert("authenticated GET " + rt.path + " → 200", routeResp.statusCode === 200);
      assert("authenticated GET " + rt.path + " body matches expected content",
             rt.needle.test(routeResp.body));
      assert("authenticated GET " + rt.path + " not a 500/template error",
             !/INTERNAL_ERROR|trailing tokens|template:/i.test(routeResp.body));
    }

    // ---- Brute-force lockout on /login ----
    // Hammer /login with bad credentials for an unknown email; after
    // a few attempts the lockout primitive should respond 429 and
    // include a Retry-After header. Use a different email than the
    // valid admin so the legitimate account isn't locked.
    var bfEmail = "bf-target@example.test";
    var lockoutHit = false;
    for (var bfAttempt = 0; bfAttempt < 8; bfAttempt++) {
      var bfBody = "csrf=" + encodeURIComponent(csrf) +
        "&email=" + encodeURIComponent(bfEmail) +
        "&password=wrong-pass-" + bfAttempt;
      var bfResp = await _request({
        method: "POST", host: "127.0.0.1", port: port, path: "/login",
        headers: Object.assign({}, BROWSER_HEADERS, {
          "content-type":   "application/x-www-form-urlencoded",
          "content-length": Buffer.byteLength(bfBody),
          "origin":         "http://127.0.0.1:" + port,
          "sec-fetch-site": "same-origin",
          "cookie":         cookieHeader,
        }),
      }, bfBody);
      if (bfResp.statusCode === 429) {
        lockoutHit = true;
        assert("lockout response carries Retry-After header",
               typeof bfResp.headers["retry-after"] === "string" &&
               /^\d+$/.test(bfResp.headers["retry-after"]));
        break;
      }
    }
    assert("brute-force lockout engages within 8 bad-cred attempts",
           lockoutHit === true);

    // Negative case: malformed CSRF on POST must be refused (403 with
    // "CSRF token mismatch" — the form value doesn't match the cookie).
    var badCsrfBody = "csrf=deadbeef" +
      "&email=" + encodeURIComponent(ADMIN_EMAIL) +
      "&password=" + encodeURIComponent(ADMIN_PASSWORD);
    var badCsrf = await _request({
      method: "POST", host: "127.0.0.1", port: port, path: "/login",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "content-type":   "application/x-www-form-urlencoded",
        "content-length": Buffer.byteLength(badCsrfBody),
        "origin":         "http://127.0.0.1:" + port,
        "sec-fetch-site": "same-origin",
        "cookie":         cookieHeader,
      }),
    }, badCsrfBody);
    assert("POST /login with bad CSRF → 403",
           badCsrf.statusCode === 403);
    assert("POST /login with bad CSRF body mentions mismatch",
           /CSRF token mismatch/i.test(badCsrf.body));

    // ---- Age-gate demo route (b.middleware.ageGate through the wired stack) ----
    // /age-check derives the age from ?age= via Number(). A value that
    // fails to parse (Number("unknowable") → NaN) must classify as
    // "unknown" and carry the child-safety privacy defaults through the
    // live securityHeaders/compression/rate-limit chain — NOT be
    // admitted as an adult. These header assertions run on the wired
    // HTTP response, so a middleware later in the chain clobbering the
    // gate's headers fails here too.
    var ageUnknown = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/age-check?age=unknowable",
      headers: BROWSER_HEADERS,
    });
    assert("GET /age-check?age=unknowable → 200", ageUnknown.statusCode === 200);
    assert("unparseable age (NaN) classified unknown (X-Privacy-Posture: unknown)",
           ageUnknown.headers["x-privacy-posture"] === "unknown");
    assert("unparseable age gets Cache-Control: private, no-store",
           ageUnknown.headers["cache-control"] === "private, no-store");
    assert("unparseable age gets Referrer-Policy: no-referrer",
           ageUnknown.headers["referrer-policy"] === "no-referrer");
    assert("unparseable age body reports unknown classification",
           /"classification"\s*:\s*"unknown"/.test(ageUnknown.body));

    var ageBelow = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/age-check?age=10",
      headers: BROWSER_HEADERS,
    });
    assert("GET /age-check?age=10 → 200", ageBelow.statusCode === 200);
    assert("below-threshold age classified below-threshold",
           ageBelow.headers["x-privacy-posture"] === "below-threshold");
    assert("below-threshold age gets Cache-Control: private, no-store",
           ageBelow.headers["cache-control"] === "private, no-store");
    assert("below-threshold age gets Referrer-Policy: no-referrer",
           ageBelow.headers["referrer-policy"] === "no-referrer");
    assert("below-threshold age body reports below-threshold classification",
           /"classification"\s*:\s*"below-threshold"/.test(ageBelow.body));

    var ageAbove = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/age-check?age=30",
      headers: BROWSER_HEADERS,
    });
    assert("GET /age-check?age=30 → 200", ageAbove.statusCode === 200);
    assert("above-threshold age carries no X-Privacy-Posture header",
           ageAbove.headers["x-privacy-posture"] === undefined);
    assert("above-threshold age is not forced private/no-store",
           (ageAbove.headers["cache-control"] || "") !== "private, no-store");
    assert("above-threshold age body reports above-threshold classification",
           /"classification"\s*:\s*"above-threshold"/.test(ageAbove.body));

    // ---- Host-header path injection through the wired router ----
    // The dispatched route must be a pure function of the request
    // target: a path-like Host header (Host: trusted/admin) must not
    // bleed its "/admin" segment into route matching. A vulnerable
    // router composes "http://trusted/admin" + "/welcome" and dispatches
    // "/admin/welcome" — the public page vanishes (404) and path-scoped
    // admin guards see a path the request line never named. Assert the
    // PUBLIC page is served unchanged and the admin auth gate never
    // engages.
    var hostInject = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome",
      headers: Object.assign({}, BROWSER_HEADERS, { host: "trusted/admin" }),
    });
    assert("GET /welcome with Host: trusted/admin → 200 (public page, not rerouted)",
           hostInject.statusCode === 200);
    var hostInjectH1 = hostInject.body.match(/<h1[^>]*>([\s\S]*?)<\/h1>/);
    assert("path-like Host still serves the public welcome page (h1 Welcome)",
           hostInjectH1 !== null && /Welcome/.test(hostInjectH1[1]));
    assert("path-like Host does not engage the admin auth gate (no 401)",
           hostInject.statusCode !== 401 && !/Sign in/i.test(hostInject.body));

    // X-Forwarded-Host variant — the e2e boot trusts loopback as a
    // reverse proxy, so a forwarded host is the worst case: even then
    // the forwarded value must not steer routing.
    var xfhInject = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome",
      headers: Object.assign({}, BROWSER_HEADERS, { "x-forwarded-host": "trusted/admin" }),
    });
    assert("GET /welcome with X-Forwarded-Host: trusted/admin → 200 (public page)",
           xfhInject.statusCode === 200);
    var xfhInjectH1 = xfhInject.body.match(/<h1[^>]*>([\s\S]*?)<\/h1>/);
    assert("forwarded path-like host still serves the public welcome page",
           xfhInjectH1 !== null && /Welcome/.test(xfhInjectH1[1]));

    // Control: /admin stays auth-gated under a benign Host — the
    // injection probes above pass because the Host is ignored for
    // routing, not because the admin gate went missing.
    var adminBenignHost = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/admin",
      headers: Object.assign({}, BROWSER_HEADERS, { host: "trusted" }),
    });
    assert("control: GET /admin under a benign Host stays auth-gated (401)",
           adminBenignHost.statusCode === 401);

    // ---- Static asset checks ----
    var prismJs = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/vendor/prism.js",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors",
      }),
    });
    assert("GET /vendor/prism.js → 200",     prismJs.statusCode === 200);
    assert("prism.js mentions Prism",        /Prism/.test(prismJs.body));
    assert("prism.js bundles javascript grammar",
           /Prism\.languages\.javascript/.test(prismJs.body));

    var prismCss = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/vendor/prism.css",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "sec-fetch-dest": "style", "sec-fetch-mode": "no-cors",
      }),
    });
    assert("GET /vendor/prism.css → 200",    prismCss.statusCode === 200);
    assert("prism.css is non-empty (theme actually vendored)",
           prismCss.body.length > 500);
    assert("prism.css defines token rules",
           /\.token\.keyword/.test(prismCss.body) && /\.token\.string/.test(prismCss.body));
    assert("prism.css uses tomorrow theme dark bg",
           /background:#2d2d2d/.test(prismCss.body));

    // Bundled wiki.js — extract the hashed path from the home HTML
    // and verify staticServe returns the bundled artifact.
    var wikiBundleMatch = home.body.match(/\/dist\/(wiki\.[a-f0-9]{16}\.js)/);
    assert("home HTML includes bundled wiki.js path", !!wikiBundleMatch);
    if (wikiBundleMatch) {
      var bundledWiki = await _request({
        method: "GET", host: "127.0.0.1", port: port, path: "/dist/" + wikiBundleMatch[1],
        headers: Object.assign({}, BROWSER_HEADERS, {
          "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors",
        }),
      });
      assert("GET bundled wiki.js → 200",    bundledWiki.statusCode === 200);
      assert("bundled wiki.js mentions IntersectionObserver",
             /IntersectionObserver/.test(bundledWiki.body));
    }
    // Bundler manifest is published to /dist/manifest.json
    var manifest = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/dist/manifest.json",
      headers: BROWSER_HEADERS,
    });
    assert("GET /dist/manifest.json → 200",  manifest.statusCode === 200);
    assert("manifest maps wiki + editor entries",
           /wiki\.[a-f0-9]{16}\.js/.test(manifest.body) &&
           /editor\.[a-f0-9]{16}\.js/.test(manifest.body));

    var wikiCss = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/wiki.css",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "sec-fetch-dest": "style", "sec-fetch-mode": "no-cors",
      }),
    });
    assert("GET /wiki.css → 200",            wikiCss.statusCode === 200);

    // The rail carries every concern group and every primitive. Left expanded
    // at phone width it put over two thousand pixels of links above the
    // content of every page, so it collapses behind a disclosure below 768px.
    // Measured on the rendered page: main started at y=2367 on /csv at 390px
    // wide, and starts at y=267 with the disclosure closed.
    assert("the stylesheet collapses the rail below 768px",
           /@media\s*\(max-width:\s*768px\)/.test(wikiCss.body) &&
           /\.rail-toggle:checked\s*~\s*\.rail\s*\.rail-nav/.test(wikiCss.body));
    assert("the disclosure is hidden on a wide screen",
           /\.rail-toggle,\s*\n?\s*\.rail-toggle-label\s*\{\s*display:\s*none/.test(wikiCss.body));
    // Hidden with opacity rather than display:none, so it keeps its place in
    // the tab order and the rail can be opened from the keyboard.
    assert("the disclosure control stays keyboard reachable",
           /\.rail-toggle\s*\{[^}]*display:\s*block[^}]*opacity:\s*0/.test(wikiCss.body));

    var layoutHome = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/",
      headers: BROWSER_HEADERS,
    });
    assert("every page renders the rail disclosure",
           /id="rail-toggle"/.test(layoutHome.body) &&
           /for="rail-toggle"/.test(layoutHome.body));
    assert("and the viewport is declared for a phone",
           /name="viewport"[^>]*width=device-width/.test(layoutHome.body));

    var logo = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/img/blamejs-logo.png",
      headers: Object.assign({}, BROWSER_HEADERS, {
        "sec-fetch-dest": "image", "sec-fetch-mode": "no-cors",
      }),
    });
    assert("GET /img/blamejs-logo.png → 200", logo.statusCode === 200);
    assert("logo is served as image/png",
           /image\/png/.test(logo.headers["content-type"] || ""));

    // ---- Compression-on path (what real browsers actually do) ----
    // Regression: every other request in this suite uses
    // Accept-Encoding: identity for assertion convenience. That hid
    // a real backpressure stall in the framework's compression
    // middleware where stream.pipe(res) of a file > 16 KB hung
    // because the wrapped res.write returned false on compressor
    // backpressure but never re-emitted 'drain'. These checks force
    // the gzip/br code path so the regression can't recur.
    var zlib = require("node:zlib");
    var COMPRESS_HEADERS = Object.assign({}, BROWSER_HEADERS, {
      "accept-encoding": "gzip, br",
    });

    // Static file served by staticServe + piped through compression.
    // prism.js is 39 KB — well past zlib's 16 KB highWaterMark.
    var prismCompressed = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/vendor/prism.js",
      headers: Object.assign({}, COMPRESS_HEADERS, {
        "sec-fetch-dest": "script", "sec-fetch-mode": "no-cors",
      }),
    });
    assert("compressed prism.js → 200 (no stall)",
           prismCompressed.statusCode === 200);
    assert("compressed prism.js: Content-Encoding present",
           !!prismCompressed.headers["content-encoding"]);
    assert("compressed prism.js: no Content-Length (chunked)",
           prismCompressed.headers["content-length"] === undefined);
    var enc = prismCompressed.headers["content-encoding"];
    var prismDecoded =
      enc === "br"   ? zlib.brotliDecompressSync(prismCompressed.rawBuffer) :
      enc === "gzip" ? zlib.gunzipSync(prismCompressed.rawBuffer) :
                       prismCompressed.rawBuffer;
    assert("compressed prism.js decompresses to bundle",
           /Prism\.languages\.javascript/.test(prismDecoded.toString("utf8")));

    // Templated HTML page served by routes/pages.js + cached + piped
    // through compression.
    var welcomeCompressed = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome",
      headers: COMPRESS_HEADERS,
    });
    assert("compressed /welcome → 200 (no stall)",
           welcomeCompressed.statusCode === 200);
    assert("compressed /welcome: Content-Encoding present",
           !!welcomeCompressed.headers["content-encoding"]);
    var pageEnc = welcomeCompressed.headers["content-encoding"];
    var welcomeDecoded =
      pageEnc === "br"   ? zlib.brotliDecompressSync(welcomeCompressed.rawBuffer) :
      pageEnc === "gzip" ? zlib.gunzipSync(welcomeCompressed.rawBuffer) :
                           welcomeCompressed.rawBuffer;
    var welcomeHtml = welcomeDecoded.toString("utf8");
    assert("compressed welcome page contains body",
           /blamejs/i.test(welcomeHtml) && /<h1/.test(welcomeHtml));
    // CSP nonce must match between header and every rendered script
    // tag (regression for the cached-stale-nonce bug — the page cache
    // held a render with a frozen nonce, but the CSP header rotated
    // per request, so script tags had a nonce the browser rejected).
    var cspMatch = (welcomeCompressed.headers["content-security-policy"] || "")
      .match(/'nonce-([A-Za-z0-9+/=]+)'/);
    var headerNonce  = cspMatch ? cspMatch[1] : null;
    var scriptNonces = [];
    var nonceRe = /<script[^>]+nonce="([^"]+)"/g;
    var m;
    while ((m = nonceRe.exec(welcomeHtml)) !== null) scriptNonces.push(m[1]);
    assert("compressed welcome page: header CSP nonce present", headerNonce !== null);
    assert("compressed welcome page: at least one nonced script",
           scriptNonces.length > 0);
    assert("compressed welcome page: every script nonce matches CSP header nonce",
           headerNonce !== null &&
           scriptNonces.length > 0 &&
           scriptNonces.every(function (n) { return n === headerNonce; }));

    // Second hit — same path, served from page cache. The cached HTML
    // contains a placeholder; substitution at serve time has to give
    // it a fresh nonce that matches the new CSP header.
    var welcome2 = await _request({
      method: "GET", host: "127.0.0.1", port: port, path: "/welcome",
      headers: COMPRESS_HEADERS,
    });
    var cached2enc = welcome2.headers["content-encoding"];
    var welcome2Html = (
      cached2enc === "br"   ? zlib.brotliDecompressSync(welcome2.rawBuffer) :
      cached2enc === "gzip" ? zlib.gunzipSync(welcome2.rawBuffer) :
                              welcome2.rawBuffer
    ).toString("utf8");
    var csp2    = (welcome2.headers["content-security-policy"] || "").match(/'nonce-([A-Za-z0-9+/=]+)'/);
    var script2 = welcome2Html.match(/<script[^>]+nonce="([^"]+)"/);
    assert("cached page re-render: CSP nonce rotates between requests",
           csp2 !== null && headerNonce !== null && csp2[1] !== headerNonce);
    assert("cached page re-render: script nonce tracks the new CSP nonce",
           csp2 !== null && script2 !== null && script2[1] === csp2[1]);

    // ---- Page-content completeness ----
    // Walk every concern-group landing page, extract internal links
    // and code-block language classes, and verify they all resolve /
    // are valid. Catches things like a typo'd <a href="/auht-...">
    // (typo) or a <code class="language-rust"> when Rust isn't in the
    // Prism bundle.
    // Derive the page list from site.config — the wiki is now source-
    // driven (every @module block in lib/ produces a page) and the
    // hand-authored slug list went stale every release.
    var siteCfg = require("../site.config");
    var GROUPS = siteCfg.expectedSlugs();
    // Evaluate the bundle in a sandbox and read Prism.languages directly.
    // Source-text scanning misses languages bound through the IIFE
    // local (e.g. `e.languages.bash` inside `(function(e){...})(Prism)`).
    var vm = require("node:vm");
    var sandbox = {
      window:                 {},
      self:                   {},
      document:               { readyState: "complete", currentScript: null, addEventListener: function () {}, getElementsByTagName: function () { return []; } },
      Element:                function () {},
      requestAnimationFrame:  function () {},
    };
    sandbox.window = sandbox; sandbox.self = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(prismJs.body, sandbox, { filename: "prism.js" });
    var prismLangs = new Set(Object.keys((sandbox.Prism && sandbox.Prism.languages) || {}));
    assert("Prism bundle exposes javascript + bash + html",
           prismLangs.has("javascript") && prismLangs.has("bash") && prismLangs.has("html"));

    var allInternalLinks = new Set();
    var allLanguages     = new Set();
    for (var gi = 0; gi < GROUPS.length; gi++) {
      var page = await _request({
        method: "GET", host: "127.0.0.1", port: port, path: "/" + GROUPS[gi],
        headers: BROWSER_HEADERS,
      });
      assert("completeness: GET /" + GROUPS[gi] + " → 200", page.statusCode === 200);
      var bodyOnly = page.body;
      // Internal links — only paths that start with "/" and don't
      // include "://"; ignore hash-only fragments.
      var linkRe = /href="(\/[a-z0-9][a-z0-9/_\-#]*)"/g;
      var lm = bodyOnly.match(linkRe) || [];
      lm.forEach(function (s) {
        var href = s.replace(/^href="/, "").replace(/"$/, "");
        var withoutHash = href.indexOf("#") === -1 ? href : href.slice(0, href.indexOf("#"));
        if (withoutHash) allInternalLinks.add(withoutHash);
      });
      // Code-block languages
      var codeRe = /<code\s+class="language-([a-z0-9]+)"/g;
      var cm = bodyOnly.match(codeRe) || [];
      cm.forEach(function (s) {
        var lang = s.replace(/^<code\s+class="language-/, "").replace(/"$/, "");
        allLanguages.add(lang);
      });
    }
    assert("completeness: scanned ≥10 internal links",     allInternalLinks.size >= 10);
    assert("completeness: scanned ≥3 code-block languages", allLanguages.size >= 3);

    // ---- Site coverage gate ----
    // Validates the unified site.config.js drives nav, cards, and
    // page-generator curation consistently — every entry resolves to
    // exactly one seeded page, every seeded page is registered in
    // site.config, every nav group is non-empty, every card has a
    // description, every concept/namespace/harvest reference resolves.
    var siteFindings = siteCoverageValidator.validate({
      dbPath: path.join(DATA_DIR, "blamejs.db"),
    });
    assert("site-coverage: 0 findings (got " + siteFindings.length + ")", siteFindings.length === 0);
    if (siteFindings.length > 0) {
      siteFindings.forEach(function (f) {
        console.error("  site-cov: [" + f.kind + "] " + f.slug + " — " + f.msg);
      });
    }

    // ---- Nav coverage gate ----
    // Walks every entry in lib/nav.js (Welcome + every group's items),
    // hits the live HTTP listener, and asserts each page renders 200
    // with a populated <main> body (H1 matching the nav title +
    // at least one paragraph + at least one sub-heading / code block /
    // card-grid). Catches placeholder pages, stale nav entries
    // pointing at deleted pages, and template-render regressions.
    await navCoverageValidator.validate.call({
      port: info.port, host: "127.0.0.1",
    });
    // The validator reads its port from --port=NNN; for in-process boot
    // we fork the env var as well so the in-line require's IIFE picks
    // up the ephemeral port (the validator's port arg defaults to 3211
    // when invoked standalone).
    // The validator binds to PORT 3211 by default; when running under
    // e2e on an ephemeral port, re-do the walk through the local
    // request helper so we hit info.port directly.
    var navEntries = require("../lib/nav").NAV_GROUPS.reduce(function (acc, g) {
      g.items.forEach(function (it) { acc.push({ slug: it.slug, title: it.title, group: g.name }); });
      return acc;
    }, [{ slug: "welcome", title: "Welcome", group: null }]);
    var navFailures = [];
    for (var ni = 0; ni < navEntries.length; ni++) {
      var ne = navEntries[ni];
      var navPage = await _request({
        method: "GET", host: "127.0.0.1", port: info.port, path: "/" + ne.slug,
        headers: BROWSER_HEADERS,
      });
      if (navPage.statusCode !== 200) {
        navFailures.push("/" + ne.slug + " -> " + navPage.statusCode); continue;
      }
      var b2 = navPage.body;
      var mainStart = b2.indexOf("<main"), mainEnd = b2.indexOf("</main>");
      if (mainStart === -1 || mainEnd === -1) { navFailures.push("/" + ne.slug + " missing <main>"); continue; }
      var mainSlice = b2.slice(mainStart, mainEnd);
      var h1m = mainSlice.match(/<h1[^>]*>([\s\S]*?)<\/h1>/);
      if (!h1m) { navFailures.push("/" + ne.slug + " missing <h1>"); continue; }
      var h1Text = _unescapeBuiltinEntities(h1m[1].replace(/<[^>]+>/g, "")).trim();
      if (h1Text !== ne.title && h1Text.indexOf(ne.title) === -1) {
        navFailures.push("/" + ne.slug + " <h1> `" + h1Text + "` ≠ `" + ne.title + "`");
        continue;
      }
      var paraCount = (mainSlice.match(/<p[\s>]/g) || []).length;
      var preCount = (mainSlice.match(/<pre[\s>]/g) || []).length;
      var h2Count = (mainSlice.match(/<h2[\s>]/g) || []).length;
      var h3Count = (mainSlice.match(/<h3[\s>]/g) || []).length;
      var hasCards = mainSlice.indexOf("card-grid") !== -1;
      if (paraCount === 0 || (preCount === 0 && h2Count === 0 && h3Count === 0 && !hasCards)) {
        navFailures.push("/" + ne.slug + " has no populated content (p=" + paraCount + " pre=" + preCount + " h2=" + h2Count + " h3=" + h3Count + " cards=" + hasCards + ")");
      }
      // A reader moving by heading navigates the outline, so a page may
      // not jump a level. A page whose primitives sit directly under its
      // <h1> renders them at h2; one that groups them under a namespace
      // divider renders that divider at h2 and the primitives at h3.
      var levels = (mainSlice.match(/<h[1-6][\s>]/g) || [])
        .map(function (t) { return parseInt(t.charAt(2), 10); });
      for (var lv = 1; lv < levels.length; lv++) {
        if (levels[lv] - levels[lv - 1] > 1) {
          navFailures.push("/" + ne.slug + " heading outline jumps h" +
            levels[lv - 1] + " → h" + levels[lv]);
          break;
        }
      }
    }
    assert("nav-coverage: every nav entry (" + navEntries.length + ") reaches a populated page (" + navFailures.length + " failure(s))",
      navFailures.length === 0);
    if (navFailures.length > 0) {
      navFailures.forEach(function (f) { console.error("  nav-cov: " + f); });
    }

    // ---- Guard ABI completeness gate ----
    // For every guard built on the gateContract.defineGuard / defineParser
    // FACTORY, assert that EVERY non-constant runtime export (a function
    // that isn't the guard's error class) renders as a section on that
    // guard's wiki page. The factory single-sources its generated ABI docs
    // (compliancePosture / buildProfile / loadRulePack / gate) in
    // gate-contract.js's @abiTemplate blocks; the page generator
    // instantiates them per guard. This gate makes it impossible for that
    // de-duplication to silently DROP a method — a method that stops
    // rendering (template not instantiated, dedup mis-firing, a removed
    // floating block with no template behind it) fails here, on the live
    // page, not just in the parser.
    //
    // Scope: only factory-built guards. Guards still hand-wiring the export
    // surface (not yet migrated to the factory) are out of scope for this
    // mechanism — their pages render whatever doc blocks they carry today,
    // and they enter this gate the moment they adopt the factory. Runtime
    // exports are the ground truth: walk b.<guard>.* the same way the
    // api-snapshot does. Constants (NAME / KIND / PROFILES / DEFAULTS /
    // COMPLIANCE_POSTURES / MIME_TYPES / EXTENSIONS / INTEGRATION_FIXTURES /
    // verb tables) are non-functions and excluded; the per-guard error
    // class is the one function whose prototype is an Error subclass and is
    // excluded too (it documents under the error-catalog harvester).
    var bCore = require("@blamejs/core");
    var abiParser = require("../lib/source-doc-parser");
    var autoSiteEntries = require("../lib/auto-site-entries");
    var abiLibDir = path.join(__dirname, "..", "..", "..", "lib");
    var abiDocs = abiParser.parseTree(abiLibDir);
    // Namespaces whose owning file is a defineGuard / defineParser call —
    // walked directly (not via b.guardAll.allGuards(), which only
    // aggregates the gate-bearing content/filename/identifier guards and
    // omits the defineParser line-protocol guards).
    var factoryNsList = [];
    Object.keys(abiDocs).forEach(function (file) {
      var rec = abiDocs[file];
      if (rec.factory && rec.module && rec.module.tags && rec.module.tags.module) {
        factoryNsList.push(rec.module.tags.module.replace(/^\s*b\./, ""));
      }
    });
    var abiEntries = autoSiteEntries.deriveFromLib(abiLibDir);
    var nsToSlug = {};
    abiEntries.forEach(function (e) {
      (e.namespaces || []).forEach(function (ns) { nsToSlug[ns] = e.slug; });
    });
    var pageCache = {};
    var abiFailures = [];
    var abiMethodsChecked = 0;
    var abiGuardsChecked = 0;
    for (var agi = 0; agi < factoryNsList.length; agi++) {
      var nsKey = factoryNsList[agi];
      var guardObj = bCore[nsKey];
      if (!guardObj || typeof guardObj !== "object") { abiFailures.push(nsKey + " has no b.<ns> runtime binding"); continue; }
      var slug = nsToSlug[nsKey];
      if (!slug) { abiFailures.push(nsKey + " has no derived wiki page slug"); continue; }
      abiGuardsChecked++;
      // Required methods: every PUBLIC function export that isn't the error
      // class. Underscore-prefixed names are private by convention (the wiki
      // renderer + comment-block validator filter them too) — they carry no
      // @primitive block and render no section, so they are not required here.
      var required = Object.keys(guardObj).filter(function (k) {
        var v = guardObj[k];
        if (typeof v !== "function") return false;             // skip constants
        if (v.prototype instanceof Error) return false;        // skip the error class
        if (k.charAt(0) === "_") return false;                 // skip private (underscore) exports
        return true;
      });
      // Fetch the page once per slug.
      if (!pageCache[slug]) {
        var gp = await _request({
          method: "GET", host: "127.0.0.1", port: info.port, path: "/" + slug,
          headers: BROWSER_HEADERS,
        });
        pageCache[slug] = gp.statusCode === 200 ? gp.body : null;
        if (pageCache[slug] === null) { abiFailures.push("/" + slug + " -> " + gp.statusCode); }
      }
      var pageBody = pageCache[slug];
      if (!pageBody) continue;
      for (var rqi = 0; rqi < required.length; rqi++) {
        var method = required[rqi];
        abiMethodsChecked++;
        // A rendered section is `<h2|h3 id="...">b.<ns>.<method>(...) ...`.
        // Match the signature heading text — the method name immediately
        // after `b.<ns>.` and followed by `(` or whitespace / `<`.
        var sig = "b." + nsKey + "." + method;
        var headingRe = new RegExp(
          "<h[23][^>]*>\\s*" + sig.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*(?:\\(|<|\\s)");  // allow:dynamic-regex — nsKey/method come from runtime export keys (identifier chars); the full metacharacter escape (incl. backslash) keeps the constructed RegExp injection-safe regardless
        if (!headingRe.test(pageBody)) {
          abiFailures.push(sig + " — not rendered as a section on /" + slug);
        }
      }
    }
    assert("guard-abi-completeness: every factory-guard runtime method (" + abiMethodsChecked +
      " across " + abiGuardsChecked + " factory guards) renders a wiki section (" +
      abiFailures.length + " missing)",
      abiMethodsChecked > 0 && abiFailures.length === 0);
    if (abiFailures.length > 0) {
      abiFailures.forEach(function (f) { console.error("  guard-abi: " + f); });
    }

    // ---- env-var snapshot gate ----
    // Catches drift between the wiki's source `process.env.X` reads,
    // the framework's `safeEnv.readVar("X")` reads (in lib/), and the
    // env knobs declared in docker-compose.yml + docker-compose.prod.yml.
    // Same UX as api-snapshot — refresh with BLAMEJS_UPDATE_ENV_SNAPSHOT=1.
    var envCaptured = envSnapshotValidator.captureSnapshot();
    var envVerdict  = envSnapshotValidator.compareSnapshot(envCaptured);
    assert("env-snapshot: file exists (run BLAMEJS_UPDATE_ENV_SNAPSHOT=1 if missing)",
      envVerdict.initialized);
    assert("env-snapshot: no drift between captured + committed snapshot (" +
      envVerdict.drift.length + " field(s) drifted)",
      envVerdict.drift.length === 0);
    if (envVerdict.drift.length > 0) {
      envVerdict.drift.forEach(function (d) {
        var sign = d.kind === "added" ? "+" : "-";
        console.error("  env-snapshot " + sign + " " + d.field + ": " + d.keys.join(", "));
      });
    }
    assert("env-snapshot: no source-only / compose-only gaps (" +
      envVerdict.gaps.length + " gap(s))",
      envVerdict.gaps.length === 0);
    if (envVerdict.gaps.length > 0) {
      envVerdict.gaps.forEach(function (g) {
        console.error("  env-snapshot " + g.side + ": " + g.key);
      });
    }

    // ---- CLI surface snapshot gate ----
    // Catches drift between lib/cli.js (subcommands + flags), README's
    // CLI section, and wiki references. Same UX as api-snapshot +
    // env-snapshot — refresh with BLAMEJS_UPDATE_CLI_SNAPSHOT=1.
    var cliCaptured = cliSnapshotValidator.captureSnapshot();
    var cliVerdict  = cliSnapshotValidator.compareSnapshot(cliCaptured);
    assert("cli-snapshot: file exists (run BLAMEJS_UPDATE_CLI_SNAPSHOT=1 if missing)",
      cliVerdict.initialized);
    assert("cli-snapshot: no drift between captured + committed snapshot (" +
      cliVerdict.drift.length + " field(s) drifted)",
      cliVerdict.drift.length === 0);
    if (cliVerdict.drift.length > 0) {
      cliVerdict.drift.forEach(function (d) {
        var sign = d.kind === "added" ? "+" : "-";
        console.error("  cli-snapshot " + sign + " " + d.field + ": " + d.keys.join(", "));
      });
    }
    assert("cli-snapshot: no cli-only / readme-only gaps (" +
      cliVerdict.gaps.length + " gap(s))",
      cliVerdict.gaps.length === 0);
    if (cliVerdict.gaps.length > 0) {
      cliVerdict.gaps.forEach(function (g) {
        console.error("  cli-snapshot " + g.side + ": " + g.key);
      });
    }

    // Every language used in a docs code block must be loadable by
    // the Prism bundle we ship.
    var unknownLangs = [];
    allLanguages.forEach(function (lang) {
      if (!prismLangs.has(lang)) unknownLangs.push(lang);
    });
    assert("completeness: every code-block language is in the Prism bundle " +
           (unknownLangs.length > 0 ? "(unknown: " + unknownLangs.join(",") + ")" : ""),
           unknownLangs.length === 0);

    // Every internal link resolves (2xx or 3xx). Skips links to
    // /admin (auth-gated) and /login (form route).
    var brokenLinks = [];
    var linksToFetch = [];
    allInternalLinks.forEach(function (link) {
      if (link === "/admin" || link === "/login" || link === "/logout") return;
      linksToFetch.push(link);
    });
    for (var li = 0; li < linksToFetch.length; li++) {
      var link = linksToFetch[li];
      var resp = await _request({
        method: "GET", host: "127.0.0.1", port: port, path: link,
        headers: BROWSER_HEADERS,
      });
      if (resp.statusCode < 200 || resp.statusCode >= 400) {
        brokenLinks.push(link + " → " + resp.statusCode);
      }
    }
    assert("completeness: every internal link resolves (no 4xx/5xx) " +
           (brokenLinks.length > 0 ? "broken: " + brokenLinks.join(", ") : ""),
           brokenLinks.length === 0);

    // Note: post-boot example execution is now handled by
    // validate-source-comment-blocks.js's syntax-parse pass earlier
    // in the run (Step 0a-pre). The legacy hand-authored-seeder
    // example runner (`validate-primitive-sections.runExamples`) was
    // retired with the source-driven wiki migration — every example
    // body lives in a `@example` block in lib/, parsed via
    // `vm.Script` at validation time. Runtime symbol-resolution
    // checking is currently weaker than the legacy fork-per-example
    // path; re-add as a separate gate when needed.

    subscription = await mcpEndpoint.openSubscription(port);
    assert("an MCP client can hold an event stream open", subscription.statusCode === 200);
  } finally {
    // Close the pool before the server goes away. An idle keep-alive socket
    // outlives the request that opened it and carries no 'error' listener of
    // its own, so a server closing it during shutdown raised ECONNRESET with
    // nothing listening and killed the run after every check had passed.
    try { AGENT.destroy(); } catch (_e) { /* best-effort */ }
    var stopped = await built.app.shutdown();
    if (subscription !== null) {
      assert("the app shuts down cleanly while an MCP event stream is open", stopped.ok === true);
      await subscription.ended;
    }
  }

  console.log("");
  if (failures.length > 0) {
    console.error("[wiki-e2e] FAIL — " + failures.length + " of " + checks + " checks failed:");
    failures.forEach(function (f) { console.error("  - " + f); });
    process.exit(1);
  }
  console.log("[wiki-e2e] OK — " + checks + " checks passed");
}

module.exports = { run: run };
if (require.main === module) {
  run().catch(function (e) {
    console.error("[wiki-e2e] FATAL:", e && e.stack || e);
    process.exit(1);
  });
}
