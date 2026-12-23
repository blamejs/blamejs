// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * `blamejs mcp` driven through b.cli.main with injected streams: usage,
 * argument errors, exit codes and what reaches stdout.
 */

var stream  = require("node:stream");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;
var cli     = require("../../lib/cli");

function context() {
  var out = "";
  var err = "";
  var stdin = new stream.PassThrough();
  var stdout = new stream.PassThrough();
  stdout.on("data", function (d) { out += d.toString("utf8"); });
  return {
    stdin: stdin, stdout: stdout, stderr: { write: function (s) { err += String(s); } },
    env: {}, cwd: process.cwd(),
    out: function () { return out; },
    err: function () { return err; },
  };
}

async function testUsage() {
  var help = context();
  check("cli mcp: --help exits 0", await cli.main(["mcp", "--help"], help) === 0);
  await helpers.waitUntil(function () { return help.out().length > 0; }, { label: "cli mcp: help text" });
  check("cli mcp: --help names serve", /Usage: blamejs mcp/.test(help.out()) && / {2}serve\s/.test(help.out()));
  var viaHelp = context();
  check("cli mcp: help mcp exits 0", await cli.main(["help", "mcp"], viaHelp) === 0);
  var serveHelp = context();
  check("cli mcp: serve --help exits 0 without serving", await cli.main(["mcp", "serve", "--help"], serveHelp) === 0);
  check("cli mcp: the usage text is exported", cli.MCP_USAGE.indexOf("Usage: blamejs mcp") === 0);
  check("cli mcp: the top-level help lists the command", /\n {2}mcp\s/.test(cli.TOP_USAGE));

  var none = context();
  check("cli mcp: no subcommand is an argument error", await cli.main(["mcp"], none) === 2 && /Usage: blamejs mcp/.test(none.err()));
  var unknown = context();
  check("cli mcp: an unknown subcommand is an argument error",
    await cli.main(["mcp", "listen"], unknown) === 2 && /unknown subcommand 'listen'/.test(unknown.err()));
  var extra = context();
  check("cli mcp: serve refuses arguments it does not take",
    await cli.main(["mcp", "serve", "--port", "80"], extra) === 2 && /--port/.test(extra.err()));
  check("cli mcp: argument errors write nothing to stdout", none.out() + unknown.out() + extra.out() === "");
}

async function testServe() {
  var ctx = context();
  var code = cli.main(["mcp", "serve"], ctx);
  ctx.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) + "\n");
  ctx.stdin.end(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "get_primitive", arguments: { name: "b.mcp.docs.catalog" } } }) + "\n");
  check("cli mcp: end of input exits 0", await code === 0);
  var messages = ctx.out().trim().split("\n").map(function (l) { return JSON.parse(l); });
  check("cli mcp: both requests are answered before the command returns", messages.length === 2 &&
    messages[0].result.serverInfo.name === "blamejs" && messages[0].result.serverInfo.version === b.version &&
    /search_docs/.test(messages[0].result.instructions) &&
    messages[1].result.structuredContent.name === "b.mcp.docs.catalog");
  check("cli mcp: a normal session writes nothing to stderr", ctx.err() === "", ctx.err());

  var broken = context();
  var failed = cli.main(["mcp", "serve"], broken);
  broken.stdout.destroy(new Error("EPIPE"));
  check("cli mcp: a client that stops reading exits 1 and is reported on stderr",
    await failed === 1 && /blamejs mcp serve: /.test(broken.err()));

  var terminal = context();
  terminal.stdin.isTTY = true;
  var started = cli.main(["mcp", "serve"], terminal);
  terminal.stdin.end();
  check("cli mcp: a terminal gets a hint on stderr", await started === 0 &&
    /MCP client/.test(terminal.err()) && terminal.out() === "");
}

async function run() {
  await testUsage();
  await testServe();
}

module.exports = { run: run };

if (require.main === module) {
  run().then(
    function () { console.log("OK — " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error(e.stack || e); process.exit(1); }
  );
}
