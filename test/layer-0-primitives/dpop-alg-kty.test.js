// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.auth.dpop.verify — alg/kty cross-check (alg-confusion family,
 * CVE-2026-22817 class).
 *
 * The DPoP proof embeds its own public key (header.jwk) and declares the
 * signing alg (header.alg). Every other JWS verifier in the framework calls
 * jwtExternal._assertAlgKtyMatch(alg, jwk) before handing the self-asserted
 * key to node:crypto; the DPoP verifier omitted it. A proof declaring
 * alg:"ES256" while embedding an RSA jwk must be refused with a clean
 * alg/kty mismatch — not run through node:crypto with mismatched params.
 */

var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;
var nodeCrypto = require("crypto");

function _b64url(buf) {
  return Buffer.from(buf).toString("base64")
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// A proof signed by `pair` with the one-shot (null digest) API, declaring `alg`.
function _oneShotProof(alg, pair, jwk) {
  var header  = { typ: "dpop+jwt", alg: alg, jwk: jwk || pair.publicKey.export({ format: "jwk" }) };
  var payload = { htm: "POST", htu: "https://api.example.com/r",
                  jti: nodeCrypto.randomUUID(), iat: Math.floor(Date.now() / 1000) };
  var input = _b64url(JSON.stringify(header)) + "." + _b64url(JSON.stringify(payload));
  return input + "." + _b64url(nodeCrypto.sign(null, Buffer.from(input, "ascii"), pair.privateKey));
}

async function _verifyCode(proof, extra) {
  try {
    await b.auth.dpop.verify(proof, Object.assign({ htm: "POST", htu: "https://api.example.com/r" }, extra || {}));
    return "NO-THROW";
  } catch (e) { return e.code || String(e); }
}

// A proof whose key is not the key type its alg names is refused, whatever the
// JWK's own `alg` member says.
async function testKeyIsBoundToTheDeclaredAlg() {
  var dsa87 = nodeCrypto.generateKeyPairSync("ml-dsa-87");
  check("dpop.verify control: an ML-DSA-87 proof verifies",
        (await _verifyCode(_oneShotProof("ML-DSA-87", dsa87), { algorithms: ["ML-DSA-87"] })) === "NO-THROW");

  var levels = ["ml-dsa-44", "ml-dsa-65"];
  for (var i = 0; i < levels.length; i += 1) {
    var weaker = nodeCrypto.generateKeyPairSync(levels[i]);
    var got = await _verifyCode(_oneShotProof("ML-DSA-87", weaker), { algorithms: ["ML-DSA-87"] });
    check("dpop.verify: an " + levels[i] + " key under alg ML-DSA-87 is refused",
          got === "auth-jwt-external/alg-kty-mismatch", got);
    var relabeled = Object.assign(weaker.publicKey.export({ format: "jwk" }), { alg: "ML-DSA-87" });
    got = await _verifyCode(_oneShotProof("ML-DSA-87", weaker, relabeled), { algorithms: ["ML-DSA-87"] });
    check("dpop.verify: an " + levels[i] + " key relabeled ML-DSA-87 is refused",
          got === "auth-dpop/bad-jwk" || got === "auth-dpop/alg-key-mismatch", got);
    var unlabeled = weaker.publicKey.export({ format: "jwk" });
    delete unlabeled.alg;
    got = await _verifyCode(_oneShotProof("ML-DSA-87", weaker, unlabeled), { algorithms: ["ML-DSA-87"] });
    check("dpop.verify: an " + levels[i] + " JWK with no alg member is refused",
          got === "auth-jwt-external/alg-kty-mismatch", got);
  }

  // X25519 is a key-agreement curve and signs nothing.
  var xJwk = nodeCrypto.generateKeyPairSync("x25519").publicKey.export({ format: "jwk" });
  var ed = nodeCrypto.generateKeyPairSync("ed25519");
  var xGot = await _verifyCode(_oneShotProof("EdDSA", ed, xJwk));
  check("dpop.verify: an X25519 key under alg EdDSA is refused before the signature check",
        xGot === "auth-jwt-external/alg-crv-mismatch", xGot);
  var refusal = null;
  try {
    await b.auth.dpop.verify(_oneShotProof("EdDSA", ed, xJwk), { htm: "POST", htu: "https://api.example.com/r" });
  } catch (e) { refusal = e; }
  check("dpop.verify: the client is told what is wrong with its own key",
        /crv/.test(b.problemDetails.fromError(refusal).detail), b.problemDetails.fromError(refusal).detail);

  // RFC 9864 names each curve; EdDSA covers both.
  var ed448 = nodeCrypto.generateKeyPairSync("ed448");
  var rows = [
    ["Ed25519", ed, "NO-THROW"], ["Ed448", ed448, "NO-THROW"],
    ["EdDSA", ed, "NO-THROW"], ["EdDSA", ed448, "NO-THROW"],
    ["Ed25519", ed448, "auth-jwt-external/alg-crv-mismatch"],
    ["Ed448", ed, "auth-jwt-external/alg-crv-mismatch"],
  ];
  for (var r = 0; r < rows.length; r += 1) {
    var code = await _verifyCode(_oneShotProof(rows[r][0], rows[r][1]));
    check("dpop.verify: alg " + rows[r][0] + " with an " + rows[r][1].publicKey.asymmetricKeyType + " key gives " + rows[r][2],
          code === rows[r][2], code);
  }
}

async function run() {
  await testKeyIsBoundToTheDeclaredAlg();

  var rsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaJwk = rsa.publicKey.export({ format: "jwk" });   // { kty:"RSA", n, e }

  // Hand-craft a proof: header.alg="ES256" but header.jwk is the RSA key,
  // signed (RS256) with the matching RSA private key. The embedded jwk and
  // the declared alg disagree on key type.
  var header  = { typ: "dpop+jwt", alg: "ES256", jwk: rsaJwk };
  var payload = { htm: "POST", htu: "https://api.example.com/r",
                  jti: "jti-" + rsaJwk.n.slice(0, 8), iat: Math.floor(Date.now() / 1000) };
  var signingInput = _b64url(JSON.stringify(header)) + "." + _b64url(JSON.stringify(payload));
  var sig = nodeCrypto.sign("sha256", Buffer.from(signingInput, "ascii"), rsa.privateKey);
  var proof = signingInput + "." + _b64url(sig);

  var threw = null;
  try {
    await b.auth.dpop.verify(proof, { htm: "POST", htu: "https://api.example.com/r" });
  } catch (e) { threw = e; }
  check("dpop.verify: alg/kty mismatch (ES256 alg, RSA jwk) is refused with alg-kty-mismatch",
        threw && (threw.code === "auth-jwt-external/alg-kty-mismatch" ||
                  threw.code === "auth-jwt-external/alg-crv-mismatch"));
  check("dpop.verify: it is NOT mis-reported as a plain invalid-signature",
        threw && threw.code !== "auth-dpop/invalid-signature");

  // Control: a well-formed ES256 proof (alg matches the EC jwk) still verifies.
  var ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var goodProof = await b.auth.dpop.buildProof({
    htm: "POST", htu: "https://api.example.com/r", privateKey: ec.privateKey,
  });
  var rv = await b.auth.dpop.verify(goodProof, { htm: "POST", htu: "https://api.example.com/r" });
  check("dpop.verify: matching ES256/EC proof still verifies", rv && rv.header.jwk.kty === "EC");

  // A non-finite `now` (e.g. NaN from a bad Date.parse arithmetic) must not
  // silently disable the iat freshness window: Math.abs(NaN - iat) > window is
  // false, so a stale proof would pass. verify guards iatWindowSec and iat with
  // isFinite but not opts.now (jwt-external.js:412 is the correct reference).
  var nowSec = Math.floor(Date.now() / 1000);
  var staleProof = await b.auth.dpop.buildProof({
    htm: "POST", htu: "https://api.example.com/r", privateKey: ec.privateKey, iat: nowSec - 100000,
  });
  var ctrlErr = null;
  try { await b.auth.dpop.verify(staleProof, { htm: "POST", htu: "https://api.example.com/r", now: Date.now() }); }
  catch (e) { ctrlErr = e; }
  check("dpop.verify: finite now rejects a stale proof (freshness-window control)",
        ctrlErr && /iat-out-of-window/.test(ctrlErr.code || ""));
  var nanErr = null;
  try { await b.auth.dpop.verify(staleProof, { htm: "POST", htu: "https://api.example.com/r", now: NaN }); }
  catch (e) { nanErr = e; }
  check("dpop.verify: non-finite now (NaN) does not disable the iat freshness window", !!nanErr);

  console.log("OK — dpop alg/kty cross-check (" + helpers.getChecks() + " checks)");
}

module.exports = { run: run };

if (require.main === module) {
  run().then(function () { process.exit(0); })
       .catch(function (err) { process.exitCode = 1; throw err; });
}
