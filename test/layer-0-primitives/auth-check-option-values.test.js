// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * b.auth.* options that turn a check on: an expected issuer, audience, nonce,
 * key thumbprint, InResponseTo or trust certificate, an audit switch, a
 * password rule. An option that is passed with a value the check cannot use
 * (a missing session field, an empty environment variable, a string where a
 * boolean belongs) is refused, and only an option that is left out skips the
 * check. The same rule holds for b.vc, b.scitt, b.mdoc and the expected hash of
 * b.atomicFile. The OAuth client's options are covered in auth-oauth.test.js.
 */

var nodeCrypto = require("node:crypto");
var zlib       = require("node:zlib");
var helpers = require("../helpers");
var b       = helpers.b;
var check   = helpers.check;

var UNUSABLE = [undefined, null, "", 0, false, {}];

function _show(v) { return v === undefined ? "undefined" : JSON.stringify(v); }

async function _code(fn) {
  try { await fn(); return "NO-THROW"; } catch (e) { return e.code || ("uncoded: " + e.message); }
}

async function _refuses(label, fn, code) {
  var got = await _code(fn);
  check(label + " -> " + code, got === code, got);
}

async function _accepts(label, fn) {
  var got = await _code(fn);
  check(label + " resolves", got === "NO-THROW", got);
}

function _with(base, name, value) {
  var o = Object.assign({}, base);
  o[name] = value;
  return o;
}

var EC = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

async function testVerifyExternal() {
  var jwk = Object.assign(EC.publicKey.export({ format: "jwk" }), { kid: "k" });
  var now = Math.floor(Date.now() / 1000);
  var token = b.auth.jws.sign({ iss: "https://a.example", aud: "other", sub: "u", iat: now, exp: now + 60 },
    { privateKey: EC.privateKey, alg: "ES256", kid: "k" });
  var base = { algorithms: ["ES256"], jwks: [jwk] };
  await _accepts("verifyExternal: no expected claims", function () { return b.auth.jwt.verifyExternal(token, base); });
  var names = ["issuer", "audience", "subject"];
  for (var i = 0; i < names.length; i += 1) {
    var values = names[i] === "audience" ? UNUSABLE.concat([[], [""], [null]]) : UNUSABLE.concat([["x"]]);
    for (var j = 0; j < values.length; j += 1) {
      await _refuses("verifyExternal: " + names[i] + " " + _show(values[j]), function () {
        return b.auth.jwt.verifyExternal(token, _with(base, names[i], values[j]));
      }, "auth-jwt-external/bad-opt");
    }
  }
  await _accepts("verifyExternal: a matching audience list", function () {
    return b.auth.jwt.verifyExternal(token, _with(base, "audience", ["mine", "other"]));
  });
}

async function testJwtVerify() {
  var keys = nodeCrypto.generateKeyPairSync("ml-dsa-87");
  var token = await b.auth.jwt.sign({}, { privateKey: keys.privateKey, algorithm: "ML-DSA-87" });
  var base = { publicKey: keys.publicKey, algorithms: ["ML-DSA-87"] };
  await _accepts("jwt.verify: no expected claims", function () { return b.auth.jwt.verify(token, base); });
  var lists = [[], [""], [null], [undefined]];
  var names = ["issuer", "audience", "subject"];
  for (var i = 0; i < names.length; i += 1) {
    var values = UNUSABLE.concat(lists);
    for (var j = 0; j < values.length; j += 1) {
      await _refuses("jwt.verify: " + names[i] + " " + _show(values[j]), function () {
        return b.auth.jwt.verify(token, _with(base, names[i], values[j]));
      }, "auth-jwt/bad-opt");
    }
  }
  await _refuses("jwt.verify: expectedTyp undefined", function () {
    return b.auth.jwt.verify(token, _with(base, "expectedTyp", undefined));
  }, "auth-jwt/bad-expected-typ");
  var named = await b.auth.jwt.sign({}, { privateKey: keys.privateKey, algorithm: "ML-DSA-87",
    issuer: "https://a.example", audience: "mine" });
  await _accepts("jwt.verify: matching issuer and audience lists", function () {
    return b.auth.jwt.verify(named, Object.assign({}, base,
      { issuer: ["https://b.example", "https://a.example"], audience: ["mine", "other"] }));
  });

  var list = b.auth.statusList.create({ size: 8, bits: 1 });
  var signed = await list.toJwt({ issuer: "https://i.example", subject: "https://i.example/1",
    privateKey: keys.privateKey, algorithm: "ML-DSA-87" });
  await _accepts("statusList.fromJwt: no expected values", function () { return b.auth.statusList.fromJwt(signed, base); });
  var expected = ["expectedIssuer", "expectedAudience"];
  for (var n = 0; n < expected.length; n += 1) {
    for (var k = 0; k < UNUSABLE.length; k += 1) {
      await _refuses("statusList.fromJwt: " + expected[n] + " " + _show(UNUSABLE[k]), function () {
        return b.auth.statusList.fromJwt(signed, _with(base, expected[n], UNUSABLE[k]));
      }, "status-list/bad-opt");
    }
  }
}

async function testSdJwtVc() {
  var token = b.auth.sdJwtVc.issue({ issuer: "https://issuer.example", vct: "type-A", claims: { a: 1 },
    issuerKey: EC.privateKey }).token;
  var base = { issuerKeyResolver: async function () { return EC.publicKey; } };
  await _accepts("sdJwtVc.verify: no expected values", function () { return b.auth.sdJwtVc.verify(token, base); });
  var names = ["expectedVct", "expectedIssuer"];
  for (var i = 0; i < names.length; i += 1) {
    for (var j = 0; j < UNUSABLE.length; j += 1) {
      await _refuses("sdJwtVc.verify: " + names[i] + " " + _show(UNUSABLE[j]), function () {
        return b.auth.sdJwtVc.verify(token, _with(base, names[i], UNUSABLE[j]));
      }, "auth-sd-jwt-vc/bad-opt");
    }
  }
}

async function testDcqlFilters() {
  function match(meta, claim) {
    var cred = { id: "c", format: "vc+sd-jwt" };
    if (meta) cred.meta = meta;
    if (claim) cred.claims = [claim];
    return b.auth.oid4vp.matchDcql([{ id: "c", format: "vc+sd-jwt", claims: { vct: "type-A", iss: "i", a: 1 } }],
      { credentials: [cred] });
  }
  check("matchDcql: no filter matches", match(null, null).valid === true);
  check("matchDcql: a vct filter still matches", match({ vct_values: ["type-A"] }, null).valid === true);
  var bad = ["type-B", null, 5, {}, [], [""], [null]];
  for (var i = 0; i < bad.length; i += 1) {
    await _refuses("matchDcql: vct_values " + _show(bad[i]),
      function () { return match({ vct_values: bad[i] }, null); }, "auth-oid4vp/bad-meta-values");
    await _refuses("matchDcql: issuer_values " + _show(bad[i]),
      function () { return match({ issuer_values: bad[i] }, null); }, "auth-oid4vp/bad-meta-values");
  }
  await _refuses("matchDcql: meta that is not an object",
    function () { return match("type-B", null); }, "auth-oid4vp/bad-credential-query");
  await _refuses("matchDcql: an empty claim.values",
    function () { return match(null, { path: ["a"], values: [] }); }, "auth-oid4vp/bad-claim-values");
}

function _sp() {
  return b.auth.saml.sp.create({
    entityId: "https://sp.example", assertionConsumerServiceUrl: "https://sp.example/acs",
    idpEntityId: "https://idp.example", idpSsoUrl: "https://idp.example/sso",
    idpCertPem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
  });
}

async function testSaml() {
  var sp = _sp();
  var xml = "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" InResponseTo=\"_other\">" +
    "</samlp:LogoutResponse>";
  var logout = zlib.deflateRawSync(Buffer.from(xml, "utf8")).toString("base64");
  await _accepts("parseLogoutResponse: no expectedInResponseTo",
    function () { return sp.parseLogoutResponse(logout, { allowUnsigned: true }); });
  for (var i = 0; i < UNUSABLE.length; i += 1) {
    await _refuses("parseLogoutResponse: expectedInResponseTo " + _show(UNUSABLE[i]), function () {
      return sp.parseLogoutResponse(logout, { allowUnsigned: true, expectedInResponseTo: UNUSABLE[i] });
    }, "auth-saml/bad-opts");
    await _refuses("verifyResponse: expectedInResponseTo " + _show(UNUSABLE[i]), function () {
      return sp.verifyResponse(Buffer.from("<a/>").toString("base64"), { expectedInResponseTo: UNUSABLE[i] });
    }, "auth-saml/bad-opts");
  }

  var fetched = 0;
  var client = { request: function () {
    fetched += 1;
    return Promise.resolve({ statusCode: 200, headers: {}, body: Buffer.from("<x/>") });
  } };
  var base = { baseUrl: "https://mdq.example", entityId: "https://idp.example", http: { client: client } };
  var unusable = [undefined, "", 0, false, {}];
  for (var j = 0; j < unusable.length; j += 1) {
    await _refuses("fetchMdq: trustCertPem " + _show(unusable[j]),
      function () { return b.auth.saml.fetchMdq(_with(base, "trustCertPem", unusable[j])); }, "auth-saml/bad-opts");
  }
  check("fetchMdq: an unusable trustCertPem is refused before the fetch", fetched === 0, fetched);
  await _accepts("fetchMdq: no trustCertPem", function () { return b.auth.saml.fetchMdq(base); });
  await _accepts("fetchMdq: trustCertPem null", function () { return b.auth.saml.fetchMdq(_with(base, "trustCertPem", null)); });
}

async function testDpop() {
  var htu = "https://api.example/r";
  var proof = await b.auth.dpop.buildProof({ htm: "GET", htu: htu, privateKey: EC.privateKey, algorithm: "ES256" });
  var base = { htm: "GET", htu: htu };
  await _accepts("dpop.verify: no optional checks", function () { return b.auth.dpop.verify(proof, base); });
  var names = ["expectedThumbprint", "accessToken", "nonce"];
  for (var i = 0; i < names.length; i += 1) {
    for (var j = 0; j < UNUSABLE.length; j += 1) {
      await _refuses("dpop.verify: " + names[i] + " " + _show(UNUSABLE[j]), function () {
        return b.auth.dpop.verify(proof, _with(base, names[i], UNUSABLE[j]));
      }, "auth-dpop/bad-opt");
    }
  }
  var algs = [[], "EdDSA", {}, 0, "", false, [""], [5]];
  for (var k = 0; k < algs.length; k += 1) {
    await _refuses("dpop.verify: algorithms " + _show(algs[k]), function () {
      return b.auth.dpop.verify(proof, _with(base, "algorithms", algs[k]));
    }, "auth-dpop/bad-opt");
  }
  await _accepts("dpop.verify: algorithms undefined keeps the default list",
    function () { return b.auth.dpop.verify(proof, _with(base, "algorithms", undefined)); });
}

async function testElevationGrant() {
  var grant = b.auth.stepUp.grant;
  grant._resetForTests();
  var token = grant.create({ subject: "u", scope: "billing:write", audience: "https://a.example" }).token;
  check("stepUp.grant.verify: no expected values resolves", grant.verify(token).ok === true);
  var names = ["audience", "scope", "subject"];
  for (var i = 0; i < names.length; i += 1) {
    for (var j = 0; j < UNUSABLE.length; j += 1) {
      var rv = grant.verify(token, _with({}, names[i], UNUSABLE[j]));
      check("stepUp.grant.verify: " + names[i] + " " + _show(UNUSABLE[j]) + " is refused",
        rv.ok === false && rv.error === names[i] + "_mismatch", JSON.stringify(rv.error));
    }
  }
  var actor = grant.verify(token, { actor: null });
  check("stepUp.grant.verify: actor null is refused", actor.ok === false && actor.error === "subject_mismatch");
  check("stepUp.grant.verify: a matching subject is enough beside a missing actor",
    grant.verify(token, { actor: undefined, subject: "u" }).ok === true);
  var bare = grant.create({ subject: "u", scope: "x" }).token;
  check("stepUp.grant.verify: a missing audience is refused for a grant without one",
    grant.verify(bare, { audience: undefined }).error === "audience_mismatch");
  grant._resetForTests();
}

async function testLockoutAuditSwitches() {
  var bad = ["false", 0, "", 1, {}];
  var names = ["auditFailures", "auditEngaged", "auditSuccess", "auditUnlock"];
  function make(extra, auditSink) {
    return b.auth.lockout.create(Object.assign({
      cache: b.cache.create({ namespace: "opt-values-" + (make.n += 1), backend: "memory" }),
      namespace: "login", audit: auditSink }, extra));
  }
  make.n = 0;
  for (var i = 0; i < names.length; i += 1) {
    for (var j = 0; j < bad.length; j += 1) {
      await _refuses("lockout.create: " + names[i] + " " + _show(bad[j]),
        function () { return make(_with({}, names[i], bad[j])); }, "lockout/bad-opt");
    }
  }
  var events = [];
  var lock = make({ auditFailures: null }, { safeEmit: function (e) { events.push(e.action); } });
  await lock.recordFailure("k");
  check("lockout.create: auditFailures null keeps the default and records a failure", events.length === 1, events.length);
}

async function testOtherSwitches() {
  var modes = ["", 0, false, "opened"];
  for (var i = 0; i < modes.length; i += 1) {
    await _refuses("accessLock: startMode " + _show(modes[i]),
      function () { return b.auth.accessLock.create({ startMode: modes[i] }); }, "auth-access-lock/bad-mode");
  }
  await _accepts("accessLock: no startMode", function () { return b.auth.accessLock.create({}); });

  var bearer = ["true", 1, "", 0];
  for (var j = 0; j < bearer.length; j += 1) {
    await _refuses("fal.fromAssertion: bearerOnly " + _show(bearer[j]), function () {
      return b.auth.fal.fromAssertion({ channel: "back", replayProtected: true, hokBinding: "mtls", bearerOnly: bearer[j] });
    }, "auth/bad-fal-opts");
  }

  var sent = 0;
  var verifier = b.auth.botChallenge.create({ secret: "s", provider: "turnstile",
    httpClient: { request: function () {
      sent += 1;
      return Promise.resolve({ statusCode: 200, headers: { "content-type": "application/json" },
        body: Buffer.from(JSON.stringify({ success: true, hostname: "evil.example", action: "other" })) });
    } } });
  var names = ["expectedAction", "expectedHostname"];
  for (var n = 0; n < names.length; n += 1) {
    for (var k = 0; k < UNUSABLE.length; k += 1) {
      await _refuses("botChallenge.verify: " + names[n] + " " + _show(UNUSABLE[k]),
        function () { return verifier.verify("tok", _with({}, names[n], UNUSABLE[k])); }, "bot-challenge/bad-opt");
    }
  }
  check("botChallenge.verify: an unusable expected value is refused before the request", sent === 0, sent);
  await _accepts("botChallenge.verify: no expected values", function () { return verifier.verify("tok"); });
}

async function testPasswordPolicy() {
  var policy = b.auth.password.policy;
  var bad = ["false", 0, "", 1, {}];
  var names = ["denyContextSubstrings", "failClosed", "useBundledCommon"];
  for (var i = 0; i < names.length; i += 1) {
    for (var j = 0; j < bad.length; j += 1) {
      await _refuses("password.policy: " + names[i] + " " + _show(bad[j]),
        function () { return policy(_with({}, names[i], bad[j])); }, "auth-password/bad-policy");
    }
  }
  await _refuses("password.policy: a forbidCommon string",
    function () { return policy({ forbidCommon: "acmecorp" }); }, "auth-password/bad-policy");
  await _refuses("password.policy: a dictionary Set",
    function () { return policy({ dictionary: new Set(["acmecorp"]) }); }, "auth-password/bad-policy");
  check("password.policy: failClosed null keeps the profile's value",
    policy({ profile: "pci-4.0", failClosed: null }).describe().failClosed ===
    policy({ profile: "pci-4.0" }).describe().failClosed);
  var profiles = ["", 0, false, 5, ["pci-4.0"]];
  for (var k = 0; k < profiles.length; k += 1) {
    await _refuses("password.policy: profile " + _show(profiles[k]),
      function () { return policy({ profile: profiles[k] }); }, "auth-password/bad-policy");
  }
  var unset = [null, undefined];
  for (var u = 0; u < unset.length; u += 1) {
    var pol = policy({ denyContextSubstrings: unset[u] });
    var got = await pol.check("ada-rules-the-whole-world", { username: "ada" });
    check("password.policy: denyContextSubstrings " + unset[u] + " keeps the default check",
      got.code === "policy/contains-context", got.code);
  }
  var off = await policy({ denyContextSubstrings: false }).check("ada-rules-the-whole-world", { username: "ada" });
  check("password.policy: denyContextSubstrings false turns the check off", off.ok === true, off.code);
}

// The credential, statement and file readers outside b.auth.
async function testOtherVerifiers() {
  var holder = nodeCrypto.generateKeyPairSync("ed25519");
  var key = { algorithms: ["ES256"], publicKey: EC.publicKey };
  var vc = await b.vc.issue({
    "@context": [b.vc.VCDM_V2_CONTEXT], type: ["VerifiableCredential"],
    issuer: "did:example:a", credentialSubject: { id: "did:example:s" },
  }, { securing: "jose", alg: "ES256", privateKey: EC.privateKey });
  var vp = await b.vc.present({ credentials: [vc], holder: "did:example:s",
    securing: "jose", alg: "EdDSA", privateKey: holder.privateKey });
  var statement = await b.scitt.signStatement(Buffer.from("payload"),
    { alg: "ES256", privateKey: EC.privateKey, issuer: "iss-a", subject: "sub-a" });
  var vpKey = { algorithms: ["EdDSA"], publicKey: holder.publicKey };
  var cases = [
    ["vc.verify", vc, key, ["expectedIssuer"], b.vc.verify, "vc/bad-opt"],
    ["vc.verifyPresentation", vp, vpKey, ["expectedHolder", "nonce", "audience"], b.vc.verifyPresentation, "vc/bad-opt"],
    ["scitt.verifyStatement", statement, key, ["expectedIssuer", "expectedSubject"], b.scitt.verifyStatement, "scitt/bad-opt"],
    ["mdoc.verifyIssuerSigned", null, { algorithms: ["ES256"], allowUntrustedIssuer: true },
      ["expectedDocType"], b.mdoc.verifyIssuerSigned, "mdoc/bad-opt"],
  ];
  for (var c = 0; c < cases.length; c += 1) {
    var row = cases[c];
    if (row[1] !== null) await _accepts(row[0] + ": no expected values", function () { return row[4](row[1], row[2]); });
    for (var n = 0; n < row[3].length; n += 1) {
      for (var u = 0; u < UNUSABLE.length; u += 1) {
        await _refuses(row[0] + ": " + row[3][n] + " " + _show(UNUSABLE[u]), function () {
          return row[4](row[1] === null ? Buffer.from([0xa0]) : row[1], _with(row[2], row[3][n], UNUSABLE[u]));
        }, row[5]);
      }
    }
  }

  // `undefined` is the documented default of expectedHash.
  await _accepts("atomicFile.readSync: expectedHash undefined", function () {
    return b.atomicFile.readSync(__filename, { expectedHash: undefined });
  });
  var readers = ["readSync", "read", "fdSafeReadSync"];
  for (var r = 0; r < readers.length; r += 1) {
    for (var h = 1; h < UNUSABLE.length; h += 1) {
      await _refuses("atomicFile." + readers[r] + ": expectedHash " + _show(UNUSABLE[h]), function () {
        return b.atomicFile[readers[r]](__filename, { expectedHash: UNUSABLE[h] });
      }, "atomic-file/bad-opt");
    }
  }
}

// A list of accepted algorithms that is present but names none, or is not a
// list, is refused. Only a list that is left out selects the defaults.
async function testAlgorithmLists() {
  var unusable = [null, [], "", "ES256", {}, 5, false, [null], [""]];
  var replayStore = { checkAndInsert: function () { return true; } };
  var issuer = {
    credentialIssuerUrl: "https://issuer.example", tokenEndpoint: "https://issuer.example/token",
    credentialEndpoint: "https://issuer.example/credential",
    supportedCredentials: { id1: { format: "vc+sd-jwt", vct: "https://issuer.example/vct" } },
    sdJwtIssuer: { issue: function () {} },
  };
  var names = ["ES256"];
  check("optionalAllowlist: returns the list, and undefined for one left out",
    b.validateOpts.optionalAllowlist(names, "x", b.frameworkError.AuthError, "auth/x") === names &&
    b.validateOpts.optionalAllowlist(undefined, "x", b.frameworkError.AuthError, "auth/x") === undefined);
  for (var i = 0; i < unusable.length; i += 1) {
    var shown = JSON.stringify(unusable[i]);
    var list = unusable[i];
    await _refuses("optionalAllowlist: " + shown, function () {
      return b.validateOpts.optionalAllowlist(list, "x", b.frameworkError.AuthError, "auth/x");
    }, "auth/x");
    await _refuses("dpop.verify: algorithms " + shown, function () {
      return b.auth.dpop.verify("a.b.c", { htm: "GET", htu: "https://api.example/", algorithms: list });
    }, "auth-dpop/bad-opt");
    await _refuses("middleware.dpop: algorithms " + shown, function () {
      return b.middleware.dpop({ replayStore: replayStore, algorithms: list });
    }, "auth-dpop/bad-opt");
    await _refuses("jwt.verify: algorithms " + shown, function () {
      return b.auth.jwt.verify("a.b.c", { publicKey: "unused", algorithms: list });
    }, "auth-jwt/bad-opt");
    await _refuses("oauth.create: acceptedAlgorithms " + shown, function () {
      return b.auth.oauth.create({ clientId: "a", acceptedAlgorithms: list });
    }, "auth-oauth/bad-opt");
    await _refuses("oid4vci.issuer.create: proofAlgorithms " + shown, function () {
      return b.auth.oid4vci.issuer.create(Object.assign({ proofAlgorithms: list }, issuer));
    }, "auth-oid4vci/bad-opt");
  }
  await _refuses("passkey.startRegistration: allowedAlgorithms null", function () {
    return b.auth.passkey.startRegistration({ rpName: "r", rpId: "example.com", userName: "u", allowedAlgorithms: null });
  }, "auth-passkey/bad-algorithm");
}

async function run() {
  await testAlgorithmLists();
  await testOtherVerifiers();
  await testVerifyExternal();
  await testJwtVerify();
  await testSdJwtVc();
  await testDcqlFilters();
  await testSaml();
  await testDpop();
  await testElevationGrant();
  await testLockoutAuditSwitches();
  await testOtherSwitches();
  await testPasswordPolicy();
}

module.exports = {
  run: run, testAlgorithmLists: testAlgorithmLists,
  testVerifyExternal: testVerifyExternal, testJwtVerify: testJwtVerify, testSdJwtVc: testSdJwtVc, testDcqlFilters: testDcqlFilters,
  testSaml: testSaml, testDpop: testDpop, testElevationGrant: testElevationGrant,
  testLockoutAuditSwitches: testLockoutAuditSwitches, testOtherSwitches: testOtherSwitches,
  testPasswordPolicy: testPasswordPolicy, testOtherVerifiers: testOtherVerifiers,
};

if (require.main === module) {
  run().then(
    function () { console.log("OK - " + helpers.getChecks() + " checks passed"); },
    function (e) { console.error("FAIL:", e.stack || e); process.exit(1); }
  );
}
