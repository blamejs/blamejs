// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — b.jsonSchema (JSON Schema 2020-12).
 * Oracle: the official json-schema-org/JSON-Schema-Test-Suite draft2020-12
 * (1292 of 1295 cases pass during development; the 3 skipped require the
 * bundled dialect metaschema or $vocabulary selection — both opt-in). This
 * file embeds a representative slice across the vocabulary plus the surface
 * + reference-resolution + annotation cases that exercise the tricky paths.
 *
 * SMOKE_RUN_SOLO, for the validation-cost growth probes. The uniqueItems probe
 * times 64,000 items against 16,000, and the larger sample holds a Map that
 * outgrows the young generation and the CPU cache. In node:24-alpine on 32
 * cores, alongside 64 processes that allocate in a loop, the linear scan read
 * 13.8, 35.1, 12.2 and 18.8 against a bound of 8 in four of six rounds, and the
 * container smoke failed on it twice. The same probe read 4.5 to 5.5 with the
 * container otherwise idle.
 */

var b = require("../../index");
var helpers = require("../helpers");
var check = helpers.check;
function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }

function testSurface() {
  check("b.jsonSchema.validate is a function", typeof b.jsonSchema.validate === "function");
  check("b.jsonSchema.compile is a function", typeof b.jsonSchema.compile === "function");
  check("b.jsonSchema.isValid is a function", typeof b.jsonSchema.isValid === "function");
  check("b.jsonSchema.DIALECT is 2020-12", b.jsonSchema.DIALECT === "https://json-schema.org/draft/2020-12/schema");
  check("b.jsonSchema.JsonSchemaError is a class", typeof b.jsonSchema.JsonSchemaError === "function");
  check("compile rejects non-schema", code(function () { b.jsonSchema.compile(42); }) === "json-schema/bad-schema");
  var v = b.jsonSchema.compile({ type: "integer" });
  check("compiled validator has validate + isValid", typeof v.validate === "function" && typeof v.isValid === "function");
}

function testAssertions() {
  check("type integer accepts int", b.jsonSchema.isValid({ type: "integer" }, 3));
  check("type integer rejects float", !b.jsonSchema.isValid({ type: "integer" }, 3.5));
  check("type rejects wrong type", !b.jsonSchema.isValid({ type: "string" }, 1));
  check("enum", b.jsonSchema.isValid({ enum: ["a", "b"] }, "b") && !b.jsonSchema.isValid({ enum: ["a"] }, "z"));
  check("const deep-equal", b.jsonSchema.isValid({ const: { a: [1, 2] } }, { a: [1, 2] }) && !b.jsonSchema.isValid({ const: { a: [1] } }, { a: [2] }));
  check("multipleOf", b.jsonSchema.isValid({ multipleOf: 3 }, 9) && !b.jsonSchema.isValid({ multipleOf: 3 }, 10));
  check("maximum/exclusiveMaximum", b.jsonSchema.isValid({ maximum: 5 }, 5) && !b.jsonSchema.isValid({ exclusiveMaximum: 5 }, 5));
  check("minLength counts code points", !b.jsonSchema.isValid({ minLength: 2 }, "😀") && b.jsonSchema.isValid({ maxLength: 1 }, "😀"));
  check("pattern", b.jsonSchema.isValid({ pattern: "^a+$" }, "aaa") && !b.jsonSchema.isValid({ pattern: "^a+$" }, "b"));
}

function testArrays() {
  check("prefixItems + items", b.jsonSchema.isValid({ prefixItems: [{ type: "number" }], items: { type: "string" } }, [1, "a", "b"]));
  check("items rejects bad tail", !b.jsonSchema.isValid({ prefixItems: [{ type: "number" }], items: { type: "string" } }, [1, 2]));
  check("uniqueItems", b.jsonSchema.isValid({ uniqueItems: true }, [1, 2, 3]) && !b.jsonSchema.isValid({ uniqueItems: true }, [1, 1]));
  check("contains + minContains", b.jsonSchema.isValid({ contains: { const: 2 }, minContains: 2 }, [2, 2, 3]) && !b.jsonSchema.isValid({ contains: { const: 2 }, minContains: 2 }, [2, 3]));
  check("maxItems/minItems", !b.jsonSchema.isValid({ maxItems: 1 }, [1, 2]) && !b.jsonSchema.isValid({ minItems: 2 }, [1]));
}

function testObjects() {
  var s = { type: "object", properties: { n: { type: "integer" } }, required: ["n"], additionalProperties: false };
  check("properties + required pass", b.jsonSchema.isValid(s, { n: 1 }));
  check("required missing fails", !b.jsonSchema.isValid(s, {}));
  check("additionalProperties:false rejects extra", !b.jsonSchema.isValid(s, { n: 1, x: 2 }));
  check("patternProperties", b.jsonSchema.isValid({ patternProperties: { "^x": { type: "number" } } }, { x1: 1 }) && !b.jsonSchema.isValid({ patternProperties: { "^x": { type: "number" } } }, { x1: "a" }));
  check("propertyNames", !b.jsonSchema.isValid({ propertyNames: { pattern: "^a" } }, { b: 1 }));
  check("dependentRequired", !b.jsonSchema.isValid({ dependentRequired: { a: ["b"] } }, { a: 1 }));
  check("dependentSchemas", !b.jsonSchema.isValid({ dependentSchemas: { a: { required: ["b"] } } }, { a: 1 }));
}

function testApplicators() {
  check("allOf", b.jsonSchema.isValid({ allOf: [{ type: "number" }, { minimum: 0 }] }, 5) && !b.jsonSchema.isValid({ allOf: [{ type: "number" }, { minimum: 0 }] }, -1));
  check("anyOf", b.jsonSchema.isValid({ anyOf: [{ type: "string" }, { type: "number" }] }, 1) && !b.jsonSchema.isValid({ anyOf: [{ type: "string" }] }, 1));
  check("oneOf exactly one", b.jsonSchema.isValid({ oneOf: [{ multipleOf: 2 }, { multipleOf: 3 }] }, 4) && !b.jsonSchema.isValid({ oneOf: [{ multipleOf: 2 }, { multipleOf: 3 }] }, 6));
  check("not", b.jsonSchema.isValid({ not: { type: "string" } }, 1) && !b.jsonSchema.isValid({ not: { type: "string" } }, "x"));
  check("if/then/else", b.jsonSchema.isValid({ if: { type: "number" }, then: { minimum: 0 }, else: { type: "string" } }, 5) && b.jsonSchema.isValid({ if: { type: "number" }, then: { minimum: 0 }, else: { type: "string" } }, "x") && !b.jsonSchema.isValid({ if: { type: "number" }, then: { minimum: 0 } }, -1));
  check("boolean schema true/false", b.jsonSchema.isValid(true, 42) && !b.jsonSchema.isValid(false, 42));
}

function testUnevaluated() {
  // unevaluatedProperties sees annotations from $ref inside allOf.
  var s = {
    $defs: { one: { properties: { a: true } } },
    allOf: [{ $ref: "#/$defs/one" }, { properties: { b: true } }],
    unevaluatedProperties: false,
  };
  check("unevaluatedProperties + ref-in-allOf accepts evaluated", b.jsonSchema.isValid(s, { a: 1, b: 2 }));
  check("unevaluatedProperties + ref-in-allOf rejects unevaluated", !b.jsonSchema.isValid(s, { a: 1, c: 3 }));
  check("unevaluatedItems", b.jsonSchema.isValid({ prefixItems: [{ type: "number" }], unevaluatedItems: false }, [1]) && !b.jsonSchema.isValid({ prefixItems: [{ type: "number" }], unevaluatedItems: false }, [1, 2]));
}

function testRefs() {
  // $ref to $defs + $anchor.
  check("$ref to $defs", b.jsonSchema.isValid({ $defs: { pos: { minimum: 0 } }, $ref: "#/$defs/pos" }, 5));
  check("$anchor ref", b.jsonSchema.isValid({ $defs: { p: { $anchor: "pos", minimum: 0 } }, $ref: "#pos" }, 5));
  // External schema via opts.schemas (no network).
  var ext = { "https://example.com/int": { type: "integer" } };
  check("external $ref via opts.schemas", b.jsonSchema.isValid({ $ref: "https://example.com/int" }, 3, { schemas: ext }));
  check("external $ref rejects", !b.jsonSchema.isValid({ $ref: "https://example.com/int" }, "x", { schemas: ext }));
  // $dynamicRef / $dynamicAnchor (the recursive bookend pattern).
  var dyn = {
    $id: "https://example.com/tree",
    $dynamicAnchor: "node",
    type: "object",
    properties: { data: true, children: { type: "array", items: { $dynamicRef: "#node" } } },
  };
  check("$dynamicRef recursion validates", b.jsonSchema.isValid(dyn, { data: 1, children: [{ data: 2, children: [] }] }));
}

function testErrorsShape() {
  var r = b.jsonSchema.validate({ type: "object", properties: { n: { type: "integer" } } }, { n: "bad" });
  check("validate returns {valid, errors}", r.valid === false && Array.isArray(r.errors) && r.errors.length >= 1);
  check("error names instancePath + keyword", r.errors[0].instancePath === "/n" && r.errors[0].keyword === "type");
}

function testFormat() {
  // format is an annotation by default (does not assert).
  check("format annotation by default", b.jsonSchema.isValid({ type: "string", format: "email" }, "not-an-email"));
  // assertFormat:true turns it into an assertion.
  check("assertFormat rejects bad email", !b.jsonSchema.isValid({ type: "string", format: "email" }, "nope", { assertFormat: true }));
  check("assertFormat accepts good date-time", b.jsonSchema.isValid({ type: "string", format: "date-time" }, "2020-01-01T00:00:00Z", { assertFormat: true }));
  // time requires an offset and valid ranges (RFC 3339 full-time).
  check("time rejects missing offset", !b.jsonSchema.isValid({ format: "time" }, "12:00:00", { assertFormat: true }));
  check("time rejects out-of-range", !b.jsonSchema.isValid({ format: "time" }, "25:61:61Z", { assertFormat: true }));
  check("time accepts offset form", b.jsonSchema.isValid({ format: "time" }, "12:00:00+05:30", { assertFormat: true }));
  // date enforces real field ranges.
  check("date rejects month 13", !b.jsonSchema.isValid({ format: "date" }, "2020-13-01", { assertFormat: true }));
  check("date accepts valid", b.jsonSchema.isValid({ format: "date" }, "2020-02-29", { assertFormat: true }));
  // uri rejects raw spaces and relative refs.
  check("uri rejects raw space", !b.jsonSchema.isValid({ format: "uri" }, "http://e xample.com", { assertFormat: true }));
  check("uri rejects relative", !b.jsonSchema.isValid({ format: "uri" }, "/relative/path", { assertFormat: true }));
  check("uri accepts absolute", b.jsonSchema.isValid({ format: "uri" }, "https://example.com/x", { assertFormat: true }));
}

function testDepthCap() {
  // validate(schema, instance) recurses one level per nested subschema
  // application. A recursive schema (items:{$ref:"#"}) against a deeply
  // nested instance — both attacker-controlled when validating a request
  // body — would overflow the V8 stack with an uncaught RangeError before
  // the depth guard fired (its cap was set above native overflow). Two caps
  // now answer two questions: the value cap names a value deeper than the
  // walk can carry, and the $ref cap names a schema that points back at
  // itself without ever moving into the value. Legitimate nesting (deep or
  // wide) still validates.
  var recursive = { $schema: b.jsonSchema.DIALECT, type: "array", items: { $ref: "#" } };
  function deepArr(n) { var a = [], c = a; for (var i = 0; i < n; i++) { var n2 = []; c.push(n2); c = n2; } return a; }
  check("validate: deeply nested instance throws typed value-too-deep (not RangeError)",
    code(function () { b.jsonSchema.validate(recursive, deepArr(1500)); }) === "json-schema/value-too-deep");
  check("validate: a $ref chain that never reaches the value is still a ref loop",
    code(function () {
      b.jsonSchema.validate({ $defs: { a: { $ref: "#/$defs/b" }, b: { $ref: "#/$defs/a" } },
        $ref: "#/$defs/a" }, { any: "value" });
    }) === "json-schema/ref-loop");
  // Legit shallow nesting validates clean.
  check("validate: shallow nesting still validates", b.jsonSchema.validate(recursive, deepArr(40)).valid === true);
  // Breadth must not trip the nesting cap (sibling properties do not
  // accumulate depth).
  var wide = { type: "object", properties: {} }; var obj = {};
  for (var k = 0; k < 400; k++) { wide.properties["p" + k] = { type: "integer" }; obj["p" + k] = k; }
  check("validate: wide-but-shallow object does not trip the depth cap",
    b.jsonSchema.validate(wide, obj).valid === true);
}

function testInstanceTypes() {
  // _typeOf across every JSON type + the "unknown" fallback (undefined).
  check("null instance matches type:null", b.jsonSchema.isValid({ type: "null" }, null));
  check("null rejected by type:string", !b.jsonSchema.isValid({ type: "string" }, null));
  check("boolean instance matches type:boolean", b.jsonSchema.isValid({ type: "boolean" }, true));
  check("array instance matches type:array", b.jsonSchema.isValid({ type: "array" }, [1, 2]));
  check("object instance matches type:object", b.jsonSchema.isValid({ type: "object" }, { a: 1 }));
  // undefined has no JSON type ("unknown"); an empty schema accepts it but a
  // typed schema rejects it (the type never matches "unknown").
  check("undefined accepted by empty schema", b.jsonSchema.isValid({}, undefined));
  check("undefined rejected by type:string", !b.jsonSchema.isValid({ type: "string" }, undefined));
  // type as an array — a match plus the joined mismatch message.
  check("type array matches a member", b.jsonSchema.isValid({ type: ["string", "number"] }, 5));
  var r = b.jsonSchema.validate({ type: ["string", "number"] }, true);
  check("type array mismatch names both", !r.valid && r.errors[0].keyword === "type" && r.errors[0].message.indexOf("string/number") >= 0);
}

function testDeepEqualEdges() {
  // const uses JSON deep-equality — exercise each early-out branch.
  check("const type-mismatch fails", !b.jsonSchema.isValid({ const: 5 }, "5"));
  check("const array length-mismatch fails", !b.jsonSchema.isValid({ const: [1, 2] }, [1, 2, 3]));
  check("const object key-count mismatch fails", !b.jsonSchema.isValid({ const: { a: 1 } }, { a: 1, b: 2 }));
  check("const object same-count different-keys fails", !b.jsonSchema.isValid({ const: { a: 1 } }, { b: 1 }));
  check("const deep-equal object passes", b.jsonSchema.isValid({ const: { a: 1 } }, { a: 1 }));
}

function testNumericBounds() {
  check("maximum rejects over", !b.jsonSchema.isValid({ maximum: 5 }, 6));
  check("maximum accepts at bound", b.jsonSchema.isValid({ maximum: 5 }, 5));
  check("exclusiveMaximum rejects at bound", !b.jsonSchema.isValid({ exclusiveMaximum: 5 }, 5));
  check("exclusiveMaximum accepts under", b.jsonSchema.isValid({ exclusiveMaximum: 5 }, 4));
  check("minimum rejects under", !b.jsonSchema.isValid({ minimum: 5 }, 4));
  check("minimum accepts at bound", b.jsonSchema.isValid({ minimum: 5 }, 5));
  check("exclusiveMinimum rejects at bound", !b.jsonSchema.isValid({ exclusiveMinimum: 5 }, 5));
  check("exclusiveMinimum accepts over", b.jsonSchema.isValid({ exclusiveMinimum: 5 }, 6));
}

function testStringBounds() {
  check("maxLength rejects longer", !b.jsonSchema.isValid({ maxLength: 2 }, "abc"));
  check("maxLength accepts equal", b.jsonSchema.isValid({ maxLength: 3 }, "abc"));
  // A surrogate-pair emoji counts as one code point, not two UTF-16 units.
  check("maxLength counts astral code points once", b.jsonSchema.isValid({ maxLength: 1 }, String.fromCodePoint(0x1F600)));
}

function testRegexFallback() {
  // A pattern valid without the /u flag but invalid with it — the compiler
  // falls back to a non-unicode RegExp rather than dropping the constraint.
  check("pattern retries without /u flag", b.jsonSchema.isValid({ pattern: "a\\-z" }, "a-z") && !b.jsonSchema.isValid({ pattern: "a\\-z" }, "qqq"));

  // A pattern that compiles under NEITHER flag is refused, not skipped.
  //
  // Skipping it means a schema author's typo silently removes the constraint:
  // `pattern: "["` validated every string, and the schema still reported
  // valid, so the one keyword standing between an instance and acceptance was
  // gone with nothing said. The sibling case already refuses — a pattern whose
  // SHAPE is a ReDoS risk throws `json-schema/unsafe-pattern` from the same
  // function — so a pattern that is not a regex at all being waved through was
  // two opposite answers to one question.
  function compileThrew(schema) {
    try { b.jsonSchema.compile(schema); return null; }
    catch (e) { return e; }
  }
  var badPattern = compileThrew({ pattern: "[" });
  check("an uncompilable pattern is refused at compile time",
        badPattern !== null && badPattern.code === "json-schema/invalid-pattern",
        String(badPattern && badPattern.code));
  var badKey = compileThrew({ patternProperties: { "[": { type: "number" } } });
  check("an uncompilable patternProperties key is refused too",
        badKey !== null && badKey.code === "json-schema/invalid-pattern",
        String(badKey && badKey.code));
  var badNested = compileThrew({ properties: { a: { pattern: "(" } } });
  check("and one nested in a subschema is found by the same screen",
        badNested !== null && badNested.code === "json-schema/invalid-pattern",
        String(badNested && badNested.code));

  // The refusal names the pattern, so an operator can find it in a large schema.
  check("the refusal quotes the offending pattern",
        badPattern !== null && String(badPattern.message).indexOf("[") !== -1,
        String(badPattern && badPattern.message));

  // Every valid pattern still compiles and still constrains.
  check("a valid pattern is unaffected",
        b.jsonSchema.isValid({ pattern: "^a+$" }, "aaa") &&
        !b.jsonSchema.isValid({ pattern: "^a+$" }, "b"));

  // A `$ref` is a JSON pointer, so it names a location rather than a keyword,
  // and the location it names does not have to be one this implementation
  // recurses through. Screening only the keywords the validator walks left the
  // refusal reachable only through an instance: the schema compiled, and the
  // first string validated against it threw instead of returning a result.
  // Which instance arrives is the caller's, so the throw was request-dependent.
  var refUnknownKeyword = compileThrew({
    contentSchema: { pattern: "[" },
    $ref:          "#/contentSchema",
  });
  check("a pattern under a keyword the validator does not walk is still screened",
        refUnknownKeyword !== null &&
        refUnknownKeyword.code === "json-schema/invalid-pattern",
        String(refUnknownKeyword && refUnknownKeyword.code));

  // The same holds for a location this implementation has no name for at all.
  // A vendor extension is a legal place to park a subschema and point at it.
  var refVendorKey = compileThrew({
    "x-shared": { pattern: "(" },
    $ref:       "#/x-shared",
  });
  check("and one under a vendor extension the pointer reaches",
        refVendorKey !== null && refVendorKey.code === "json-schema/invalid-pattern",
        String(refVendorKey && refVendorKey.code));

  // A pointer target holding its own reference is followed too, so a chain
  // cannot hide the pattern one hop further along.
  var refChain = compileThrew({
    "x-a":  { $ref: "#/x-b" },
    "x-b":  { pattern: "[" },
    $ref:   "#/x-a",
  });
  check("a pattern one reference hop further along is reached",
        refChain !== null && refChain.code === "json-schema/invalid-pattern",
        String(refChain && refChain.code));

  // The control the widening could break: `const` and `enum` hold INSTANCE
  // data, not schema, so an object sitting in one may carry a `pattern`
  // property whose value is an ordinary string. Reading it as a regex would
  // refuse a schema that is entirely valid.
  check("a `pattern` inside const is instance data, not a regex to compile",
        compileThrew({ const: { pattern: "[" } }) === null);
  check("and one inside enum is left alone as well",
        compileThrew({ enum: [{ pattern: "(" }] }) === null);
  check("a schema whose pointer targets are sound still compiles",
        compileThrew({ "x-ok": { pattern: "^a+$" }, $ref: "#/x-ok" }) === null);

  // `$id` starts a new resource, and a fragment-only reference inside one is
  // resolved against that resource rather than against the document. Reading
  // every pointer from the document root gets this wrong in both directions:
  // it misses a pattern that belongs to the nested resource, and it reaches a
  // same-named location outside the resource that the reference never meant.
  var refInResource = compileThrew({
    $defs: {
      r: { $id: "urn:blamejs-test:res", "x-p": { pattern: "[" }, $ref: "#/x-p" },
    },
  });
  check("a pattern behind a fragment inside a nested $id resource is screened",
        refInResource !== null && refInResource.code === "json-schema/invalid-pattern",
        String(refInResource && refInResource.code));

  check("and the fragment does not reach a same-named location outside it",
        compileThrew({
          "x-p":  { pattern: "[" },
          $defs: {
            r: { $id: "urn:blamejs-test:res2", "x-p": { pattern: "^a+$" }, $ref: "#/x-p" },
          },
        }) === null);

  // A reference may name its resource by URI instead of by bare fragment, and
  // may name a document supplied through `opts.schemas`. Both reach the same
  // subschema the validator would evaluate, so both are screened. The screen
  // resolves through the registry the validator resolves through, rather than
  // reading pointers out of the document itself.
  var refByUri = compileThrew({
    $id:  "urn:blamejs-test:byuri",
    "x-p": { pattern: "[" },
    $ref: "urn:blamejs-test:byuri#/x-p",
  });
  check("a URI-qualified reference is screened like a bare fragment",
        refByUri !== null && refByUri.code === "json-schema/invalid-pattern",
        String(refByUri && refByUri.code));

  var refExternal = null;
  try {
    b.jsonSchema.compile(
      { $ref: "urn:blamejs-test:ext#/x-p" },
      { schemas: { "urn:blamejs-test:ext": { "x-p": { pattern: "(" } } } });
  } catch (e) { refExternal = e; }
  check("a reference into an external schema is screened too",
        refExternal !== null && refExternal.code === "json-schema/invalid-pattern",
        String(refExternal && refExternal.code));

  // One subschema object reused under two resources resolves its fragment
  // against whichever resource is applying it. Recording only that the object
  // was visited screens it once and skips the second resource, where the same
  // fragment names a different location.
  var shared = { $ref: "#/x-p" };
  var reused = compileThrew({
    $defs: {
      a: { $id: "urn:blamejs-test:sh-a", "x-p": { pattern: "^a+$" }, allOf: [shared] },
      b: { $id: "urn:blamejs-test:sh-b", "x-p": { pattern: "[" },    allOf: [shared] },
    },
  });
  check("a subschema reused under two resources is screened under each",
        reused !== null && reused.code === "json-schema/invalid-pattern",
        String(reused && reused.code));
}

function testArrayApplicatorEdges() {
  check("prefixItems mismatch fails", !b.jsonSchema.isValid({ prefixItems: [{ type: "string" }] }, [5]));
  check("minContains not met fails", !b.jsonSchema.isValid({ contains: { type: "number" }, minContains: 2 }, [1, "a"]));
  check("minContains met passes", b.jsonSchema.isValid({ contains: { type: "number" }, minContains: 2 }, [1, 2, "a"]));
  check("maxContains exceeded fails", !b.jsonSchema.isValid({ contains: { type: "number" }, maxContains: 1 }, [1, 2, 3]));
}

function testObjectApplicatorEdges() {
  check("maxProperties exceeded fails", !b.jsonSchema.isValid({ maxProperties: 1 }, { a: 1, b: 2 }));
  check("minProperties not met fails", !b.jsonSchema.isValid({ minProperties: 2 }, { a: 1 }));
  // additionalProperties skips keys owned by properties even when that
  // property's own schema failed — no double-count as an additional prop.
  var r1 = b.jsonSchema.validate({ properties: { a: { type: "string" } }, additionalProperties: false }, { a: 123 });
  check("addlProps ignores properties-owned key", !r1.valid && r1.errors.length === 1 && r1.errors[0].keyword === "type");
  // ...and keys matched by patternProperties, even when that pattern failed.
  var r2 = b.jsonSchema.validate({ patternProperties: { "^x": { type: "string" } }, additionalProperties: false }, { xa: 123 });
  check("addlProps ignores pattern-matched key", !r2.valid && r2.errors.length === 1 && r2.errors[0].keyword === "type");
  // An additionalProperties schema that passes marks the key evaluated.
  check("addlProps success accepts", b.jsonSchema.isValid({ additionalProperties: { type: "number" } }, { x: 5 }));
  check("addlProps failure rejects", !b.jsonSchema.isValid({ additionalProperties: { type: "number" } }, { x: "no" }));
  // A key matching NO patternProperties pattern falls through to
  // additionalProperties (here false → rejected).
  var r3 = b.jsonSchema.validate({ patternProperties: { "^x": { type: "number" } }, additionalProperties: false }, { y: 1 });
  check("addlProps applies to non-pattern-matched key", !r3.valid && r3.errors[0].keyword === "false");
}

function testUnevaluatedSuccess() {
  // An unevaluated property/item that VALIDATES against the unevaluated*
  // schema is accepted (and recorded as evaluated).
  var so = { properties: { a: true }, unevaluatedProperties: { type: "string" } };
  check("unevaluatedProperties accepts matching extra", b.jsonSchema.isValid(so, { a: 1, b: "ok" }));
  check("unevaluatedProperties rejects non-matching extra", !b.jsonSchema.isValid(so, { a: 1, b: 2 }));
  var sa = { prefixItems: [{ type: "number" }], unevaluatedItems: { type: "number" } };
  check("unevaluatedItems accepts matching tail", b.jsonSchema.isValid(sa, [1, 2]));
  check("unevaluatedItems rejects non-matching tail", !b.jsonSchema.isValid(sa, [1, "x"]));
}

function testConditionalElse() {
  var s = { if: { type: "string" }, else: { type: "number" } };
  check("if-fails-else-fails rejects", !b.jsonSchema.isValid(s, true));
  check("if-fails-else-passes accepts", b.jsonSchema.isValid(s, 5));
  check("if-passes accepts", b.jsonSchema.isValid(s, "hi"));
}

function testRefResolution() {
  // Empty $ref points at the current schema; a root that is only {$ref:""}
  // is an infinite self-reference caught fail-closed by the depth cap —
  // both with no base and with a resolved $id base.
  check("empty self-$ref caught by depth cap", code(function () { b.jsonSchema.validate({ $ref: "" }, 1); }) === "json-schema/ref-loop");
  check("empty $ref under a base still self-loops", code(function () { b.jsonSchema.validate({ $id: "https://ex/x", allOf: [{ $ref: "" }] }, 5); }) === "json-schema/ref-loop");
  // A $id that is a bare name carrying a fragment: relative fragment refs
  // resolve against the fragment-stripped base (an unusual, discouraged
  // shape — child refs do not cleanly resolve, reported fail-closed).
  var r125 = b.jsonSchema.validate({ $id: "mybase#sec", $defs: { foo: { type: "string" } }, $ref: "#/$defs/foo" }, "hi");
  check("bare-name $id with fragment reports unresolved child ref", !r125.valid && r125.errors[0].keyword === "$ref");
  // A boolean schema is registerable and referenceable by an external URI.
  check("boolean schema addressable by URI", b.jsonSchema.isValid({ $ref: "https://ex/bool" }, 42, { schemas: { "https://ex/bool": true } }) && !b.jsonSchema.isValid({ $ref: "https://ex/bool" }, 42, { schemas: { "https://ex/bool": false } }));
  // A $id that is a bare name (not a URL): a fragment $ref resolves by
  // fragment-aware concatenation against that base.
  var bare = { $id: "mybase", $defs: { foo: { type: "string" } }, $ref: "#/$defs/foo" };
  check("bare-name base fragment $ref resolves", b.jsonSchema.isValid(bare, "hi") && !b.jsonSchema.isValid(bare, 5));
  // A relative nested $id under a urn: base (URL resolution throws → falls
  // back to keeping the relative name).
  check("urn base + relative nested $id validates", b.jsonSchema.isValid({ $id: "urn:ex:root", $defs: { leaf: { $id: "leaf", type: "string" } }, $ref: "#/$defs/leaf" }, "hi"));
  // A document is addressable by its retrieval URI even when its own $id is
  // a different canonical URI.
  var ext = { "https://retrieval.example/x": { $id: "https://canonical.example/y", type: "integer" } };
  check("retrieval URI addressable", b.jsonSchema.isValid({ $ref: "https://retrieval.example/x" }, 3, { schemas: ext }) && !b.jsonSchema.isValid({ $ref: "https://retrieval.example/x" }, "no", { schemas: ext }));
  check("canonical $id addressable", b.jsonSchema.isValid({ $ref: "https://canonical.example/y" }, 3, { schemas: ext }));
  // A schema keyed by "base#" is reachable by a $ref written without the #.
  var hk = { "https://ex/x#": { type: "string" } };
  check("base#-keyed schema reachable without fragment", b.jsonSchema.isValid({ $ref: "https://ex/x" }, "hi", { schemas: hk }) && !b.jsonSchema.isValid({ $ref: "https://ex/x" }, 5, { schemas: hk }));
}

function testRefUnresolvable() {
  function err(schema, inst, opts) {
    var r = b.jsonSchema.validate(schema, inst, opts);
    return !r.valid && r.errors.length === 1 && r.errors[0].keyword === "$ref";
  }
  check("fragment-less unknown $ref reports unresolved", err({ $ref: "https://nowhere.example/x" }, 1));
  check("pointer past a primitive reports unresolved", err({ xdata: [10, 20, 30], $ref: "#/xdata/0/toodeep" }, "x"));
  check("pointer array-index OOB reports unresolved", err({ xdata: [10, 20, 30], $ref: "#/xdata/9" }, "x"));
  check("pointer missing object key reports unresolved", err({ xmap: { a: 1 }, $ref: "#/nope" }, "x"));
  check("unknown plain-name anchor reports unresolved", err({ $defs: { p: { $anchor: "pos" } }, $ref: "#nonexistent" }, 1));
}

function testRefIntoNonSchema() {
  // A JSON Pointer into non-schema data (arrays, maps, escaped tokens)
  // resolves the raw value; a non-object value imposes no constraint.
  check("$ref into a data array index imposes no constraint", b.jsonSchema.isValid({ xdata: [10, 20, 30], $ref: "#/xdata/1" }, "anything"));
  check("$ref into a data map is an empty schema", b.jsonSchema.isValid({ xmap: { a: 1 }, $ref: "#/xmap" }, "anything"));
  var esc = { xmap: { "a/b": { type: "string" } }, $ref: "#/xmap/a~1b" };
  check("$ref pointer with ~1 escape resolves", b.jsonSchema.isValid(esc, "hi") && !b.jsonSchema.isValid(esc, 5));
  // A pointed-to object carrying a $id exercises the base-resolution
  // fallback for a node the registry did not index as a schema.
  check("$ref into a data object carrying $id", b.jsonSchema.isValid({ xmap: { $id: "http://x/y", a: 1 }, $ref: "#/xmap" }, "anything"));
}

function testWalkNonSchemaValues() {
  // A schema keyword whose value is not a schema (a bare number) imposes no
  // constraint rather than crashing the walker/validator.
  check("items:<number> imposes no constraint", b.jsonSchema.isValid({ items: 5 }, [1, 2, 3]));
  // not:<non-schema> — the non-schema is treated as always-pass, so 'not'
  // always fails.
  check("not:<number> always fails (non-schema is always-pass)", !b.jsonSchema.isValid({ not: 5 }, "x"));
  // A $id carrying a fragment still validates.
  check("$id with fragment validates", b.jsonSchema.isValid({ $id: "https://ex.example/a#sec", type: "string" }, "hi"));
}

function testDynamicRefEdges() {
  // Unresolvable $dynamicRef reports a located error (fail-closed).
  var r = b.jsonSchema.validate({ $dynamicRef: "#nope" }, 1);
  check("unresolvable $dynamicRef reports error", !r.valid && r.errors[0].keyword === "$dynamicRef");
  // $dynamicRef to a plain $anchor (no $dynamicAnchor) behaves like $ref,
  // resolving with an empty base.
  var s = { $defs: { x: { $anchor: "a", type: "string" } }, properties: { p: { $dynamicRef: "#a" } } };
  check("$dynamicRef to plain $anchor validates", b.jsonSchema.isValid(s, { p: "hi" }) && !b.jsonSchema.isValid(s, { p: 5 }));
  // A resolved $dynamicRef target that rejects the instance propagates fail.
  var tree = { $id: "https://ex/tree", $dynamicAnchor: "node", type: "object", properties: { children: { type: "array", items: { $dynamicRef: "#node" } } } };
  check("$dynamicRef recursion rejects bad child", !b.jsonSchema.isValid(tree, { children: ["notobject"] }));
}

function testMaxErrorsOpt() {
  // A valid maxErrors caps error collection; the option is honored.
  var v = b.jsonSchema.compile({ type: "object", properties: {}, additionalProperties: false }, { maxErrors: 2 });
  check("maxErrors caps collected errors", v.validate({ a: 1, b: 2, c: 3, d: 4 }).errors.length === 2);
  // An out-of-range maxErrors falls back to the default (does not throw).
  check("invalid maxErrors falls back to default", b.jsonSchema.validate({ type: "string" }, "x", { maxErrors: -1 }).valid === true);
}

function testFormatAssertions() {
  var af = { assertFormat: true };
  // format only asserts on strings — a non-string instance passes.
  check("format assertion skips non-string", b.jsonSchema.isValid({ format: "email" }, 123, af));
  check("uri rejects malformed percent-escape", !b.jsonSchema.isValid({ format: "uri" }, "http://x/%zz", af));
  check("uri rejects scheme-valid-but-unparseable", !b.jsonSchema.isValid({ format: "uri" }, "http://[", af));
  check("uuid accepts canonical", b.jsonSchema.isValid({ format: "uuid" }, "12345678-1234-1234-1234-123456789abc", af));
  check("uuid rejects non-uuid", !b.jsonSchema.isValid({ format: "uuid" }, "not-a-uuid", af));
  check("ipv4 accepts dotted-quad", b.jsonSchema.isValid({ format: "ipv4" }, "1.2.3.4", af));
  check("ipv4 rejects out-of-range octet", !b.jsonSchema.isValid({ format: "ipv4" }, "999.1.1.1", af));
  check("regex accepts valid pattern", b.jsonSchema.isValid({ format: "regex" }, "[a-z]+", af));
  check("regex rejects invalid pattern", !b.jsonSchema.isValid({ format: "regex" }, "[", af));
  check("unknown format is annotation-valid", b.jsonSchema.isValid({ format: "totally-unknown" }, "x", af));
}

// A `pattern` keyword is compiled and then run against the instance, so the
// schema author picks how much CPU each validation costs. `(a+)+$` against a
// run of `a` that ends in anything else measured 1.5 seconds at 28 characters,
// doubling with every two more.
//
// The marker on the compile site used to read "the JSON Schema pattern is part
// of the (operator-trusted) schema, not instance data". The framework does not
// actually hold that assumption elsewhere: b.mcp screens the pattern in a tool
// schema for exactly this shape before matching it against request input. A
// schema arrives from a registry, a tool manifest, an upload or a config file
// as readily as from the operator's own source.
//
// Driven with a subject that FAILS: one that matches returns on the first path
// through and hides the blow-up entirely.
function testPatternIsScreenedForRedos() {
  // Control first — the `pattern` keyword has to be deciding something, or a
  // guard that refused every schema would pass this test.
  var plain = { type: "string", pattern: "^abc$" };
  check("jsonSchema: control — pattern accepts its match",
        b.jsonSchema.isValid(plain, "abc") === true);
  check("jsonSchema: control — pattern rejects a non-match",
        b.jsonSchema.isValid(plain, "zzz") === false);

  var hostile = { type: "string", pattern: "(a+)+$" };
  var subject = "a".repeat(28) + "!";
  var refused = null;
  var started = process.hrtime.bigint();
  try { b.jsonSchema.isValid(hostile, subject); }
  catch (e) { refused = e; }
  var ms = Number(process.hrtime.bigint() - started) / 1e6;

  check("jsonSchema: a catastrophic pattern is refused rather than run" +
        (refused ? "" : " (ran for " + ms.toFixed(0) + "ms)"),
        refused !== null, refused ? String(refused.code) : ms.toFixed(0) + "ms");

  // compile() is the other door into the same cache and must refuse there too,
  // where the author is still looking, rather than on the first instance.
  var compileRefused = null;
  try { b.jsonSchema.compile({ type: "string", pattern: "(b+)+$" }); }
  catch (e2) { compileRefused = e2; }
  check("jsonSchema: compile() refuses it as well", compileRefused !== null);

  // A schema also carries DATA. `const`, `enum`, `default` and `examples` hold
  // instance values, so a `pattern` key inside one of them is a data key that
  // happens to be spelled like a keyword — refusing the schema for the shape of
  // its own example data would break a legal schema for no gain.
  var dataNotSchema = {
    type: "object",
    properties: {
      cfg: { const: { pattern: "(a+)+$" } },
      alt: { enum: [{ patternProperties: { "(b+)+$": true } }] },
      dflt: { type: "object", default: { pattern: "(c+)+$" } },
    },
  };
  var falseRefusal = null;
  try { b.jsonSchema.compile(dataNotSchema); }
  catch (e3) { falseRefusal = e3; }
  check("jsonSchema: a `pattern` inside const / enum / default is data, not a keyword" +
        (falseRefusal ? " (refused: " + falseRefusal.code + ")" : ""),
        falseRefusal === null);

  // And a pattern in a real subschema position is still reached, or the
  // narrowing above would have discharged the finding by looking away.
  var nested = { type: "object", properties: { inner: { type: "string", pattern: "(d+)+$" } } };
  var nestedRefused = null;
  try { b.jsonSchema.compile(nested); }
  catch (e4) { nestedRefused = e4; }
  check("jsonSchema: a pattern nested under `properties` is still screened",
        nestedRefused !== null);
}

// The screen exists so a pattern cannot make the validator hang, and SECURITY.md
// promises a screen "costs the length of the input, never a function of its
// shape". The walk that keeps that promise was itself a function of shape: it
// was bounded only by depth and kept no record of the objects it had visited, so
// a graph reaching one object through a branching position was walked once per
// PATH rather than once per object.
//
// The reproducer is a SHARED, acyclic graph — every level's `anyOf` holds two
// references to the SAME next-level object, so N levels are N+1 objects. A walk
// that tracks identity is O(N); one bounded only by depth performs 2^N visits.
// Measured before the fix: 21 objects took 2,659ms, doubling per added level,
// and the depth cap allows 256.
//
// A depth bound cannot substitute for identity tracking — it limits how far one
// path runs and says nothing about how many paths there are.
function testSharedSchemaGraphIsWalkedOncePerObject() {
  function buildShared(depth) {
    var node = { type: "string", pattern: "^a$" };
    for (var i = 0; i < depth; i += 1) {
      var next = node;
      node = { anyOf: [next, next] };            // two references to ONE object
    }
    return node;
  }

  function ms(depth) {
    var schema = buildShared(depth);
    var t0 = process.hrtime.bigint();
    try { b.jsonSchema.compile(schema); } catch (_e) { /* a refusal is fine; a hang is not */ }
    return Number(process.hrtime.bigint() - t0) / 1e6;
  }

  // Anchored to a shallow reading rather than a wall-clock budget: 24 levels is
  // 25 objects, and identity tracking keeps that within a small factor of 12.
  // The pre-fix walk is 2^12 times the work of the shallow one, so the two are
  // separated by an enormous margin and the threshold does not have to be tight.
  //
  // Re-measured before it fails anything. A single reading on each side is what
  // a contended runner moves: this failed a 64-way container run at x52 against
  // a x50 ceiling, four percent over, while the shape itself is nowhere near
  // exponential — measured best-of-5, depth 30 costs 19x depth 12, where the
  // pre-fix walk would have cost 2^18 times as much.
  var deep = helpers.bestMs(function () { ms(24); }, 3);
  var walkedPerPath = helpers.looksSuperlinear(ms, {
    small: 12, large: 24, threshold: 50, floorMs: 2,
  });
  check("jsonSchema: a shared subschema graph is walked once per object, not " +
        "once per path (" + deep.toFixed(1) + "ms at 25 objects)",
        !walkedPerPath, deep.toFixed(1) + "ms re-measured as walked per path");

  // A cyclic schema did not return at all before the fix.
  var cyclic = { type: "object" };
  cyclic.anyOf = [cyclic, cyclic];
  var cyclicMs = (function () {
    var t0 = process.hrtime.bigint();
    try { b.jsonSchema.compile(cyclic); } catch (_e) { /* refusal is fine */ }
    return Number(process.hrtime.bigint() - t0) / 1e6;
  }());
  check("jsonSchema: a cyclic schema terminates (" + cyclicMs.toFixed(1) + "ms)",
        cyclicMs < 1000, cyclicMs.toFixed(1) + "ms");

  // A cycle with ONE reference per level does not branch, so it never reaches a
  // ceiling counted in nodes — it just recurses until the JavaScript stack is
  // gone. That surfaces as a RangeError from the engine rather than as the
  // refusal this validator documents, which is the difference between a schema
  // the caller is told to fix and a crash they have to guess at. The branching
  // cycle above cannot catch it: it reaches the node ceiling almost at once.
  var linearCycle = {};
  linearCycle.anyOf = [linearCycle];
  var linearErr = null;
  try { b.jsonSchema.compile(linearCycle); } catch (e) { linearErr = e; }
  check("jsonSchema: a non-branching cyclic schema is refused with a typed " +
        "error rather than a stack overflow",
        linearErr !== null && linearErr instanceof Error &&
        !(linearErr instanceof RangeError) && typeof linearErr.code === "string",
        String(linearErr && (linearErr.code || linearErr.name)));

  // Deep is not the same as cyclic, and refusing the first to catch the second
  // would break schemas that compile today. This one nests well past the
  // reference-depth ceiling and has no cycle and no $ref, so it must still
  // compile — a cycle check that is really a depth cap fails here.
  var deepAcyclic = { type: "string" };
  for (var d2 = 0; d2 < 400; d2 += 1) {
    deepAcyclic = { type: "object", properties: { nested: deepAcyclic } };
  }
  var deepErr = null;
  try { b.jsonSchema.compile(deepAcyclic); } catch (e5) { deepErr = e5; }
  check("jsonSchema: a deeply nested ACYCLIC schema still compiles (400 levels, " +
        "no $ref)", deepErr === null, String(deepErr && (deepErr.code || deepErr.name)));

  // Visiting each object once is only safe if the first visit was COMPLETE. A
  // depth ceiling on the screen makes some visits partial: the node itself is
  // examined and its descendants are skipped. Marking such a node as done means
  // a later, shallower path — where those descendants would have been reachable
  // — skips it, and a catastrophic pattern below it is never screened. The
  // shared node is what carries the bypass from the deep path to the shallow
  // one, so this cannot be caught without sharing.
  //
  // The wrap count is swept rather than guessed, because the bypass only opens
  // when the first visit lands exactly at the ceiling.
  var missed = [];
  [250, 254, 255, 256, 257, 260].forEach(function (wraps) {
    var bad = { type: "string", pattern: "(a+)+$" };
    var shared = { type: "object", properties: { deep: bad } };
    var chain = shared;
    for (var w = 0; w < wraps; w += 1) {
      chain = { type: "object", properties: { n: chain } };
    }
    var refusedHere = null;
    try { b.jsonSchema.compile({ allOf: [chain, shared] }); }
    catch (e6) { refusedHere = e6; }
    if (refusedHere === null) missed.push(wraps);
  });
  check("jsonSchema: a catastrophic pattern under a shared node is screened " +
        "however deep the first path to that node was" +
        (missed.length ? " (missed at wraps " + missed.join(", ") + ")" : ""),
        missed.length === 0);

  // Nesting far past anything anyone authors must be REFUSED, and refused with
  // this validator's own error rather than the engine's. Recursion that simply
  // runs out of stack reports `RangeError: Maximum call stack size exceeded`,
  // which tells the caller nothing about their schema and is not catchable as a
  // JsonSchemaError.
  //
  // The cap has to THROW rather than stop walking. Silently returning at the
  // ceiling is what opened the screening bypass above: a node whose descendants
  // were skipped looks identical to one that was fully examined.
  var tooDeep = { type: "string" };
  for (var d3 = 0; d3 < 5000; d3 += 1) {
    tooDeep = { type: "object", properties: { n: tooDeep } };
  }
  var tooDeepErr = null;
  try { b.jsonSchema.compile(tooDeep); } catch (e7) { tooDeepErr = e7; }
  check("jsonSchema: nesting past the ceiling is refused with a typed error, " +
        "not a stack overflow",
        tooDeepErr !== null && !(tooDeepErr instanceof RangeError) &&
        typeof tooDeepErr.code === "string",
        String(tooDeepErr && (tooDeepErr.code || tooDeepErr.name)));

  // The legacy tuple form of `items` is an ARRAY of subschemas. The index
  // treated `items` as a single schema, so an array-valued one fell out at the
  // object test and was never walked — its subschemas were unregistered and
  // uncounted, on a branch the pattern screen does walk.
  //
  // This asserts the POINTER resolves, not that tuple items are validated:
  // `_validate` implements the 2020-12 single-schema `items` and not the
  // draft-07 tuple form, so the `$ref` is used from `properties`, which is a
  // position the validator does evaluate.
  var tupleRef = b.jsonSchema.compile({
    type: "object",
    properties: { a: { $ref: "#/$defs/tuple/items/0" } },
    $defs: { tuple: { items: [{ type: "string" }] } },
  });
  check("jsonSchema: a $ref naming a subschema inside a legacy tuple `items` " +
        "resolves",
        tupleRef.isValid({ a: "x" }) === true &&
        tupleRef.isValid({ a: 5 }) === false);

  // And a tuple nested deeply is bounded by the same ceiling rather than
  // running off the stack through a branch the index does not walk.
  var deepTuple = { type: "string" };
  for (var d4 = 0; d4 < 5000; d4 += 1) {
    deepTuple = { type: "array", items: [deepTuple] };
  }
  var deepTupleErr = null;
  try { b.jsonSchema.compile(deepTuple); } catch (e8) { deepTupleErr = e8; }
  check("jsonSchema: deep tuple-style `items` is refused with a typed error too",
        deepTupleErr !== null && !(deepTupleErr instanceof RangeError) &&
        typeof deepTupleErr.code === "string",
        String(deepTupleErr && (deepTupleErr.code || deepTupleErr.name)));

  // The screen must still SCREEN. Identity tracking that skipped real work would
  // pass every timing assertion above.
  var sharedBad = { type: "string", pattern: "(a+)+$" };
  var reachedThroughSharing = { anyOf: [{ anyOf: [sharedBad, sharedBad] }, sharedBad] };
  var refused = null;
  try { b.jsonSchema.compile(reachedThroughSharing); } catch (e) { refused = e; }
  check("jsonSchema: a catastrophic pattern reached only through a shared node " +
        "is still refused", refused !== null, String(refused && refused.code));
}

// Validation walked every path through the schema and the instance. A schema of
// linear size whose definitions each reach the next twice, or an ordinary
// recursive schema whose alternatives descend into the same child, costs
// branches^depth for one validate() call. Each shape below is measured for
// growth first, and its deep verdict is only checked when growth is flat, so a
// regression fails here instead of hanging the run.
function testValidationCostFollowsInputSize() {
  function ref(i) { return { $ref: "#/$defs/d" + i }; }
  function defsDiamond(n, level, leaf) {
    var defs = {};
    for (var i = 0; i < n; i += 1) defs["d" + i] = level(i);
    defs["d" + n] = leaf;
    return { $defs: defs, $ref: "#/$defs/d0" };
  }
  var diamonds = [
    { label: "allOf", build: function (n) { return defsDiamond(n, function (i) { return { allOf: [ref(i + 1), ref(i + 1)] }; }, { type: "string" }); }, instance: "aaa", valid: true },
    { label: "anyOf with a failing leaf", build: function (n) { return defsDiamond(n, function (i) { return { anyOf: [ref(i + 1), ref(i + 1)] }; }, { type: "number" }); }, instance: "aaa", valid: false },
    { label: "oneOf", build: function (n) { return defsDiamond(n, function (i) { return { oneOf: [ref(i + 1), ref(i + 1)] }; }, { type: "string" }); }, instance: "aaa", valid: false },
    { label: "if/else", build: function (n) { return defsDiamond(n, function (i) { return { if: ref(i + 1), else: ref(i + 1) }; }, { type: "number" }); }, instance: "aaa", valid: false },
    { label: "not/not plus allOf", build: function (n) { return defsDiamond(n, function (i) { return { not: { not: ref(i + 1) }, allOf: [ref(i + 1)] }; }, { type: "string" }); }, instance: "aaa", valid: true },
    { label: "$ref beside allOf", build: function (n) { return defsDiamond(n, function (i) { return { $ref: "#/$defs/d" + (i + 1), allOf: [ref(i + 1)] }; }, { type: "string" }); }, instance: "aaa", valid: true },
    { label: "dependentSchemas", build: function (n) { return defsDiamond(n, function (i) { return { dependentSchemas: { a: ref(i + 1), b: ref(i + 1) } }; }, { type: "object" }); }, instance: { a: 1, b: 2 }, valid: true },
    { label: "unevaluatedProperties under allOf", build: function (n) { return defsDiamond(n, function (i) { return { allOf: [ref(i + 1), ref(i + 1)], unevaluatedProperties: false }; }, { properties: { a: true, b: true } }); }, instance: { a: 1, b: 2 }, valid: true },
    { label: "$dynamicRef", build: function (n) {
      var defs = {};
      for (var i = 0; i < n; i += 1) {
        defs["d" + i] = { $dynamicAnchor: "a" + i, allOf: [{ $dynamicRef: "#a" + (i + 1) }, { $dynamicRef: "#a" + (i + 1) }] };
      }
      defs["d" + n] = { $dynamicAnchor: "a" + n, type: "string" };
      return { $defs: defs, $dynamicRef: "#a0" };
    }, instance: "aaa", valid: true },
  ];
  var grew = [];
  diamonds.forEach(function (shape) {
    if (helpers.looksSuperlinear(function (n) { b.jsonSchema.validate(shape.build(n), shape.instance); },
        { small: 8, large: 16, threshold: 8, floorMs: 5 })) grew.push(shape.label);
  });
  check("jsonSchema: a schema that reaches one definition twice per level costs its size" +
        (grew.length ? " (grew: " + grew.join("; ") + ")" : ""), grew.length === 0);
  if (grew.length === 0) {
    var wrong = [];
    diamonds.forEach(function (shape) {
      var r = b.jsonSchema.validate(shape.build(60), shape.instance);
      if (r.valid !== shape.valid) wrong.push(shape.label + " valid=" + r.valid);
    });
    check("jsonSchema: 60-level diamonds return the verdict the shallow ones do" +
          (wrong.length ? " (" + wrong.join("; ") + ")" : ""), wrong.length === 0);
  }

  var expr = b.jsonSchema.compile({
    $defs: {
      Expr: { oneOf: [{ $ref: "#/$defs/Add" }, { $ref: "#/$defs/Sub" }, { $ref: "#/$defs/Mul" }, { $ref: "#/$defs/Num" }] },
      Add: { type: "object", required: ["op", "left", "right"], additionalProperties: false,
        properties: { op: { const: "+" }, left: { $ref: "#/$defs/Expr" }, right: { $ref: "#/$defs/Expr" } } },
      Sub: { type: "object", required: ["op", "left", "right"], additionalProperties: false,
        properties: { op: { const: "-" }, left: { $ref: "#/$defs/Expr" }, right: { $ref: "#/$defs/Expr" } } },
      Mul: { type: "object", required: ["op", "left", "right"], additionalProperties: false,
        properties: { op: { const: "*" }, left: { $ref: "#/$defs/Expr" }, right: { $ref: "#/$defs/Expr" } } },
      Num: { type: "number" },
    },
    $ref: "#/$defs/Expr",
  });
  var folder = b.jsonSchema.compile({
    $defs: {
      Node: { anyOf: [{ $ref: "#/$defs/Folder" }, { $ref: "#/$defs/Link" }] },
      Folder: { type: "object", properties: { kind: { const: "folder" }, child: { $ref: "#/$defs/Node" } } },
      Link: { type: "object", properties: { kind: { const: "link" }, child: { $ref: "#/$defs/Node" } } },
    },
    $ref: "#/$defs/Node",
  });
  function exprInstance(d, leaf) { var x = leaf; for (var i = 0; i < d; i += 1) x = { op: "+", left: x, right: 1 }; return x; }
  function folderInstance(d, leafKind) { var x = { kind: leafKind }; for (var i = 0; i < d; i += 1) x = { kind: "folder", child: x }; return x; }
  var instanceGrew = [];
  if (helpers.looksSuperlinear(function (d) { expr.validate(b.safeJson.parse(JSON.stringify(exprInstance(d, "x")))); },
      { small: 5, large: 10, threshold: 8, floorMs: 5 })) instanceGrew.push("expression oneOf, invalid leaf");
  if (helpers.looksSuperlinear(function (d) { folder.validate(folderInstance(d, "folder")); },
      { small: 8, large: 16, threshold: 8, floorMs: 5 })) instanceGrew.push("folder/link anyOf");
  check("jsonSchema: an ordinary recursive schema costs the depth of the instance, not branches^depth" +
        (instanceGrew.length ? " (grew: " + instanceGrew.join("; ") + ")" : ""), instanceGrew.length === 0);
  if (instanceGrew.length === 0) {
    check("jsonSchema: a 40-level valid expression validates", expr.validate(exprInstance(40, 1)).valid === true);
    var badExpr = expr.validate(exprInstance(40, "x"));
    check("jsonSchema: a 40-level expression with a bad leaf is invalid and reports errors",
          badExpr.valid === false && badExpr.errors.length > 0 && badExpr.errors.length <= 100);
    check("jsonSchema: a 40-level folder chain validates", folder.validate(folderInstance(40, "folder")).valid === true);
  }

  // An instance built in code can reuse one array at every level, which no
  // reference count on the schema can see. The ceiling refuses it with this
  // validator's error instead of walking 2^depth paths.
  var list = b.jsonSchema.compile({ type: "array", items: { $ref: "#" } });
  function sharedArrays(d) { var x = []; for (var i = 0; i < d; i += 1) x = [x, x]; return x; }
  var refusal = null;
  var t0 = process.hrtime.bigint();
  try { list.validate(sharedArrays(24)); } catch (e) { refusal = e; }
  var refusalMs = Number(process.hrtime.bigint() - t0) / 1e6;
  check("jsonSchema: an instance that reuses one array at every level is refused with json-schema/evaluation-limit (" +
        refusalMs.toFixed(0) + "ms)", refusal !== null && refusal.code === "json-schema/evaluation-limit",
        String(refusal && (refusal.code || refusal.message)));
  var deepList = [];
  for (var dl = 0; dl < 60; dl += 1) deepList = [deepList, [], [[]]];
  var deepListErr = null;
  var deepListValid = false;
  try { deepListValid = list.validate(deepList).valid === true; } catch (e) { deepListErr = e; }
  check("jsonSchema: an ordinary 60-level array is not refused by the ceiling",
        deepListValid && deepListErr === null, String(deepListErr && (deepListErr.code || deepListErr.message)));
  var wide = [];
  for (var wi = 0; wi < 50000; wi += 1) wide.push([[], []]);
  var wideErr = null;
  var wideValid = false;
  try { wideValid = list.validate(wide).valid === true; } catch (e) { wideErr = e; }
  check("jsonSchema: a valid 50000-element array of arrays is not refused by the ceiling",
        wideValid && wideErr === null, String(wideErr && (wideErr.code || wideErr.message)));

  var uniq = b.jsonSchema.compile({ type: "array", uniqueItems: true });
  function numbers(n) { var a = []; for (var i = 0; i < n; i += 1) a.push(i); return a; }
  function objects(n) { var a = []; for (var i = 0; i < n; i += 1) a.push({ k: i, tag: "t" }); return a; }
  var uniqGrew = [];
  var numberInputs = { 16000: numbers(16000), 64000: numbers(64000) };
  var objectInputs = { 4000: objects(4000), 16000: objects(16000) };
  if (helpers.looksSuperlinear(function (n) { uniq.validate(numberInputs[n]); },
      { small: 16000, large: 64000, threshold: 8, floorMs: 5 })) uniqGrew.push("numbers");
  if (helpers.looksSuperlinear(function (n) { uniq.validate(objectInputs[n]); },
      { small: 4000, large: 16000, threshold: 8, floorMs: 5 })) uniqGrew.push("objects");
  check("jsonSchema: uniqueItems costs the length of the array, not its square" +
        (uniqGrew.length ? " (grew: " + uniqGrew.join("; ") + ")" : ""), uniqGrew.length === 0);
}

// uniqueItems and enum/const answer the same question, "are these two values
// equal?", and they must give the same answer for every pair, in both orders.
function testUniqueItemsAgreesWithEnumEquality() {
  var shared = { s: 1 };
  var hidden = Object.defineProperty({ y: 1 }, "x", { value: 1, enumerable: false });
  var fn = function () { return 1; };
  var values = [
    0, -0, 1, 1.5, NaN, Infinity, -Infinity, "", "1", "a", true, false, null, undefined,
    [], [1], [1, 2], [2, 1], [[1]], [undefined], [null],
    {}, { a: 1 }, { a: 1, b: 2 }, { b: 2, a: 1 }, { a: { b: [1, { c: 2 }] } }, { a: undefined },
    shared, { s: 1 }, [shared, shared], [{ s: 1 }, { s: 1 }],
    { x: 1 }, hidden, fn, [fn], { f: fn },
  ];
  var uniq = b.jsonSchema.compile({ uniqueItems: true });
  var disagreements = [];
  for (var i = 0; i < values.length; i += 1) {
    for (var j = 0; j < values.length; j += 1) {
      var ab = b.jsonSchema.compile({ enum: [values[i]] }).isValid(values[j]);
      var ba = b.jsonSchema.compile({ enum: [values[j]] }).isValid(values[i]);
      var duplicate = uniq.isValid([values[i], values[j]]) === false;
      if (ab !== ba || ab !== duplicate) {
        disagreements.push(i + "," + j + " enum=" + ab + "/" + ba + " duplicate=" + duplicate);
      }
    }
  }
  check("jsonSchema: enum equality is symmetric and uniqueItems agrees with it for every pair" +
        (disagreements.length ? " (" + disagreements.slice(0, 6).join("; ") + ")" : ""),
        disagreements.length === 0);

  var arr = [{ x: 1 }, { y: 2 }, { y: 2 }, { x: 1 }];
  var r = b.jsonSchema.validate({ uniqueItems: true }, arr);
  check("jsonSchema: uniqueItems reports the first duplicate pair by lowest first index (0, 3)",
        r.valid === false && /indices 0, 3/.test(r.errors[0].message), r.errors[0] && r.errors[0].message);
}

// A name from the instance or the schema is data, whatever Object.prototype
// holds under the same name.
function testNamesSharedWithObjectPrototype() {
  var names = ["constructor", "toString", "valueOf", "hasOwnProperty", "isPrototypeOf", "toLocaleString", "__proto__"];
  function one(name) { return JSON.parse("{" + JSON.stringify(name) + ":5}"); }
  function list(accepts) { return names.filter(function (name) { return accepts(one(name), name); }).join(); }

  var closed = b.jsonSchema.compile({ properties: { q: { type: "string" } }, additionalProperties: false });
  check("additionalProperties: false refuses a name Object.prototype holds",
    list(function (v) { return closed.isValid(v); }) === "", list(function (v) { return closed.isValid(v); }));
  var typed = b.jsonSchema.compile({ additionalProperties: { type: "string" } });
  check("an additionalProperties schema applies to a name Object.prototype holds",
    list(function (v) { return typed.isValid(v); }) === "");
  var unevaluated = b.jsonSchema.compile({ allOf: [{ properties: { q: true } }], unevaluatedProperties: false });
  check("unevaluatedProperties: false refuses a name Object.prototype holds",
    list(function (v) { return unevaluated.isValid(v); }) === "");
  check("a declared property may carry a name Object.prototype holds",
    list(function (v, name) {
      var declared = JSON.parse("{" + JSON.stringify(name) + ":true}");
      return b.jsonSchema.isValid({ allOf: [{ properties: declared }], unevaluatedProperties: false }, v);
    }) === names.join());

  check("a $dynamicAnchor may carry a name Object.prototype holds", names.slice(0, 6).every(function (name) {
    return code(function () {
      b.jsonSchema.compile({ $defs: { a: { $dynamicAnchor: name, type: "string" } }, $dynamicRef: "#" + name }).validate("x");
    }) === "NO-THROW";
  }));
  check("a $ref to a name no schema declares does not resolve", names.every(function (name) {
    return !b.jsonSchema.isValid({ $ref: name }, 1) && !b.jsonSchema.isValid({ $ref: name + "#/a" }, 1);
  }));
  check("an $id may carry a name Object.prototype holds", names.every(function (name) {
    var v = b.jsonSchema.compile({ $defs: { a: { $id: name, type: "string" } }, $ref: name });
    return v.isValid("x") && !v.isValid(1);
  }));
}

function testAdditionalPropertiesSeesOnlyItsOwnSchema() {
  var s = {
    $defs: { named: { properties: { name: { type: "string" } } } },
    $ref: "#/$defs/named", properties: { age: { type: "number" } }, additionalProperties: false,
  };
  check("additionalProperties: false refuses a property only a $ref declares", !b.jsonSchema.isValid(s, { name: "a" }));
  check("additionalProperties: false accepts its own properties", b.jsonSchema.isValid(s, { age: 1 }));
  check("a patternProperties match is not additional",
    b.jsonSchema.isValid({ patternProperties: { "^x-": true }, additionalProperties: false }, { "x-a": 1 }));
}

function testMultipleOfIsExact() {
  function multiple(of, value) { return b.jsonSchema.isValid({ multipleOf: of }, value); }
  var refused = [[1, 1.5], [1, 10000000000.5], [7, 7000000000001], [7, 8], [0.01, 10000000000.005], [0.01, 19.995],
    [3, 9007199254740991], [0.5, 1000000000000.25], [1e-7, 1.00000005], [2, 7e-7], [0.123456789, 1e308], [5, -7]];
  var accepted = [[1, 10000000000], [7, 7000000000000], [0.01, 19.99], [0.1, 0.3], [0.01, 4.35], [0.01, 1000000000000.55],
    [0.0001, 0.0075], [1e-7, 3e-7], [2.5, 1e21], [0.5, 1e308], [0.01, 0], [5, -10], [0.01, -19.99]];
  function wrong(rows, expected) {
    return rows.filter(function (row) { return multiple(row[0], row[1]) !== expected; }).map(String).join(" ");
  }
  check("multipleOf refuses a value that is not a multiple, at any size", wrong(refused, false) === "", wrong(refused, false));
  check("multipleOf accepts a decimal multiple", wrong(accepted, true) === "", wrong(accepted, true));
  check("multipleOf refuses a value that is not finite", !multiple(1, Infinity) && !multiple(1, NaN));
  check("a multipleOf of zero is satisfied by nothing", !multiple(0, 0) && !multiple(0, 5));
}

// RFC 6901 section 6: a URI fragment is percent-decoded first and read as a
// JSON Pointer afterwards.
function testEncodedPointerFragments() {
  var defs = { "a/b": { type: "string" }, "p%q": { type: "string" }, "p%25q": { type: "number" }, "é": { type: "string" },
    nested: { inner: { type: "string" } }, named: { $anchor: "named", type: "string" } };
  ["#/$defs/a~1b", "#%2F$defs%2Fa~1b", "#%2f%24defs/a%7E1b", "#/$defs/p%25q", "#/$defs/%C3%A9", "#/$defs/nested%2Finner",
    "#n%61med"].forEach(function (ref) {
    ["", "https://example.com/s"].forEach(function (id) {
      var schema = Object.assign(id === "" ? {} : { $id: id }, { $defs: defs, $ref: ref });
      var compiled = b.jsonSchema.compile(schema);
      check("encoded fragment: " + ref + (id && " under an $id") + " reaches its string schema",
        compiled.validate("x").valid === true && compiled.validate(5).valid === false,
        JSON.stringify(compiled.validate("x")));
    });
  });
  ["#%2F$defs%2Fabsent", "#/$defs/%zz", "#%"].forEach(function (ref) {
    var threw = null;
    var result = null;
    try { result = b.jsonSchema.compile({ $defs: defs, $ref: ref }).validate("x"); } catch (e) { threw = e; }
    check("encoded fragment: " + ref + " is an unresolved reference, not a decoding exception",
      threw ? /^json-schema\//.test(threw.code) : result.valid === false, String(threw || JSON.stringify(result)));
  });
}

// An extending schema overrides the anchor of the tree it refers to, however
// the reference spells the name.
function testEncodedDynamicAnchor() {
  ["#node", "#%6Eode", "#n%6fde", "tree#%6Eode"].forEach(function (ref) {
    var strict = {
      $id: "https://example.com/strict", $dynamicAnchor: "node", $ref: "tree", unevaluatedProperties: false,
      $defs: { tree: {
        $id: "https://example.com/tree", $dynamicAnchor: "node", type: "object",
        properties: { data: true, children: { type: "array", items: { $dynamicRef: ref } } },
      } },
    };
    check("$dynamicRef " + ref + ": a valid tree is accepted",
      b.jsonSchema.isValid(strict, { children: [{ data: 1, children: [] }] }));
    check("$dynamicRef " + ref + ": the override applies to a child",
      !b.jsonSchema.isValid(strict, { children: [{ daat: 1 }] }));
  });
  check("$dynamicRef: a fragment is decoded once",
    !b.jsonSchema.validate({ $defs: { a: { $dynamicAnchor: "node" } }, $dynamicRef: "#%256Eode" }, 1).valid);
  check("$dynamicRef: a malformed escape is an unresolved reference",
    !b.jsonSchema.validate({ $dynamicAnchor: "node", properties: { p: { $dynamicRef: "#%zz" } } }, { p: 1 }).valid);
}

async function run() {
  testEncodedDynamicAnchor();
  testEncodedPointerFragments();
  testNamesSharedWithObjectPrototype();
  testAdditionalPropertiesSeesOnlyItsOwnSchema();
  testMultipleOfIsExact();
  testValidationCostFollowsInputSize();
  testUniqueItemsAgreesWithEnumEquality();
  testPatternIsScreenedForRedos();
  testSharedSchemaGraphIsWalkedOncePerObject();
  testSurface();
  testAssertions();
  testArrays();
  testObjects();
  testApplicators();
  testUnevaluated();
  testRefs();
  testErrorsShape();
  testFormat();
  testDepthCap();
  testInstanceTypes();
  testDeepEqualEdges();
  testNumericBounds();
  testStringBounds();
  testRegexFallback();
  testArrayApplicatorEdges();
  testObjectApplicatorEdges();
  testUnevaluatedSuccess();
  testConditionalElse();
  testRefResolution();
  testRefUnresolvable();
  testRefIntoNonSchema();
  testWalkNonSchemaValues();
  testDynamicRefEdges();
  testMaxErrorsOpt();
  testFormatAssertions();
}
module.exports = { run: run };
if (require.main === module) { run().then(function () { console.log("[json-schema] OK — " + helpers.getChecks() + " checks passed"); }, function (e) { console.error("FAIL:", e && e.stack || e); process.exit(1); }); }
