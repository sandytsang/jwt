import test from "node:test";
import assert from "node:assert/strict";
import { decodeToken, describeTimestamp } from "./jwt.js";

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const token = (payload, header = { alg: "HS256", typ: "JWT" }, signature = "c2lnbmF0dXJl") =>
  `${encode(header)}.${encode(payload)}.${signature}`;

test("decodes Unicode claims and preserves nested values", () => {
  const payload = { name: "Sandy \u00e9 \u4f60\u597d \ud83d\udc4b", roles: ["reader"], metadata: { active: true } };
  assert.deepEqual(decodeToken(token(payload)), {
    header: { alg: "HS256", typ: "JWT" },
    payload,
    signature: "c2lnbmF0dXJl",
  });
});

test("accepts a Bearer prefix, outer whitespace, and unsigned tokens", () => {
  const result = decodeToken(` \n bEaReR ${token({ sub: "123" }, { alg: "none" }, "")} \n`);
  assert.equal(result.signature, "");
  assert.equal(result.payload.sub, "123");
});

test("reports invalid compact token formats and encrypted tokens", () => {
  for (const input of ["", "abc", "abc.def", "a.b.c.d"]) {
    assert.throws(() => decodeToken(input), /three dot-separated parts/);
  }
  assert.throws(() => decodeToken("a.b.c.d.e"), /encrypted token/);
});

test("rejects malformed base64url, invalid UTF-8, and invalid JSON", () => {
  const payload = encode({ sub: "123" });
  assert.throws(() => decodeToken(`*.${payload}.`), /Header is not valid base64url/);
  assert.throws(() => decodeToken(`a.${payload}.`), /Header is not valid base64url/);
  assert.throws(() => decodeToken(`_w.${payload}.`), /UTF-8/);
  assert.throws(() => decodeToken(`e2JhZA.${payload}.`), /valid JSON/);
  assert.throws(() => decodeToken(`${encode({})}.*.`), /Payload is not valid base64url/);
  assert.throws(() => decodeToken(token({}, {}, "a")), /Signature is not valid base64url/);
  assert.throws(() => decodeToken(token({}, {}, "bad=")), /Signature is not valid base64url/);
  assert.throws(() => decodeToken(token({}, {}, "bad value")), /Signature is not valid base64url/);
});

test("requires header and payload JSON objects", () => {
  for (const value of [null, [], "text", 42, true]) {
    assert.throws(() => decodeToken(token({}, value)), /Header must be a JSON object/);
    assert.throws(() => decodeToken(token(value)), /Payload must be a JSON object/);
  }
});

test("treats HTML-shaped claims as plain data", () => {
  const payload = { name: '<img src=x onerror="alert(1)">' };
  assert.deepEqual(decodeToken(token(payload)).payload, payload);
});

test("formats NumericDates in UTC without coercing invalid claims", () => {
  assert.equal(describeTimestamp(0), "1970-01-01 00:00:00 UTC");
  assert.equal(describeTimestamp(1735689600), "2025-01-01 00:00:00 UTC");
  assert.equal(describeTimestamp(0.5), "1970-01-01 00:00:00.500 UTC");
  for (const value of ["1735689600", null, Infinity, NaN, {}]) {
    assert.match(describeTimestamp(value), /Invalid NumericDate/);
  }
  assert.match(describeTimestamp(1e20), /outside the supported date range/);
});
