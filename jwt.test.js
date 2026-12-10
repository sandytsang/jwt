import test from "node:test";
import assert from "node:assert/strict";
import { decodeToken, describeGraphContext, describeTimestamp, explainFields } from "./jwt.js";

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

test("explains recognized header parameters and claims without treating them as verified", () => {
  const header = explainFields({ alg: "HS256", kid: "key-1" }, "header");
  assert.equal(header[0].value, '"HS256"');
  assert.match(header[0].meaning, /not verified/);
  assert.match(header[1].meaning, /key identifier/);

  const claims = explainFields({ iss: "example", aud: ["app", "api"], exp: 0 }, "payload");
  assert.match(claims[0].meaning, /issuer/);
  assert.equal(claims[1].value, '["app","api"]');
  assert.match(claims[2].meaning, /must not be accepted/);
  assert.match(claims[2].meaning, /1970-01-01 00:00:00 UTC/);
});

test("preserves arbitrary field values and does not invent meanings for unknown fields", () => {
  const fields = JSON.parse('{"__proto__":"<img src=x>","custom":{"enabled":true},"exp":"invalid"}');
  const explanations = explainFields(fields, "payload");
  assert.match(explanations[0].meaning, /specific to the issuer or application/);
  assert.equal(explanations[0].value, '"<img src=x>"');
  assert.equal(explanations[1].value, '{"enabled":true}');
  assert.equal(explanations[2].value, '"invalid"');
  assert.match(explanations[2].meaning, /Invalid NumericDate/);
  assert.deepEqual(explainFields({}, "header"), []);
});

test("explains common Microsoft token fields and distinguishes an undocumented xms claim", () => {
  const header = explainFields({ x5t: "thumbprint", nonce: "example" }, "header");
  assert.match(header[0].meaning, /SHA-1 thumbprint/);
  assert.match(header[1].meaning, /nonstandard header/);

  const claims = explainFields({ tid: "tenant", appidacr: "1", acrs: ["context"], xms_cc: ["cp1"], xms_unknown: "opaque", auth_time: 0 }, "payload");
  assert.match(claims[0].meaning, /tenant/);
  assert.match(claims[1].meaning, /client secret/);
  assert.match(claims[2].meaning, /authentication context/);
  assert.match(claims[3].meaning, /claims challenges/);
  assert.match(claims[4].meaning, /undocumented Microsoft claim/);
  assert.match(claims[5].meaning, /1970-01-01 00:00:00 UTC/);
});

test("summarizes Graph audience, delegated scopes and roles without asserting access", () => {
  const details = describeGraphContext({
    aud: "00000003-0000-0000-C000-000000000000",
    scp: "User.Read Mail.Read",
    roles: ["User.Read.All"],
  });
  assert.match(details[0], /matches a common Microsoft Graph identifier/);
  assert.match(details[0], /does not verify/);
  assert.match(details[1], /User.Read Mail.Read/);
  assert.match(details[1], /signed-in user's permissions/);
  assert.match(details[2], /User.Read.All/);
  assert.match(details[2], /do not prove app-only/);
  assert.match(describeGraphContext({ aud: ["https://graph.microsoft.com/"] })[0], /matches/);
  assert.match(describeGraphContext({ aud: "https://graph.microsoft.us" })[0], /matches/);
});

test("handles other audiences, absent and malformed permission claims conservatively", () => {
  assert.match(describeGraphContext({ aud: "other-api" })[0], /does not match/);
  assert.match(describeGraphContext({})[1], /does not establish/);
  const malformed = describeGraphContext({ scp: ["User.Read"], roles: "User.Read.All" });
  assert.match(malformed[1], /cannot be interpreted/);
  assert.match(malformed[2], /cannot be interpreted/);
  assert.match(describeGraphContext({ aud: ["not-a-graph-token", null] })[0], /does not match/);
});

test("explains Microsoft authentication method values and the application display name", () => {
  const [amr, app] = explainFields({ amr: ["fido", "mfa"], app_displayname: "Example app" }, "payload");
  assert.match(amr.meaning, /fido: A FIDO2 security key or passkey/);
  assert.match(amr.meaning, /does not distinguish which was used/);
  assert.match(amr.meaning, /mfa: Multifactor authentication was used/);
  assert.match(app.meaning, /Not documented/);
  assert.match(app.meaning, /Use appid or azp/);
});

test("handles unknown and malformed authentication methods without guessing", () => {
  const [unknown] = explainFields({ amr: ["__proto__", "other"] }, "payload");
  assert.match(unknown.meaning, /__proto__: Unknown method/);
  assert.match(unknown.meaning, /other: Unknown method/);
  for (const amr of ["mfa", null, ["fido", 2]]) {
    assert.match(explainFields({ amr }, "payload")[0].meaning, /Expected an array of method names/);
  }
  assert.match(explainFields({ amr: [] }, "payload")[0].meaning, /No authentication methods/);
  assert.doesNotMatch(explainFields({ amr: ["fido"] }, "header")[0].meaning, /FIDO2/);
});
