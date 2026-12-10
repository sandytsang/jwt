function decodePart(part, label) {
  if (!part || !/^[A-Za-z0-9_-]+$/.test(part) || part.length % 4 === 1) {
    throw new Error(`${label} is not valid base64url.`);
  }

  let text;
  try {
    const base64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`${label} is not valid base64url-encoded UTF-8.`);
  }

  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(`${label} does not contain valid JSON.`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return value;
}

export function decodeToken(input) {
  const token = input.trim().replace(/^Bearer\s+/i, "");
  const parts = token.split(".");
  if (parts.length === 5) {
    throw new Error("This looks like an encrypted token (JWE). Only three-part JWTs can be decoded here.");
  }
  if (parts.length !== 3) {
    throw new Error("A JWT must have three dot-separated parts: header.payload.signature.");
  }
  const header = decodePart(parts[0], "Header");
  const payload = decodePart(parts[1], "Payload");
  if (!/^[A-Za-z0-9_-]*$/.test(parts[2]) || parts[2].length % 4 === 1) {
    throw new Error("Signature is not valid base64url.");
  }
  return { header, payload, signature: parts[2] };
}

export function describeTimestamp(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "Invalid NumericDate: expected a number of seconds since the Unix epoch.";
  }
  const date = new Date(value * 1000);
  if (!Number.isFinite(date.getTime())) {
    return "NumericDate is outside the supported date range.";
  }
  return date.toISOString().replace("T", " ").replace(".000Z", " UTC").replace("Z", " UTC");
}
