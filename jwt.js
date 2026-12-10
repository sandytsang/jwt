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

const headerMeanings = {
  alg: "The algorithm the token declares was used to secure it. This declaration is not verified.",
  typ: "The declared type of this token.",
  cty: "The declared content type of the payload, often used for nested tokens.",
  kid: "A key identifier that can help the recipient select a verification key. In Microsoft Entra tokens, it identifies the public key used to validate the signature.",
  x5t: "The base64url-encoded SHA-1 thumbprint of the X.509 certificate for the signing key. In Microsoft Entra v1 tokens, it serves the same purpose and has the same value as kid.",
  "x5t#S256": "The base64url-encoded SHA-256 thumbprint of the certificate associated with the signing key.",
  x5c: "A certificate chain associated with the signing key. It still needs to be validated.",
  x5u: "A URL identifying a certificate chain associated with the signing key. Do not trust or fetch it without validation.",
  jwk: "A JSON Web Key associated with the signature. The key must be trusted and validated independently.",
  jku: "A URL identifying a JSON Web Key Set. Do not trust or fetch it without validation.",
  crit: "Header parameter names that a verifier must understand and process.",
  nonce: "A nonstandard header parameter, commonly seen in Microsoft Graph access tokens and not documented by Microsoft. It is not the OpenID Connect nonce claim. Microsoft says clients should treat access tokens as opaque and not validate them; only the intended API, such as Microsoft Graph, should validate them.",
};

const claimMeanings = {
  iss: "The issuer the token claims created it. In Microsoft Entra tokens, it identifies the security token service and the tenant.",
  sub: "The subject the token is about, often a user or service. In Microsoft Entra tokens, it is a pairwise identifier: the same user has a different sub for each application.",
  aud: "The intended recipient or recipients of the token. The resource must reject the token if this does not match it.",
  exp: "The time on or after which the token must not be accepted. A resource can still reject it earlier, for example after revocation.",
  nbf: "The time before which the token must not be accepted.",
  iat: "The time the token was issued. Microsoft describes it as when authentication for this token occurred.",
  jti: "An identifier for this token, which can help distinguish it from others.",
  name: "A human-readable name for the subject. It can change and is not guaranteed to be unique, so use it for display only.",
  email: "An email address associated with the subject. Microsoft says it is not guaranteed to be correct, can change, and must not be used for authorization.",
  scope: "Permissions or access scopes claimed by the token; their meaning depends on the issuer.",
  scp: "In Microsoft Entra access tokens, a space-separated list of delegated scopes granted to the client on behalf of a user.",
  roles: "In Microsoft Entra access tokens, app roles or permissions; roles can also be assigned to a user, so this alone does not establish an app-only token.",
  role: "A role claimed by the token; its meaning depends on the issuer.",
  nonce: "In an OpenID Connect ID token, a value used to associate the token with the authentication request and help prevent replay.",
  acr: "The authentication context class reference. In Microsoft Entra v1 tokens, 0 means authentication did not meet ISO/IEC 29115 requirements.",
  amr: "The authentication methods reported for the subject.",
  auth_time: "The time the end user authenticated.",
  given_name: "The subject's given or first name, as reported by the issuer.",
  family_name: "The subject's family name or surname, as reported by the issuer.",
  preferred_username: "A human-readable username; it can change and should not be used as a durable identity.",
  groups: "In Microsoft Entra tokens, object IDs for the subject's group memberships.",
  hasgroups: "In Microsoft Entra tokens, present only as true: the user belongs to groups that are not listed in the token and must be retrieved from Microsoft Graph.",
  _claim_names: "Points claims, usually groups, to an external source. In Microsoft Entra tokens, this indicates group overage: too many groups to include in the token.",
  _claim_sources: "Where to retrieve claims named in _claim_names, such as the user's group memberships.",
  idp: "The identity provider that authenticated the subject. In Microsoft Entra tokens, it matches iss unless the user is from another tenant, such as a guest.",
  acct: "In Microsoft Entra tokens, the user's account status in the tenant: 0 indicates a member and 1 a guest.",
  acrs: "In Microsoft Entra tokens, authentication context IDs for operations the bearer is eligible to perform.",
  aio: "In Microsoft Entra tokens, an opaque internal value used for token reuse; applications should not rely on it.",
  app_displayname: "Not documented in Microsoft's claims reference. In Microsoft Graph tokens, it typically shows the display name of the client application identified by appid or azp. Use appid or azp, not this name, to identify the application.",
  appid: "In Microsoft Entra v1 tokens, the application (client) ID of the application using the token, acting as itself or for a user.",
  azp: "The authorized party; in Microsoft Entra v2 access tokens, the application ID of the client using the token.",
  appidacr: "In Microsoft Entra v1 tokens, the client's authentication method: 0 is a public client, 1 a client secret, and 2 a certificate.",
  azpacr: "In Microsoft Entra v2 tokens, the client's authentication method: 0 is a public client, 1 a client secret, and 2 a certificate.",
  idtyp: "In Microsoft Entra access tokens, the token type. app means an app-only token; user can appear if the API requests it for user tokens.",
  ipaddr: "In Microsoft Entra tokens, the IP address from which the user authenticated.",
  oid: "In Microsoft Entra tokens, the immutable object ID of the user or service principal. It is the same across applications in a tenant, and Microsoft Graph returns it as the object's id.",
  rh: "In Microsoft Entra tokens, an opaque internal value used to revalidate tokens; applications should not rely on it.",
  sid: "A session identifier, as defined by the issuer.",
  tenant_region_scope: "In Microsoft Entra tokens, the region of the resource tenant.",
  tid: "In Microsoft Entra tokens, the ID of the tenant that the user is signing in to. 9188040d-6c67-4c5b-b112-36a304b66dad indicates a personal Microsoft account.",
  unique_name: "In Microsoft Entra v1 tokens, a human-readable subject identifier for display, not a durable identity.",
  upn: "In Microsoft Entra tokens, the user's principal name; it can change and should not be used for authorization.",
  uti: "In Microsoft Entra tokens, a unique token identifier equivalent to the JWT jti claim.",
  ver: "In Microsoft Entra tokens, the version of the token format.",
  wids: "In Microsoft Entra tokens, role template IDs for tenant-wide Microsoft Entra roles assigned to the user.",
  xms_cc: "In Microsoft Entra tokens, client capabilities, including whether the client can handle claims challenges.",
  ctry: "In Microsoft Entra tokens, the user's two-letter country or region code.",
  tenant_ctry: "In Microsoft Entra tokens, the resource tenant's two-letter country or region code, set by an administrator.",
  fwd: "In Microsoft Entra tokens, the requesting client's original IP address when inside a virtual network.",
  in_corp: "In Microsoft Entra tokens, indicates that the client is signing in from the corporate network.",
  login_hint: "In Microsoft Entra tokens, an opaque login hint for single sign-on. Do not modify it.",
  nickname: "In Microsoft Entra tokens, another name for the user, separate from their first or last name.",
  onprem_sid: "In Microsoft Entra tokens, the user's on-premises security identifier (SID).",
  pwd_exp: "In Microsoft Entra tokens, password-expiration information. Microsoft's documentation describes it inconsistently, so it is not converted to a date here.",
  pwd_url: "In Microsoft Entra tokens, a URL where the user can change their password.",
  verified_primary_email: "In Microsoft Entra tokens, an email address sourced from the user's primary authoritative email.",
  verified_secondary_email: "In Microsoft Entra tokens, an email address sourced from the user's secondary authoritative email.",
  vnet: "In Microsoft Entra tokens, virtual network specifier information.",
  xms_edov: "In Microsoft Entra tokens, indicates whether the email domain owner has been verified.",
  xms_pdl: "In Microsoft Entra tokens, the user's preferred data location for multi-geo tenants.",
  xms_pl: "In Microsoft Entra tokens, the user's preferred language.",
  xms_tpl: "In Microsoft Entra tokens, the resource tenant's preferred language.",
  ztdid: "In Microsoft Entra tokens, the device identity used for Windows Autopilot.",
  controls: "Not documented by Microsoft. Commonly associated with session controls such as Conditional Access app-enforced restrictions. Don't rely on it.",
  platf: "Not documented by Microsoft. Commonly reported to indicate the device platform. Don't rely on it.",
  puid: "Not documented by Microsoft. An internal Microsoft user identifier; use oid to identify the user instead.",
};

const microsoftAuthenticationMethods = {
  fido: "A FIDO2 security key or passkey; this value alone does not distinguish which was used.",
  mfa: "Multifactor authentication was used; any other listed methods show how.",
  pwd: "A password, or for an application, a client secret.",
  rsa: "Proof of an RSA key, such as Microsoft Authenticator or a certificate-based self-signed JWT.",
  otp: "A one-time passcode sent by email or text message, or a Temporary Access Pass.",
  totp: "A time-based one-time passcode.",
  hotp: "A hardware OATH token.",
  sms: "A text message.",
  tel: "A phone call.",
  emailotp: "An email one-time passcode.",
  fed: "A federated authentication assertion, such as a JWT or SAML assertion.",
  wia: "Windows Integrated Authentication.",
  x509: "Single-factor certificate-based or device-based X.509 authentication; this value alone does not indicate multifactor authentication.",
  hwk: "Windows Hello for Business or multifactor certificate-based authentication.",
  swk: "Passwordless phone sign-in with Microsoft Authenticator.",
  ngcmfa: "Equivalent to mfa; used when provisioning certain advanced credential types.",
  wiaormfa: "Windows Integrated Authentication or a multifactor credential.",
  none: "No completed authentication.",
};

export function describeGraphContext(payload) {
  const audience = payload.aud;
  const audiences = typeof audience === "string" ? [audience] : Array.isArray(audience) ? audience : [];
  const graphAudience = audiences.some((value) =>
    typeof value === "string" && [
      "00000003-0000-0000-c000-000000000000",
      "https://graph.microsoft.com",
      "https://graph.microsoft.com/",
      "https://graph.microsoft.us",
      "https://graph.microsoft.us/",
      "https://dod-graph.microsoft.us",
      "https://dod-graph.microsoft.us/",
      "https://microsoftgraph.chinacloudapi.cn",
      "https://microsoftgraph.chinacloudapi.cn/",
    ].includes(value.toLowerCase()));
  const details = [
    graphAudience
      ? "The audience claim matches a common Microsoft Graph identifier. This does not verify the token or guarantee Graph will accept it."
      : "The audience does not match a common Microsoft Graph identifier, or is missing. Other audience formats may be used; check the intended resource.",
  ];

  if (Object.hasOwn(payload, "scp")) {
    details.push(typeof payload.scp === "string" && payload.scp.trim()
      ? `Claimed delegated scopes (scp): ${payload.scp.trim()}. For Graph, access also depends on the signed-in user's permissions and the endpoint.`
      : "The scp claim is not a non-empty space-separated string; delegated scopes cannot be interpreted.");
  }
  if (Object.hasOwn(payload, "roles")) {
    details.push(Array.isArray(payload.roles) && payload.roles.length > 0 && payload.roles.every((role) => typeof role === "string" && role.trim())
      ? `Claimed roles (roles): ${payload.roles.join(", ")}. These can be application permissions or user-assigned roles; roles alone do not prove app-only access.`
      : "The roles claim is not a non-empty array of role names; roles cannot be interpreted.");
  }
  if (!Object.hasOwn(payload, "scp") && !Object.hasOwn(payload, "roles")) {
    details.push("No scp or roles claim is present. This alone does not establish what access the token has.");
  }
  return details;
}

export function explainFields(fields, section) {
  const meanings = section === "header" ? headerMeanings : claimMeanings;
  return Object.entries(fields).map(([name, value]) => {
    let meaning = Object.hasOwn(meanings, name)
      ? meanings[name]
      : name.startsWith("xms_") && section === "payload"
        ? "An undocumented Microsoft claim (xms_ prefix). Microsoft doesn't publish its meaning, so don't rely on it."
        : `This ${section === "header" ? "header parameter" : "claim"} is not recognized. It may be specific to the issuer or application; consult their documentation for its meaning.`;
    if (section === "payload" && ["iat", "nbf", "exp", "auth_time"].includes(name)) {
      meaning += ` ${describeTimestamp(value)}`;
    }
    if (section === "payload" && name === "amr") {
      if (!Array.isArray(value) || !value.every((method) => typeof method === "string")) {
        meaning += " Expected an array of method names.";
      } else if (value.length) {
        const methods = value.map((method) => `${method}: ${Object.hasOwn(microsoftAuthenticationMethods, method)
          ? microsoftAuthenticationMethods[method]
          : "Unknown method; consult the identity provider."}`);
        meaning += ` In Microsoft Entra tokens: ${methods.join(" ")}`;
      } else {
        meaning += " No authentication methods were listed.";
      }
    }
    return { name, value: JSON.stringify(value), meaning };
  });
}
