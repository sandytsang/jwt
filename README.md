# JWT Decode

A lightweight, dependency-free JWT inspector for GitHub Pages, inspired by tools such as jwt.ms and jwt.io.

**Try it online:** [https://sandytsang.github.io/jwt](https://sandytsang.github.io/jwt)

## Features

- Decode JWT headers and payloads, including Unicode claims.
- Explain common header parameters and claims, including documented Microsoft Entra claims, and show unknown fields without guessing their meaning.
- Explain individual Microsoft Entra authentication method (`amr`) values when present.
- Highlight Microsoft Graph audience identifiers and explain claimed scopes and roles, without validating access.
- Accept raw JWTs or an `Authorization` header's `Bearer <token>` value.
- Read issued-at, not-before, and expiration claims as UTC dates.
- Copy formatted JSON, load an unsigned example, or clear the token.
- Responsive layout with automatic dark mode and keyboard-accessible controls.
- All processing happens locally. No token uploads, analytics, URL sharing, or browser storage.

**Decoding is not verification.** This tool does not verify signatures, enforce claim validity, or determine whether a token is safe. Treat all decoded data as untrusted. Encrypted tokens (JWE) are not supported.

## Run locally

Serve this directory over HTTP (ES modules cannot be loaded by opening the HTML directly). For example, with Python installed:

```powershell
python -m http.server 8080 --bind 127.0.0.1
```

Open `http://localhost:8080`. Clipboard copying requires HTTPS or localhost; if clipboard access is blocked, select and copy the decoded text manually.

To run validation with Node.js 22 or later:

```powershell
npm test
npm run check
```

No dependency installation or build step is required.

## Publish on GitHub Pages

1. Commit and push these files to the repository's `main` branch.
2. In GitHub, open **Settings > Pages > Build and deployment**.
3. Set **Source** to **GitHub Actions**.
4. Open **Actions > Deploy GitHub Pages** and run the workflow, or push a new commit to `main`.

The workflow tests the decoder, packages only the five public site files, and deploys them. The expected project URL for this repository is:

`https://sandytsang.github.io/jwt`

If your default branch is not `main`, update the workflow's branch filter.
