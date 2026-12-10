import { decodeToken, describeTimestamp } from "./jwt.js";

const tokenInput = document.querySelector("#token");
const decoded = document.querySelector("#decoded");
const emptyState = document.querySelector("#empty-state");
const errorOutput = document.querySelector("#decode-error");
const status = document.querySelector("#decode-status");
const copyStatus = document.querySelector("#copy-status");
const outputs = {
  header: document.querySelector("#header-json"),
  payload: document.querySelector("#payload-json"),
};
let copyMessageTimer;

function render() {
  errorOutput.hidden = true;
  errorOutput.textContent = "";
  decoded.hidden = true;
  outputs.header.textContent = "";
  outputs.payload.textContent = "";
  document.querySelector("#time-claims").replaceChildren();
  copyStatus.textContent = "";
  emptyState.hidden = Boolean(tokenInput.value.trim());
  status.classList.remove("decoded-status");

  if (!tokenInput.value.trim()) {
    status.textContent = "Waiting for a token";
    return;
  }

  let result;
  try {
    result = decodeToken(tokenInput.value);
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    status.textContent = "Unable to decode";
    errorOutput.textContent = error.message;
    errorOutput.hidden = false;
    return;
  }

  outputs.header.textContent = JSON.stringify(result.header, null, 2);
  outputs.payload.textContent = JSON.stringify(result.payload, null, 2);
  document.querySelector("#algorithm").textContent = typeof result.header.alg === "string" ? result.header.alg : "Not specified";
  document.querySelector("#signature-description").textContent = result.signature
    ? "Signature present, but not verified. Decoding does not confirm the sender or the integrity of this token."
    : "No signature present. This token is unsigned and must not be trusted.";

  const timeClaims = document.querySelector("#time-claims");
  for (const [claim, label] of [["iat", "Issued at"], ["nbf", "Not before"], ["exp", "Expires at"]]) {
    if (!Object.hasOwn(result.payload, claim)) continue;
    const term = document.createElement("dt");
    term.textContent = `${label} (${claim})`;
    const description = document.createElement("dd");
    description.textContent = describeTimestamp(result.payload[claim]);
    timeClaims.append(term, description);
  }
  document.querySelector("#time-section").hidden = !timeClaims.children.length;
  status.textContent = "Decoded · Not verified";
  status.classList.add("decoded-status");
  decoded.hidden = false;
}

tokenInput.addEventListener("input", render);
document.querySelector("#clear").addEventListener("click", () => {
  tokenInput.value = "";
  render();
  tokenInput.focus();
});

document.querySelector("#example").addEventListener("click", () => {
  const encode = (value) => btoa(JSON.stringify(value)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  tokenInput.value = `${encode({ alg: "none", typ: "JWT" })}.${encode({
    sub: "1234567890",
    name: "Alex Example",
    role: "reader",
    iat: 1735689600,
    exp: 1735693200,
  })}.`;
  render();
});

for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    clearTimeout(copyMessageTimer);
    try {
      await navigator.clipboard.writeText(outputs[button.dataset.copy].textContent);
      copyStatus.textContent = `${button.dataset.copy === "header" ? "Header" : "Payload"} copied.`;
    } catch {
      copyStatus.textContent = "Clipboard unavailable. Select the decoded text to copy it manually.";
    }
    copyMessageTimer = setTimeout(() => { copyStatus.textContent = ""; }, 4000);
  });
}

render();
