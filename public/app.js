const createForm = document.querySelector("#create-form");
const redeemForm = document.querySelector("#redeem-form");
const revokeForm = document.querySelector("#revoke-form");

const createResult = document.querySelector("#create-result");
const redeemResult = document.querySelector("#redeem-result");
const revokeResult = document.querySelector("#revoke-result");

createForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(createForm);

  const body = {
    accessToken: stringValue(form, "accessToken"),
    ttlSeconds: Number(stringValue(form, "ttlSeconds")),
    oneTime: form.get("oneTime") === "on",
  };

  const passphrase = stringValue(form, "passphrase");
  if (passphrase) {
    body.passphrase = passphrase;
  }

  const response = await fetch("/api/links", {
    method: "POST",
    headers: {
      authorization: `Bearer ${stringValue(form, "adminApiKey")}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(body),
  });

  const payload = await response.json();
  if (!response.ok) {
    renderResult(createResult, "error", JSON.stringify(payload, null, 2));
    return;
  }

  renderLinkResult(createResult, payload.url, payload);
  createForm.reset();
  document.querySelector("#one-time").checked = true;
  document.querySelector("#ttl-seconds").value = "900";
});

redeemForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(redeemForm);
  const passphrase = stringValue(form, "redeemPassphrase");

  const response = await fetch(`/r/${extractId(stringValue(form, "redeemId"))}/redeem`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
    },
    body: JSON.stringify(passphrase ? { passphrase } : {}),
  });

  const payload = await response.json();
  renderResult(
    redeemResult,
    response.ok ? "success" : "error",
    JSON.stringify(payload, null, 2),
  );
});

revokeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(revokeForm);

  const response = await fetch(`/api/links/${extractId(stringValue(form, "revokeId"))}`, {
    method: "DELETE",
    headers: {
      authorization: `Bearer ${stringValue(form, "revokeAdminApiKey")}`,
    },
  });

  if (response.status === 204) {
    renderResult(revokeResult, "success", "Link revoked.");
    return;
  }

  const payload = await response.json();
  renderResult(revokeResult, "error", JSON.stringify(payload, null, 2));
});

function stringValue(form, key) {
  const value = form.get(key);
  return typeof value === "string" ? value.trim() : "";
}

function extractId(value) {
  try {
    const url = new URL(value);
    return url.pathname.split("/").filter(Boolean).at(-1) ?? value;
  } catch {
    return value;
  }
}

function renderLinkResult(target, url, payload) {
  target.className = "result success";
  target.replaceChildren();

  const summary = document.createElement("pre");
  summary.textContent = JSON.stringify(payload, null, 2);

  const row = document.createElement("div");
  row.className = "copy-row";

  const input = document.createElement("input");
  input.value = url;
  input.readOnly = true;

  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Copy link";
  button.addEventListener("click", async () => {
    await navigator.clipboard.writeText(url);
    button.textContent = "Copied";
    window.setTimeout(() => {
      button.textContent = "Copy link";
    }, 1200);
  });

  row.append(input, button);
  target.append(summary, row);
}

function renderResult(target, type, text) {
  target.className = `result ${type}`;
  target.textContent = text;
}
