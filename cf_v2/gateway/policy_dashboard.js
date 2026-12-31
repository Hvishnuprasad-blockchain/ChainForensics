"use strict";

const fields = Object.fromEntries(
  ["policy-sign-in", "policy-access", "policy-lookup", "proposal-id", "policy-review",
    "policy-details", "policy-confirm", "policy-status"].map(id => [id, document.getElementById(id)])
);
const proposalPattern = /^(?:[a-f0-9]{64}|[a-f0-9]{128})$/;
let displayed = null;
let loading = false;

async function request(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...options });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.reason || `Request failed (${response.status})`);
  }
  return response.status === 204 ? null : response.json();
}

function proposalPath(id) {
  return `/v2/policy/approvals/${id}`;
}

async function loadProposal() {
  displayed = null;
  fields["policy-review"].hidden = true;
  const id = fields["proposal-id"].value.trim();
  if (!proposalPattern.test(id)) return;
  const proposal = await request(proposalPath(id));
  displayed = proposal;
  fields["policy-details"].textContent = JSON.stringify({
    action: proposal.action,
    scope: proposal.scope,
    incident: proposal.incident,
    policy_version: proposal.policy_version,
    expires: new Date(proposal.expires * 1000).toISOString(),
  }, null, 2);
  fields["policy-confirm"].disabled = proposal.consumed;
  fields["policy-review"].hidden = false;
  fields["policy-status"].textContent = proposal.consumed ? "Approval already consumed." : "";
}

async function run(task) {
  if (loading) return;
  loading = true;
  try {
    await task();
  } catch (error) {
    fields["policy-status"].textContent = error.message;
  } finally {
    loading = false;
  }
}

fields["policy-sign-in"].addEventListener("submit", event => {
  event.preventDefault();
  run(async () => {
    const token = fields["policy-access"].value;
    fields["policy-access"].value = "";
    await request("/_gateway/session", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
    fields["policy-status"].textContent = "Signed in.";
    await loadProposal();
  });
});
fields["policy-lookup"].addEventListener("submit", event => {
  event.preventDefault();
  run(loadProposal);
});
fields["policy-confirm"].addEventListener("click", () => run(async () => {
  if (!displayed || displayed.consumed) return;
  const path = proposalPath(displayed.proposal_id);
  const review = { display_digest: displayed.display_digest };
  const post = (suffix, payload) => request(path + suffix, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });
  const { token } = await post("/issue", review);
  await post("/confirm", { ...review, token, confirmed: true });
  displayed.consumed = true;
  fields["policy-confirm"].disabled = true;
  fields["policy-status"].textContent = "Approval recorded. Execution is disabled.";
}));

const linked = new URLSearchParams(location.search).get("proposal");
if (proposalPattern.test(linked || "")) {
  fields["proposal-id"].value = linked;
  run(loadProposal);
}
