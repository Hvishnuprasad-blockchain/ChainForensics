"use strict";

const byId = (id) => document.getElementById(id);
const show = (id, value) => { byId(id).textContent = JSON.stringify(value, null, 2); };
let polling = false;

async function request(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.status === 204 ? null : response.json();
}

async function refresh() {
  if (polling) return;
  polling = true;
  try {
    const stats = await request("/api/dashboard/stats");
    show("stats", stats);
    byId("feeds").hidden = false;
    byId("sign-in").hidden = true;
    byId("status").textContent = "";
    const feeds = [
      ["/api/v2/prevention/attacks", (value) => show("prevention", value)],
      ["/api/v2/simulator/blockchain/status", (value) => show("chain", value)],
      ["/api/v2/simulator/scenarios", ({ scenarios }) => {
        const selector = byId("scenario");
        if (!selector.options.length) {
          for (const item of scenarios) {
            selector.add(new Option(item.name || item.scenario_id, item.scenario_id));
          }
        }
      }],
    ];
    await Promise.allSettled(feeds.map(async ([path, render]) => render(await request(path))));
  } catch (error) {
    byId("status").textContent = error.message;
    byId("sign-in").hidden = false;
    byId("feeds").hidden = true;
  } finally {
    polling = false;
  }
}

byId("sign-in").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = byId("token");
  const authorization = `Bearer ${input.value}`;
  input.value = "";
  try {
    await request("/_gateway/session", { method: "POST", headers: { Authorization: authorization } });
    await refresh();
  } catch (error) {
    byId("status").textContent = error.message;
  }
});

function action(formId, path, body) {
  byId(formId).addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      show("result", await request(path, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body()),
      }));
      await refresh();
    } catch (error) {
      byId("status").textContent = error.message;
    }
  });
}

action("simulate", "/api/v2/simulator/execute", () => ({
  scenario_id: byId("scenario").value, custom_intensity: Number(byId("intensity").value),
  commit_onchain: byId("commit").checked,
}));
action("trigger", "/api/dashboard/trigger", () => ({
  attack_type: byId("type").value, packet_count: Number(byId("packets").value),
}));
refresh();
setInterval(refresh, 6000);
