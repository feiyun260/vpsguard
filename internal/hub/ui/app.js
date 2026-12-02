"use strict";

const access = document.querySelector("#access");
const token = document.querySelector("#token");
const load = document.querySelector("#load");
const status = document.querySelector("#status");
const overview = document.querySelector("#overview");
const date = new Intl.DateTimeFormat(undefined, {dateStyle: "short", timeStyle: "medium"});

function fill(id, rows, columns, empty) {
  const body = document.getElementById(id);
  body.replaceChildren();
  if (rows.length === 0) {
    const cell = body.insertRow().insertCell();
    cell.colSpan = columns;
    cell.textContent = empty;
    cell.className = "empty";
    return;
  }
  for (const row of rows) {
    const element = body.insertRow();
    for (const item of row) {
      const cell = element.insertCell();
      cell.textContent = item ?? "—";
      if (["Online", "Offline", "P0", "P1"].includes(item)) {
        cell.dataset.level = item;
      }
    }
  }
}

access.addEventListener("submit", async (event) => {
  event.preventDefault();
  load.disabled = true;
  status.textContent = "Loading overview…";
  overview.hidden = true;
  try {
    const response = await fetch("/api/v1/overview", {
      headers: {"Authorization": "Bearer " + token.value.trim()},
      cache: "no-store",
    });
    if (response.status === 401) {
      status.textContent = "The read token was rejected.";
      return;
    }
    if (!response.ok) {
      throw new Error("Overview request failed");
    }
    const {nodes, events} = await response.json();
    fill("nodes", nodes.map(node => [
      node.alias && node.alias !== node.node_id ? node.alias + " · " + node.node_id : node.node_id,
      node.online ? "Online" : "Offline", date.format(new Date(node.last_seen)), node.bans?.length ?? 0,
    ]), 4, "No nodes have reported.");
    fill("events", events.map(event => [
      date.format(new Date(event.at)), event.severity, event.rule, event.node_id, event.target_ip, event.message,
    ]), 6, "No alerts received.");
    fill("bans", nodes.flatMap(node => (node.bans ?? []).map(ban => [
      node.node_id, ban.ip, ban.reason, ban.backend, date.format(new Date(ban.expires_at)),
    ])), 5, "No active bans reported.");
    overview.hidden = false;
    status.textContent = "Updated " + date.format(new Date());
    load.textContent = "Refresh overview";
  } catch {
    status.textContent = "Could not load the overview. Try again.";
  } finally {
    load.disabled = false;
  }
});
