"use strict";

(function () {
  const TICK_MS = 1000;
  const CHART_POINTS = 60;
  const MAX_STORED_ALERTS = 500;
  const ALERT_THRESHOLD = 0.7;

  /* ---------- Data source ----------
   * getConnections() is the only function that produces traffic. It resolves to
   * the connections checked since the previous call:
   *   [{ id, time (ms), source, destination, port, protocol, score (0 to 1) }]
   *
   * To use FastAPI later, replace the body with something like:
   *   const response = await fetch("http://127.0.0.1:8000/connections");
   *   if (!response.ok) throw new Error("HTTP " + response.status);
   *   return response.json();
   * The API must allow this page's origin (CORS). A page opened from disk has
   * the origin "null", so serving the dashboard from FastAPI is the simpler way.
   */
  let nextId = 1;

  async function getConnections() {
    const pick = (list) => list[Math.floor(Math.random() * list.length)];
    const host = (prefix) => prefix + (1 + Math.floor(Math.random() * 254));
    const services = [
      [443, "TCP"], [443, "TCP"], [80, "TCP"], [53, "UDP"], [22, "TCP"],
      [21, "TCP"], [3389, "TCP"], [123, "UDP"], [8080, "TCP"]
    ];

    const count = 8 + Math.floor(Math.random() * 18);
    return Array.from({ length: count }, () => {
      const [port, protocol] = pick(services);
      const suspicious = Math.random() < 0.06;
      const score = suspicious
        ? ALERT_THRESHOLD + Math.random() * (1 - ALERT_THRESHOLD)
        : Math.random() * (ALERT_THRESHOLD - 0.05);
      return {
        id: nextId++,
        time: Date.now(),
        source: host(pick(["198.51.100.", "203.0.113."])),
        destination: host("192.0.2."),
        port,
        protocol,
        score
      };
    });
  }

  /* ---------- State ---------- */
  const emptyState = () => ({ checked: 0, alertCount: 0, lastAlert: null, alerts: [], history: [] });
  let state = emptyState();
  let running = false;
  let timer = null;
  let session = 0; // Changes on Start, Stop and Clear so late responses are ignored.
  let selected = null;
  let hoverIndex = null;
  const rowCache = new Map();

  const byId = (id) => document.getElementById(id);
  const el = {
    status: byId("status"), statusText: byId("status-text"),
    start: byId("start"), stop: byId("stop"), clear: byId("clear"), error: byId("error"),
    checked: byId("sum-checked"), alerts: byId("sum-alerts"), rate: byId("sum-rate"), last: byId("sum-last"),
    canvas: byId("chart"), tooltip: byId("tooltip"), chartEmpty: byId("chart-empty"),
    severity: byId("severity"), limit: byId("limit"), search: byId("search"),
    rows: byId("rows"), tableEmpty: byId("table-empty"), tableNote: byId("table-note"),
    details: byId("details"), detailsEmpty: byId("details-empty"),
    detailsList: byId("details-list"), closeDetails: byId("close-details")
  };

  /* ---------- Helpers ---------- */
  const severityOf = (score) => (score >= 0.9 ? "High" : score >= 0.8 ? "Medium" : "Low");
  const formatTime = (ms) => new Date(ms).toLocaleTimeString([], { hour12: false });

  /* ---------- Monitoring ---------- */
  async function tick(current) {
    try {
      const connections = await getConnections();
      if (current !== session) return;
      ingest(connections);
      el.error.hidden = true;
      render();
    } catch (error) {
      if (current !== session) return;
      console.warn("Could not load traffic:", error);
      el.error.textContent = "Could not load traffic data. Retrying.";
      el.error.hidden = false;
    }
    // Schedule the next request only after this one finishes, so none overlap.
    timer = setTimeout(() => tick(current), TICK_MS);
  }

  function ingest(connections) {
    let flagged = 0;
    for (const connection of connections) {
      state.checked++;
      if (connection.score < ALERT_THRESHOLD) continue;
      flagged++;
      state.alertCount++;
      state.lastAlert = connection.time;
      state.alerts.unshift({ ...connection, severity: severityOf(connection.score) });
    }
    state.alerts.length = Math.min(state.alerts.length, MAX_STORED_ALERTS);
    state.history.push({ time: Date.now(), normal: connections.length - flagged, flagged });
    if (state.history.length > CHART_POINTS) state.history.shift();
  }

  function setRunning(value) {
    running = value;
    session++;
    clearTimeout(timer);
    el.status.dataset.state = running ? "running" : "stopped";
    el.statusText.textContent = running ? "Running" : "Stopped";
    el.start.disabled = running;
    el.stop.disabled = !running;
    el.error.hidden = true;
    render();
    if (running) tick(session);
  }

  function clearAll() {
    state = emptyState();
    selected = null;
    hoverIndex = null;
    rowCache.clear();
    el.rows.replaceChildren();
    showDetails();
    // Restarting drops any request that began before the clear.
    if (running) setRunning(true);
    else render();
  }

  /* ---------- Rendering ---------- */
  function render() {
    renderSummary();
    renderTable();
    drawChart();
  }

  function renderSummary() {
    el.checked.textContent = state.checked.toLocaleString();
    el.alerts.textContent = state.alertCount.toLocaleString();
    const rate = state.checked ? (state.alertCount / state.checked) * 100 : 0;
    el.rate.textContent = rate.toFixed(1) + "%";
    el.last.textContent = state.lastAlert ? formatTime(state.lastAlert) : "None";
  }

  function matchingAlerts() {
    const severity = el.severity.value;
    const query = el.search.value.trim().toLowerCase();
    return state.alerts.filter((alert) => {
      if (severity !== "all" && alert.severity !== severity) return false;
      if (!query) return true;
      return [alert.source, alert.destination, alert.port, alert.protocol]
        .some((value) => String(value).toLowerCase().includes(query));
    });
  }

  function createRow(alert) {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.dataset.id = alert.id;
    const cells = [
      ["Time", formatTime(alert.time)],
      ["Source", alert.source],
      ["Destination", alert.destination],
      ["Port", alert.port, "num"],
      ["Protocol", alert.protocol],
      ["Score", alert.score.toFixed(2), "num"],
      ["Severity", alert.severity]
    ];
    for (const [label, value, className] of cells) {
      const cell = document.createElement("td");
      cell.dataset.label = label;
      if (className) cell.className = className;
      const text = document.createElement("span");
      text.textContent = value;
      if (label === "Severity") text.className = "severity severity-" + alert.severity;
      cell.append(text);
      row.append(cell);
    }
    return row;
  }

  // Existing rows are reused, so focus and clicks survive the live updates.
  function renderTable() {
    const matches = matchingAlerts();
    const visible = matches.slice(0, Number(el.limit.value));
    const wanted = new Set(visible.map((alert) => alert.id));

    for (const [id, row] of rowCache) {
      if (!wanted.has(id)) {
        row.remove();
        rowCache.delete(id);
      }
    }

    visible.forEach((alert, index) => {
      let row = rowCache.get(alert.id);
      if (!row) {
        row = createRow(alert);
        rowCache.set(alert.id, row);
      }
      row.setAttribute("aria-selected", String(selected !== null && selected.id === alert.id));
      if (el.rows.children[index] !== row) el.rows.insertBefore(row, el.rows.children[index] || null);
    });

    el.tableEmpty.hidden = visible.length > 0;
    el.tableEmpty.textContent = state.alerts.length ? "No alerts match the filter or search." : "No alerts yet.";
    let note = visible.length ? `Showing ${visible.length} of ${matches.length} matching alerts, newest first.` : "";
    if (state.alertCount > MAX_STORED_ALERTS) note += ` Only the latest ${MAX_STORED_ALERTS} alerts are kept.`;
    el.tableNote.textContent = note.trim();
  }

  function showDetails() {
    const open = selected !== null;
    el.details.classList.toggle("open", open);
    el.detailsEmpty.hidden = open;
    el.detailsList.hidden = !open;
    el.closeDetails.hidden = !open;
    el.detailsList.replaceChildren();
    if (!open) return;

    const fields = [
      ["Alert ID", selected.id],
      ["Time", new Date(selected.time).toLocaleString()],
      ["Source", selected.source],
      ["Destination", selected.destination],
      ["Port", selected.port],
      ["Protocol", selected.protocol],
      ["Score", selected.score.toFixed(3)],
      ["Threshold", ALERT_THRESHOLD.toFixed(2)],
      ["Severity", selected.severity],
      ["Why flagged", "The anomaly score is at or above the alert threshold."],
      ["Data", "Demo data, not a real connection."]
    ];
    for (const [name, value] of fields) {
      const term = document.createElement("dt");
      term.textContent = name;
      const description = document.createElement("dd");
      description.textContent = value;
      el.detailsList.append(term, description);
    }
  }

  function selectFromEvent(event) {
    const row = event.target.closest("tr");
    if (!row) return;
    selected = state.alerts.find((alert) => alert.id === Number(row.dataset.id)) || null;
    showDetails();
    renderTable();
  }

  function closeDetails() {
    selected = null;
    showDetails();
    renderTable();
  }

  /* ---------- Chart ---------- */
  const PAD = { left: 34, right: 10, top: 10, bottom: 22 };

  function drawChart() {
    const { canvas } = el;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);

    const style = getComputedStyle(document.documentElement);
    const color = (name) => style.getPropertyValue(name).trim();
    const points = state.history;
    el.chartEmpty.hidden = points.length > 0;

    const plotWidth = width - PAD.left - PAD.right;
    const plotHeight = height - PAD.top - PAD.bottom;
    const peak = Math.max(10, ...points.map((p) => Math.max(p.normal, p.flagged)));
    const max = Math.ceil(peak / 10) * 10;
    // The newest point sits at the right edge.
    const x = (i) => PAD.left + plotWidth * (CHART_POINTS - points.length + i) / (CHART_POINTS - 1);
    const y = (v) => PAD.top + plotHeight * (1 - v / max);

    ctx.font = "11px system-ui, sans-serif";
    ctx.fillStyle = color("--muted");
    ctx.strokeStyle = color("--border");
    ctx.lineWidth = 1;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (const value of [0, max / 2, max]) {
      ctx.beginPath();
      ctx.moveTo(PAD.left, y(value));
      ctx.lineTo(width - PAD.right, y(value));
      ctx.stroke();
      ctx.fillText(String(value), PAD.left - 6, y(value));
    }
    ctx.textBaseline = "bottom";
    ctx.textAlign = "left";
    ctx.fillText("older", PAD.left, height - 4);
    ctx.textAlign = "right";
    ctx.fillText("latest", width - PAD.right, height - 4);

    const hovered = hoverIndex === null ? null : points[hoverIndex];
    for (const key of ["normal", "flagged"]) {
      if (!points.length) break;
      ctx.strokeStyle = ctx.fillStyle = color("--" + key);
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.beginPath();
      points.forEach((p, i) => (i ? ctx.lineTo(x(i), y(p[key])) : ctx.moveTo(x(i), y(p[key]))));
      ctx.stroke();
      // Dot on the hovered point, or on the newest one.
      const i = hovered ? hoverIndex : points.length - 1;
      ctx.beginPath();
      ctx.arc(x(i), y(points[i][key]), 4, 0, Math.PI * 2);
      ctx.fill();
    }

    el.tooltip.hidden = !hovered;
    if (hovered) {
      ctx.strokeStyle = color("--muted");
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x(hoverIndex), PAD.top);
      ctx.lineTo(x(hoverIndex), PAD.top + plotHeight);
      ctx.stroke();
      el.tooltip.textContent = `${formatTime(hovered.time)} | Normal: ${hovered.normal} | Flagged: ${hovered.flagged}`;
      const left = x(hoverIndex) - el.tooltip.offsetWidth / 2;
      el.tooltip.style.left = Math.max(0, Math.min(left, width - el.tooltip.offsetWidth)) + "px";
    }
  }

  function onChartPointer(event) {
    const count = state.history.length;
    if (!count) return;
    const bounds = el.canvas.getBoundingClientRect();
    const plotWidth = bounds.width - PAD.left - PAD.right;
    const slot = Math.round((event.clientX - bounds.left - PAD.left) / plotWidth * (CHART_POINTS - 1));
    hoverIndex = Math.max(0, Math.min(count - 1, slot - (CHART_POINTS - count)));
    drawChart();
  }

  /* ---------- Events ---------- */
  el.start.addEventListener("click", () => setRunning(true));
  el.stop.addEventListener("click", () => setRunning(false));
  el.clear.addEventListener("click", clearAll);
  el.severity.addEventListener("change", renderTable);
  el.limit.addEventListener("change", renderTable);
  el.search.addEventListener("input", renderTable);
  el.rows.addEventListener("click", selectFromEvent);
  el.rows.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    selectFromEvent(event);
  });
  el.closeDetails.addEventListener("click", closeDetails);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && selected) closeDetails();
  });
  el.canvas.addEventListener("pointermove", onChartPointer);
  el.canvas.addEventListener("pointerdown", onChartPointer);
  el.canvas.addEventListener("pointerleave", () => {
    hoverIndex = null;
    drawChart();
  });
  window.addEventListener("resize", drawChart);

  render();
})();
