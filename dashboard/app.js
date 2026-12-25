"use strict";

(function () {
  const TICK_MS = 1000;
  const CHART_POINTS = 60;
  const BENIGN = "Benign";

  /* Both globals come from files written by notebooks/03_colab_run.ipynb:
   *   results.js  window.RESULTS  metrics measured on the full test set
   *   replay.js   window.REPLAY   a random sample of test flows with both
   *                               models' predictions and the true label
   * The sample is in random order. The dataset has no IPs or timestamps.
   */
  const RESULTS = window.RESULTS;
  const FLOWS = window.REPLAY;

  const byId = (id) => document.getElementById(id);
  if (!RESULTS || !Array.isArray(FLOWS) || !FLOWS.length) return; // the "No results yet" panel stays

  byId("missing").hidden = true;
  byId("content").hidden = false;
  byId("status").hidden = false;

  const el = {
    status: byId("status"), statusText: byId("status-text"),
    start: byId("start"), stop: byId("stop"), reset: byId("reset"), speed: byId("speed"),
    canvas: byId("chart"), tooltip: byId("tooltip"), chartEmpty: byId("chart-empty"),
    filter: byId("filter"), limit: byId("limit"), search: byId("search"),
    rows: byId("rows"), tableEmpty: byId("table-empty"), tableNote: byId("table-note"),
    details: byId("details"), detailsEmpty: byId("details-empty"),
    detailsList: byId("details-list"), closeDetails: byId("close-details")
  };

  /* ---------- Helpers ---------- */
  const count = (value) => value.toLocaleString("en-US");
  const percent = (share) => (share * 100).toFixed(2) + "%";
  const error = (value) => Number(value.toPrecision(3)).toString();
  const isAttack = (flow) => flow.label !== BENIGN;
  const verdict = (alert) => (alert ? "Alert" : "No alert");

  /* ---------- State ---------- */
  const emptyState = () => ({
    position: 0, shown: [], history: [],
    attacks: 0, ae: 0, gb: 0, aeCaught: 0, gbCaught: 0
  });
  let state = emptyState();
  let timer = null;
  let selected = null;
  let hoverIndex = null;
  const rowCache = new Map();

  /* ---------- Replay ---------- */
  function step() {
    const batch = FLOWS.slice(state.position, state.position + Number(el.speed.value));
    state.position += batch.length;
    const point = { end: state.position, attacks: 0, ae: 0, gb: 0 };
    for (const flow of batch) {
      const attack = isAttack(flow);
      if (attack) point.attacks++;
      if (flow.aeAlert) point.ae++;
      if (flow.gbAlert) point.gb++;
      if (attack && flow.aeAlert) state.aeCaught++;
      if (attack && flow.gbAlert) state.gbCaught++;
      state.shown.unshift(flow);
    }
    state.attacks += point.attacks;
    state.ae += point.ae;
    state.gb += point.gb;
    state.history.push(point);
    if (state.history.length > CHART_POINTS) state.history.shift();
    if (state.position >= FLOWS.length) pause();
    render();
  }

  function setStatus(text, running) {
    el.status.dataset.state = running ? "running" : "stopped";
    el.statusText.textContent = text;
    el.start.disabled = running || state.position >= FLOWS.length;
    el.stop.disabled = !running;
  }

  function start() {
    clearInterval(timer);
    timer = setInterval(step, TICK_MS);
    setStatus("Replaying", true);
    step();
  }

  function pause() {
    clearInterval(timer);
    timer = null;
    setStatus(state.position >= FLOWS.length ? "Finished" : "Paused", false);
  }

  function reset() {
    clearInterval(timer);
    timer = null;
    state = emptyState();
    selected = null;
    hoverIndex = null;
    rowCache.clear();
    el.rows.replaceChildren();
    setStatus("Stopped", false);
    showDetails();
    render();
  }

  /* ---------- Rendering ---------- */
  function render() {
    renderSummary();
    renderTable();
    drawChart();
  }

  function renderSummary() {
    byId("sum-checked").textContent = count(state.position);
    byId("sum-checked-note").textContent = `of ${count(FLOWS.length)} sampled`;
    byId("sum-attacks").textContent = count(state.attacks);
    for (const model of ["ae", "gb"]) {
      byId("sum-" + model).textContent = count(state[model]);
      const caught = state[model + "Caught"];
      byId(`sum-${model}-note`).textContent =
        `${count(caught)} real, ${count(state[model] - caught)} false`;
    }
  }

  const FILTERS = {
    all: () => true,
    notable: (f) => isAttack(f) || f.aeAlert || f.gbAlert,
    ae: (f) => f.aeAlert,
    gb: (f) => f.gbAlert,
    missed: (f) => isAttack(f) && !(f.aeAlert && f.gbAlert),
    false: (f) => !isAttack(f) && (f.aeAlert || f.gbAlert)
  };

  function matchingFlows() {
    const keep = FILTERS[el.filter.value];
    const query = el.search.value.trim().toLowerCase();
    return state.shown.filter((flow) =>
      keep(flow) && (!query || `${flow.label} ${flow.protocol}`.toLowerCase().includes(query)));
  }

  // A verdict is marked right or wrong against the true label.
  const verdictClass = (flow, alert) => (alert === isAttack(flow) ? "right" : "wrong");

  function createRow(flow) {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.dataset.id = flow.id;
    const cells = [
      ["Flow", flow.id, "num"],
      ["True label", flow.label],
      ["Protocol", flow.protocol],
      ["AE error", error(flow.aeError), "num"],
      ["Autoencoder", verdict(flow.aeAlert), "", verdictClass(flow, flow.aeAlert)],
      ["GB probability", flow.gbProbability.toFixed(3), "num"],
      ["Gradient boosting", verdict(flow.gbAlert), "", verdictClass(flow, flow.gbAlert)]
    ];
    for (const [label, value, cellClass, textClass] of cells) {
      const cell = document.createElement("td");
      cell.dataset.label = label;
      if (cellClass) cell.className = cellClass;
      const text = document.createElement("span");
      text.textContent = value;
      if (textClass) {
        text.className = "verdict " + textClass;
        text.title = textClass === "right" ? "Matches the true label" : "Does not match the true label";
        text.textContent = (textClass === "right" ? "✓ " : "✗ ") + value;
      }
      cell.append(text);
      row.append(cell);
    }
    return row;
  }

  // Existing rows are reused, so focus and clicks survive the replay updates.
  function renderTable() {
    const matches = matchingFlows();
    const visible = matches.slice(0, Number(el.limit.value));
    const wanted = new Set(visible.map((flow) => flow.id));

    for (const [id, row] of rowCache) {
      if (!wanted.has(id)) {
        row.remove();
        rowCache.delete(id);
      }
    }

    visible.forEach((flow, index) => {
      let row = rowCache.get(flow.id);
      if (!row) {
        row = createRow(flow);
        rowCache.set(flow.id, row);
      }
      row.setAttribute("aria-selected", String(selected === flow));
      if (el.rows.children[index] !== row) el.rows.insertBefore(row, el.rows.children[index] || null);
    });

    el.tableEmpty.hidden = visible.length > 0;
    el.tableEmpty.textContent = state.shown.length ? "No flows match the filter or search." : "No flows replayed yet.";
    el.tableNote.textContent = visible.length
      ? `Showing ${count(visible.length)} of ${count(matches.length)} matching flows, latest first.`
      : "";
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
      ["Flow", selected.id],
      ["True label", selected.label],
      ["Protocol", selected.protocol],
      ["Duration", count(selected.duration) + " µs"],
      ["Forward packets", count(selected.fwdPackets)],
      ["Backward packets", count(selected.bwdPackets)],
      ["Forward bytes", count(selected.fwdBytes)],
      ["Backward bytes", count(selected.bwdBytes)],
      ["Autoencoder", `${verdict(selected.aeAlert)} (error ${error(selected.aeError)}, threshold ${error(RESULTS.threshold)})`],
      ["Gradient boosting", `${verdict(selected.gbAlert)} (attack probability ${selected.gbProbability.toFixed(3)})`]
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
    selected = state.shown.find((flow) => flow.id === Number(row.dataset.id)) || null;
    showDetails();
    renderTable();
  }

  function closeDetails() {
    selected = null;
    showDetails();
    renderTable();
  }

  /* ---------- Full test set results ---------- */
  function addRow(body, values) {
    const row = document.createElement("tr");
    values.forEach((value, i) => {
      const cell = document.createElement("td");
      cell.dataset.label = body.closest("table").tHead.rows[0].cells[i].textContent;
      if (i) cell.className = "num";
      cell.textContent = value;
      row.append(cell);
    });
    body.append(row);
  }

  function renderResults() {
    byId("notice").textContent =
      `A replay of ${count(FLOWS.length)} flows picked at random from the CICIDS2017 test set, with the ` +
      "predictions both models made for them. It is not live traffic, and the order is not the order of capture.";
    byId("results-note").textContent =
      "Measured on every test flow, not only the replayed sample. The test set was not used for training.";
    byId("parameters").textContent = count(RESULTS.parameters);
    byId("threshold").textContent = error(RESULTS.threshold);
    byId("test-rows").textContent = count(RESULTS.testRows);
    byId("test-attacks").textContent = count(RESULTS.testAttacks);

    const [ae, gb] = RESULTS.models;
    for (const [name, key] of [["Precision", "precision"], ["Recall", "recall"],
      ["F1 score", "f1"], ["False positive rate", "falsePositiveRate"]]) {
      addRow(byId("metrics"), [name, percent(ae[key]), percent(gb[key])]);
    }
    for (const attack of RESULTS.perAttack) {
      addRow(byId("per-attack"),
        [attack.label, count(attack.rows), percent(attack.autoencoder), percent(attack.gradientBoosting)]);
    }
  }

  /* ---------- Chart ---------- */
  const PAD = { left: 34, right: 10, top: 10, bottom: 22 };
  const SERIES = [["attacks", "--attack"], ["ae", "--ae"], ["gb", "--gb"]];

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
    const peak = Math.max(1, ...points.flatMap((p) => SERIES.map(([key]) => p[key])));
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
    for (const [key, name] of SERIES) {
      if (!points.length) break;
      ctx.strokeStyle = ctx.fillStyle = color(name);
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
      el.tooltip.textContent =
        `Up to flow ${count(hovered.end)} | Attacks: ${hovered.attacks} | AE: ${hovered.ae} | GB: ${hovered.gb}`;
      const left = x(hoverIndex) - el.tooltip.offsetWidth / 2;
      el.tooltip.style.left = Math.max(0, Math.min(left, width - el.tooltip.offsetWidth)) + "px";
    }
  }

  function onChartPointer(event) {
    const total = state.history.length;
    if (!total) return;
    const bounds = el.canvas.getBoundingClientRect();
    const plotWidth = bounds.width - PAD.left - PAD.right;
    const slot = Math.round((event.clientX - bounds.left - PAD.left) / plotWidth * (CHART_POINTS - 1));
    hoverIndex = Math.max(0, Math.min(total - 1, slot - (CHART_POINTS - total)));
    drawChart();
  }

  /* ---------- Events ---------- */
  el.start.addEventListener("click", start);
  el.stop.addEventListener("click", pause);
  el.reset.addEventListener("click", reset);
  el.filter.addEventListener("change", renderTable);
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

  renderResults();
  render();
})();
