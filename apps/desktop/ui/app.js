// Securitai Security desktop console.
//
// The Tauri backend owns the local dashboard token and exposes only the
// authenticated API through invoke(); the webview never sees the token.

const invoke = window.__TAURI__?.core?.invoke || window.__TAURI_INTERNALS__?.invoke;
const TABS = ["overview", "traffic", "detail", "models", "actions"];
const TAB_LABELS = {
  overview: "개요",
  traffic: "트래픽",
  detail: "상세",
  models: "모델",
  actions: "제어",
};
const banner = document.getElementById("banner");
const lastRefreshed = document.getElementById("last-refreshed");
const toast = document.getElementById("toast");
const tabButtons = Array.from(document.querySelectorAll(".tab"));
const state = {
  tab: "overview",
  selected: null,
  filter: { host: "", decision: "", status: "" },
};
const DEFAULT_ACCENT = "#5bdb70";
const THEME_KEY = "securitai.theme";
const ACCENT_KEY = "securitai.accent";
const ACCENT_PATTERN = /^#[0-9a-f]{6}$/i;

function accentChannels(value) {
  return [
    parseInt(value.slice(1, 3), 16),
    parseInt(value.slice(3, 5), 16),
    parseInt(value.slice(5, 7), 16),
  ];
}

function paintAccent(value, persist = true) {
  if (!ACCENT_PATTERN.test(value || "")) return;
  const accent = value.toLowerCase();
  const [r, g, b] = accentChannels(accent);
  const root = document.documentElement.style;
  root.setProperty("--selection-color", accent);
  root.setProperty("--selection-soft", `rgba(${r}, ${g}, ${b}, 0.12)`);
  root.setProperty("--selection-glow", `rgba(${r}, ${g}, ${b}, 0.08)`);
  root.setProperty("--selection-border", `rgba(${r}, ${g}, ${b}, 0.7)`);
  if (persist) {
    try {
      localStorage.setItem(ACCENT_KEY, accent);
    } catch {
      // The color still applies for this session when storage is unavailable.
    }
  }
  const input = document.getElementById("accent-color");
  if (input) input.value = accent;
  const valueLabel = document.getElementById("accent-value");
  if (valueLabel) valueLabel.textContent = accent.toUpperCase();
  for (const button of document.querySelectorAll("[data-accent]")) {
    const active = button.dataset.accent?.toLowerCase() === accent;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  }
}

function applyTheme(value, persist = true) {
  const theme = value === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = theme;
  if (persist) {
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // Theme still applies for this session when storage is unavailable.
    }
  }
  for (const button of document.querySelectorAll("[data-theme-choice]")) {
    button.setAttribute("aria-pressed", String(button.dataset.themeChoice === theme));
  }
  const label = document.getElementById("theme-label");
  if (label) label.textContent = theme === "dark" ? "다크" : "라이트";
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "dark" ? "#121214" : "#f5f5f7");
}

function syncAppearance() {
  const theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  const accent = getComputedStyle(document.documentElement)
    .getPropertyValue("--selection-color")
    .trim() || DEFAULT_ACCENT;
  applyTheme(theme, false);
  paintAccent(accent, false);
}

function setBanner(message, isError = false) {
  banner.textContent = message;
  banner.classList.toggle("error", isError);
}

function setLastRefreshed() {
  if (!lastRefreshed) return;
  const time = new Date().toLocaleTimeString("ko-KR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  lastRefreshed.textContent = `업데이트 ${time}`;
  lastRefreshed.classList.remove("stale");
}

let toastTimer = null;

function showToast(message) {
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add("visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("visible"), 2200);
}

async function copyText(value) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
    } else {
      const area = document.createElement("textarea");
      area.value = value;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    showToast("클립보드에 복사했습니다");
  } catch {
    showToast("복사하지 못했습니다");
  }
}

function errorText(error) {
  if (typeof error === "string") return error;
  if (error && typeof error.message === "string") return error.message;
  return String(error);
}

async function api(path) {
  if (!invoke) throw new Error("Tauri bridge unavailable");
  try {
    return await invoke("api_get", { path });
  } catch (error) {
    throw new Error(errorText(error));
  }
}

function formatTime(milliseconds) {
  if (!milliseconds) return "—";
  return new Date(milliseconds).toLocaleString();
}

function fillRow(row, values, mono = false) {
  row.replaceChildren();
  for (const value of values) {
    const cell = document.createElement("td");
    if (mono) cell.className = "mono";
    cell.textContent = value === null || value === undefined ? "—" : String(value);
    row.append(cell);
  }
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) node.textContent = String(value);
}

function emptyRow(columns, message) {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = message;
  row.append(cell);
  return row;
}

function addMeta(parent, label, value, mono = false, copyable = false) {
  const wrapper = document.createElement("div");
  const term = document.createElement("dt");
  term.textContent = label;
  const detail = document.createElement("dd");
  detail.textContent = value === null || value === undefined ? "—" : String(value);
  if (mono) detail.className = "mono";
  if (copyable && value !== null && value !== undefined) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-button";
    button.textContent = "복사";
    button.title = `${label} 복사`;
    button.setAttribute("aria-label", `${label} 복사`);
    button.addEventListener("click", () => void copyText(String(value)));
    detail.append(" ", button);
  }
  wrapper.append(term, detail);
  parent.append(wrapper);
}

function decisionText(decision, risk) {
  if (!decision) return "—";
  if (risk === null || risk === undefined) return decision;
  return `${decision} (${Number(risk).toFixed(2)})`;
}

function colorDecision(cell, decision) {
  if (!cell) return;
  if (decision) cell.className = `decision-${decision}`;
}

function showTab(name) {
  if (!TABS.includes(name)) return;
  state.tab = name;
  document.title = `Securitai — ${TAB_LABELS[name]}`;
  for (const button of tabButtons) {
    const active = button.dataset.tab === name;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const tab of TABS) {
    const panel = document.getElementById(`panel-${tab}`);
    if (panel) panel.hidden = tab !== name;
  }
  void loadTab();
}

async function loadTab() {
  try {
    if (state.tab === "overview") await loadOverview();
    else if (state.tab === "traffic") await loadTraffic();
    else if (state.tab === "detail") await loadDetail();
    else if (state.tab === "models") await loadModels();
    else if (state.tab === "actions") await loadActions();
    setLastRefreshed();
  } catch (error) {
    if (lastRefreshed) {
      lastRefreshed.textContent = "업데이트 실패";
      lastRefreshed.classList.add("stale");
    }
    setBanner(`불러오기 실패: ${error.message}`, true);
  }
}

async function loadOverview() {
  const [status, events, incidents, quarantine, diagnostics] = await Promise.all([
    api("/api/status"),
    api("/api/events?limit=25"),
    api("/api/incidents?limit=25"),
    api("/api/quarantine?limit=25"),
    api("/api/diagnostics"),
  ]);

  setText("card-tier", status.tier);
  setText("card-blocked", status.blocked);
  setText("card-held", status.held);
  setText("card-allowed", status.allowed);
  setText("card-rules", status.rules_total);
  setText("card-incidents", status.storage.incidents);
  setBanner(
    `관찰 모드 (${status.enforcement}) · 결정은 기록되지만 운영체제에서 차단되지는 않습니다`
  );

  const detectionBody = document.getElementById("detections");
  detectionBody.replaceChildren();
  if (events.detections.length === 0) {
    detectionBody.append(emptyRow(5, "아직 탐지가 없습니다."));
  } else {
    for (const detection of events.detections) {
      const row = document.createElement("tr");
      fillRow(row, [
        formatTime(detection.decided_at),
        detection.decision,
        detection.risk_score.toFixed(1),
        detection.confidence.toFixed(2),
        detection.reason,
      ]);
      colorDecision(row.children[1], detection.decision);
      detectionBody.append(row);
    }
  }

  const incidentBody = document.getElementById("incidents");
  incidentBody.replaceChildren();
  if (incidents.length === 0) {
    incidentBody.append(emptyRow(5, "인시던트가 없습니다."));
  } else {
    for (const incident of incidents) {
      const row = document.createElement("tr");
      fillRow(row, [
        incident.title,
        incident.severity,
        incident.status,
        incident.event_count,
        formatTime(incident.last_seen),
      ]);
      incidentBody.append(row);
    }
  }

  const quarantineBody = document.getElementById("quarantine");
  quarantineBody.replaceChildren();
  if (quarantine.length === 0) {
    quarantineBody.append(emptyRow(4, "격리된 파일이 없습니다."));
  } else {
    for (const entry of quarantine) {
      const row = document.createElement("tr");
      fillRow(
        row,
        [
          formatTime(entry.quarantined_at),
          entry.original_path,
          entry.sha256.slice(0, 16) + "…",
          entry.restored_at ? formatTime(entry.restored_at) : "미복원",
        ],
        true
      );
      quarantineBody.append(row);
    }
  }

  const diagnosticNode = document.getElementById("diagnostics");
  if (diagnosticNode) diagnosticNode.textContent = JSON.stringify(diagnostics, null, 2);
}

async function loadTraffic() {
  const params = new URLSearchParams({ limit: "50" });
  if (state.filter.host) params.set("host", state.filter.host);
  if (state.filter.decision) params.set("decision", state.filter.decision);
  if (state.filter.status) params.set("status", state.filter.status);

  const data = await api(`/api/transactions?${params.toString()}`);
  setText("t-card-total", data.overview.transactions);
  setText("t-card-blocked", data.overview.blocked);
  setText("t-card-held", data.overview.held);
  setText("t-card-tunneled", data.overview.tunneled);
  setText("t-card-bodies", data.overview.stored_bodies);

  const body = document.getElementById("transactions");
  body.replaceChildren();
  if (data.transactions.length === 0) {
    body.append(emptyRow(7, "트랜잭션이 없습니다. 게이트웨이를 거친 요청이 여기에 기록됩니다."));
    return;
  }
  for (const transaction of data.transactions) {
    const row = document.createElement("tr");
    row.className = "clickable";
    row.tabIndex = 0;
    row.title = "상세 보기";
    fillRow(row, [
      formatTime(transaction.started_at),
      `${transaction.host}:${transaction.port}`,
      `${transaction.mode} / ${transaction.tls_mode}`,
      transaction.status,
      decisionText(transaction.request_decision, transaction.request_risk),
      decisionText(transaction.response_decision, transaction.response_risk),
      transaction.latency_ms === null ? "—" : `${transaction.latency_ms} ms`,
    ]);
    colorDecision(row.children[4], transaction.request_decision);
    colorDecision(row.children[5], transaction.response_decision);
    const open = () => selectTransaction(transaction.transaction_id);
    row.addEventListener("click", open);
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        open();
      }
    });
    body.append(row);
  }
}

function selectTransaction(id) {
  state.selected = id;
  showTab("detail");
}

async function loadDetail() {
  const empty = document.getElementById("detail-empty");
  const content = document.getElementById("detail-content");
  if (!state.selected) {
    empty.hidden = false;
    empty.textContent = "트래픽 탭에서 트랜잭션을 선택하세요.";
    content.hidden = true;
    return;
  }

  const data = await api(`/api/transactions/${encodeURIComponent(state.selected)}`);
  const transaction = data.transaction;
  if (!transaction) throw new Error("트랜잭션을 찾을 수 없습니다");

  empty.hidden = true;
  content.hidden = false;

  const meta = document.getElementById("detail-meta");
  meta.replaceChildren();
  addMeta(meta, "ID", transaction.transaction_id, true, true);
  addMeta(meta, "호스트", `${transaction.host}:${transaction.port}`);
  addMeta(meta, "모드", `${transaction.mode} / ${transaction.tls_mode}`);
  addMeta(meta, "상태", transaction.status);
  addMeta(meta, "클라이언트", transaction.client_addr, true);
  addMeta(meta, "시작", formatTime(transaction.started_at));
  addMeta(meta, "완료", formatTime(transaction.completed_at));
  addMeta(meta, "지연", transaction.latency_ms === null ? "—" : `${transaction.latency_ms} ms`);
  addMeta(
    meta,
    "요청 결정",
    decisionText(transaction.request_decision, transaction.request_risk)
  );
  addMeta(
    meta,
    "응답 결정",
    decisionText(transaction.response_decision, transaction.response_risk)
  );
  addMeta(meta, "바이트", `수신 ${transaction.bytes_in} / 송신 ${transaction.bytes_out}`);
  if (transaction.error) addMeta(meta, "오류", transaction.error);

  const messagesBody = document.getElementById("detail-messages");
  messagesBody.replaceChildren();
  if (data.messages.length === 0) {
    messagesBody.append(emptyRow(4, "기록된 메시지가 없습니다(터널이거나 응답 전에 종료됨)."));
  } else {
    for (const message of data.messages) {
      const row = document.createElement("tr");
      const direction = document.createElement("td");
      direction.className = "mono";
      direction.textContent = message.direction === "request" ? "요청" : "응답";
      const head = document.createElement("td");
      head.className = "mono";
      head.textContent = message.head_line;
      const body = document.createElement("td");
      body.className = "mono";
      body.textContent = message.body_size
        ? `${message.body_size} B${message.body_truncated ? " (잘림)" : ""}`
        : "본문 없음";
      const headers = document.createElement("td");
      const details = document.createElement("details");
      details.className = "headers";
      const summary = document.createElement("summary");
      summary.textContent = `헤더 ${message.headers.length}개`;
      const pre = document.createElement("pre");
      pre.textContent =
        message.headers.map(([name, value]) => `${name}: ${value}`).join("\n") || "(없음)";
      details.append(summary, pre);
      headers.append(details);
      row.append(direction, head, body, headers);
      messagesBody.append(row);
    }
  }

  const inferenceBody = document.getElementById("detail-inferences");
  inferenceBody.replaceChildren();
  if (data.inferences.length === 0) {
    inferenceBody.append(emptyRow(7, "이 트랜잭션에 기록된 모델 추론이 없습니다."));
  } else {
    for (const inference of data.inferences) {
      const notes = [];
      if (!inference.applicable) notes.push("방향 미적용");
      if (inference.ood) notes.push("OOD");
      if (inference.processing_us !== null && inference.processing_us !== undefined) {
        notes.push(`${inference.processing_us}µs`);
      }
      if (inference.error) notes.push(inference.error);
      const row = document.createElement("tr");
      fillRow(row, [
        inference.model_version
          ? `${inference.model_id} (${inference.model_version})`
          : inference.model_id,
        inference.direction === "request" ? "요청" : "응답",
        inference.label,
        inference.risk_score === null ? "—" : Number(inference.risk_score).toFixed(3),
        inference.confidence === null ? "—" : Number(inference.confidence).toFixed(3),
        inference.applicable ? "적용" : "미적용",
        notes.join(" · ") || "—",
      ]);
      if (!inference.error) colorDecision(row.children[5], inference.applicable ? "allow" : "hold");
      inferenceBody.append(row);
    }
  }
}

async function loadModels() {
  const report = await api("/api/models");
  const note = document.getElementById("model-note");
  const body = document.getElementById("models");
  body.replaceChildren();

  if (report.available === false) {
    setText("m-card-models", "—");
    setText("m-card-executable", "—");
    setText("m-card-unavailable", "—");
    note.textContent = `번들을 사용할 수 없습니다: ${report.reason || "알 수 없는 이유"}`;
    body.append(
      emptyRow(8, "모델 번들이 구성되지 않았습니다. SECURITAI_NEXUS_BUNDLE을 설정한 뒤 대시보드를 다시 실행하세요.")
    );
    return;
  }

  const models = report.models || [];
  setText("m-card-models", report.bundle ? report.bundle.models : models.length);
  setText("m-card-executable", report.executable);
  setText("m-card-unavailable", report.unavailable);
  note.textContent = report.bundle_dir ? `번들 경로: ${report.bundle_dir}` : "";

  if (models.length === 0) {
    body.append(emptyRow(8, "보고된 모델이 없습니다."));
    return;
  }
  for (const model of models) {
    const row = document.createElement("tr");
    fillRow(row, [
      model.model_id,
      model.role,
      model.engine,
      model.available ? "실행 가능" : "사용 불가",
      (model.directions || []).join(", ") || "—",
      typeof model.weight === "number" ? model.weight.toFixed(3) : model.weight,
      model.max_recommendation,
      model.available ? model.reason : model.unavailable_reason || model.reason,
    ]);
    colorDecision(row.children[3], model.available ? "allow" : "block");
    body.append(row);
  }
}

let actionCatalog = null;
let actionSpec = null;

async function post(path, payload) {
  if (!invoke) throw new Error("Tauri bridge unavailable");
  try {
    return await invoke("api_post", { path, payload });
  } catch (error) {
    throw new Error(errorText(error));
  }
}

let catalogPromise = null;

async function ensureCatalog() {
  if (actionCatalog) return;
  if (!catalogPromise) {
    catalogPromise = api("/api/actions")
      .then((data) => {
        actionCatalog = data.actions || [];
        renderActionList();
      })
      .catch((error) => {
        catalogPromise = null;
        throw error;
      });
  }
  await catalogPromise;
}

async function loadActions() {
  await ensureCatalog();
  await loadProcesses();
}

function renderActionList() {
  const list = document.getElementById("action-list");
  if (!actionCatalog) return;
  const query = document.getElementById("action-search").value.trim().toLowerCase();
  list.replaceChildren();
  const matches = actionCatalog.filter(
    (action) =>
      !query ||
      action.name.toLowerCase().includes(query) ||
      (action.about || "").toLowerCase().includes(query)
  );
  if (matches.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "일치하는 명령이 없습니다.";
    list.append(empty);
    return;
  }
  for (const action of matches) {
    const button = document.createElement("button");
    button.type = "button";
    button.className =
      "action-item" + (actionSpec && actionSpec.name === action.name ? " active" : "");
    const group = document.createElement("span");
    group.className = "action-group";
    group.textContent = action.name.includes(" ") ? action.name.split(" ")[0] : "securitai";
    const name = document.createElement("span");
    name.className = "action-name";
    name.textContent = action.name;
    const about = document.createElement("span");
    about.className = "action-desc";
    about.textContent = action.about_ko || action.about || "";
    button.title = `securitai ${action.name}${action.about ? `\n${action.about}` : ""}`;
    button.append(group, name, about);
    button.addEventListener("click", () => selectAction(action.name));
    list.append(button);
  }
}

function renderField(arg) {
  const wrapper = document.createElement("div");
  const id = `arg-${arg.name}`;
  if (arg.kind === "flag") {
    wrapper.className = "field inline";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.id = id;
    input.dataset.arg = arg.name;
    const label = document.createElement("label");
    label.htmlFor = id;
    label.textContent = `--${arg.flag}`;
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = arg.about || "";
    wrapper.append(input, label, hint);
    return wrapper;
  }

  const label = document.createElement("label");
  label.htmlFor = id;
  const name = arg.kind === "positional" ? arg.value_name || arg.name : `--${arg.flag}`;
  label.textContent =
    name +
    (arg.required ? " (필수)" : "") +
    (arg.multiple ? " (줄바꿈으로 여러 개)" : "");

  let input;
  if (arg.choices && arg.choices.length > 0) {
    input = document.createElement("select");
    if (!arg.required) {
      const blank = document.createElement("option");
      blank.value = "";
      blank.textContent = "—";
      input.append(blank);
    }
    for (const choice of arg.choices) {
      const option = document.createElement("option");
      option.value = choice;
      option.textContent = choice;
      input.append(option);
    }
  } else if (arg.multiple) {
    input = document.createElement("textarea");
  } else {
    input = document.createElement("input");
    input.type = "text";
  }
  input.id = id;
  input.dataset.arg = arg.name;
  if (arg.default) input.value = arg.default;

  wrapper.className = "field";
  wrapper.append(label, input);
  if (arg.about) {
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = arg.about;
    wrapper.append(hint);
  }
  return wrapper;
}

function selectAction(name) {
  actionSpec = (actionCatalog || []).find((action) => action.name === name) || null;
  if (state.tab !== "actions") showTab("actions");
  renderActionList();
  const form = document.getElementById("action-form");
  const title = document.getElementById("action-title");
  const about = document.getElementById("action-about");
  const fields = document.getElementById("action-fields");
  const result = document.getElementById("action-result");
  const error = document.getElementById("action-error");
  error.hidden = true;
  result.hidden = true;
  result.textContent = "";
  if (!actionSpec) {
    title.textContent = "명령을 선택하세요";
    about.textContent = "";
    form.hidden = true;
    return;
  }
  title.textContent = `securitai ${actionSpec.name}`;
  about.textContent = actionSpec.about_ko || actionSpec.about || "";
  about.title = actionSpec.about || "";
  fields.replaceChildren();
  for (const arg of actionSpec.args) fields.append(renderField(arg));
  form.hidden = false;
  const background = document.getElementById("action-background");
  background.checked = false;
  background.parentElement.hidden = !actionSpec.long_running;
}

function collectParams() {
  const params = {};
  for (const node of document.querySelectorAll("#action-fields [data-arg]")) {
    const arg = (actionSpec?.args || []).find((item) => item.name === node.dataset.arg);
    if (!arg) continue;
    if (arg.kind === "flag") {
      params[arg.name] = node.checked;
      continue;
    }
    if (arg.multiple) {
      const items = node.value
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      if (items.length > 0) params[arg.name] = items;
    } else if (node.value !== "") {
      params[arg.name] = node.value;
    }
  }
  return params;
}

async function loadProcesses() {
  const data = await api("/api/processes");
  const body = document.getElementById("processes");
  body.replaceChildren();
  if (!data.processes.length) {
    body.append(emptyRow(5, "실행 중인 프로세스가 없습니다."));
    return;
  }
  for (const process of data.processes) {
    const row = document.createElement("tr");
    row.className = "clickable";
    fillRow(row, [
      formatTime(process.started_at),
      process.action,
      process.pid,
      process.status,
    ]);
    const actions = document.createElement("td");
    const view = document.createElement("button");
    view.type = "button";
    view.className = "link";
    view.textContent = process.managed === false ? "정보" : "출력";
    view.addEventListener("click", (event) => {
      event.stopPropagation();
      void showProcess(process.id);
    });
    actions.append(view);
    if (process.managed !== false) {
      const stop = document.createElement("button");
      stop.type = "button";
      stop.className = "link";
      stop.textContent = "중지";
      stop.addEventListener("click", async (event) => {
        event.stopPropagation();
        try {
          await post(`/api/processes/${encodeURIComponent(process.id)}/stop`, {});
          await loadProcesses();
          await showProcess(process.id);
        } catch (error) {
          setBanner(error.message, true);
        }
      });
      actions.append(document.createTextNode("  "), stop);
    }
    row.append(actions);
    row.addEventListener("click", () => {
      void showProcess(process.id);
    });
    body.append(row);
  }
}

async function showProcess(id) {
  const data = await api(`/api/processes/${encodeURIComponent(id)}`);
  const node = document.getElementById("process-output");
  const process = data.process;
  const commandLine = [process.executable || "securitai", process.command]
    .filter(Boolean)
    .join(" ");
  const detail =
    process.managed === false
      ? "대시보드가 시작하지 않은 프로세스라 출력은 캡처되지 않습니다."
      : data.output.join("\n") || "(출력 없음)";
  node.hidden = false;
  node.textContent =
    `# ${process.action} (${process.status}, pid ${process.pid ?? "—"})\n` +
    `$ ${commandLine}\n\n` +
    detail;
}

function renderActionResult(response) {
  const result = response.result || {};
  const lines = [`$ securitai ${(response.argv || []).join(" ")}`, ""];
  if (result.exit_code !== undefined && result.exit_code !== null) {
    lines.push(`exit ${result.exit_code} · ${result.duration_ms} ms`);
  }
  if (result.process) {
    lines.push(
      `process ${result.process.id} (${result.process.status}, pid ${result.process.pid ?? "—"})`
    );
  }
  const stdout = typeof result.stdout === "string" ? result.stdout.trim() : "";
  if (stdout) {
    lines.push("");
    try {
      lines.push(JSON.stringify(JSON.parse(stdout), null, 2));
    } catch {
      lines.push(stdout);
    }
  }
  const stderr = typeof result.stderr === "string" ? result.stderr.trim() : "";
  if (stderr) {
    lines.push("", "stderr:", stderr);
  }
  if (!stdout && !stderr && !result.process) lines.push("(출력 없음)");
  return lines.join("\n");
}

document.getElementById("action-search").addEventListener("input", renderActionList);
const actionSearch = document.getElementById("action-search");
document.addEventListener("keydown", (event) => {
  const target = event.target;
  const typing =
    target instanceof HTMLElement &&
    (target.matches("input, textarea, select") || target.isContentEditable);

  if ((event.metaKey || event.ctrlKey) && !event.altKey) {
    const index = Number(event.key);
    if (Number.isInteger(index) && index >= 1 && index <= TABS.length) {
      event.preventDefault();
      showTab(TABS[index - 1]);
      return;
    }
  }

  if (event.key === "/" && !typing) {
    event.preventDefault();
    actionSearch.focus();
    actionSearch.select();
    return;
  }

  if (event.key === "Escape" && document.activeElement === actionSearch) {
    if (actionSearch.value) {
      actionSearch.value = "";
      renderActionList();
      showToast("검색을 초기화했습니다");
    } else {
      actionSearch.blur();
    }
  }
});

document.getElementById("action-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!actionSpec) return;
  const error = document.getElementById("action-error");
  const result = document.getElementById("action-result");
  error.hidden = true;
  result.hidden = false;
  result.textContent = "실행 중…";
  try {
    const response = await post("/api/actions", {
      name: actionSpec.name,
      params: collectParams(),
      background: document.getElementById("action-background").checked,
    });
    result.textContent = renderActionResult(response);
    await loadProcesses();
  } catch (failure) {
    result.hidden = true;
    error.textContent = failure.message;
    error.hidden = false;
  }
});

for (const button of tabButtons) {
  button.addEventListener("click", () => showTab(button.dataset.tab));
}

syncAppearance();
for (const button of document.querySelectorAll("[data-theme-choice]")) {
  button.addEventListener("click", () => applyTheme(button.dataset.themeChoice));
}
const accentInput = document.getElementById("accent-color");
if (accentInput) {
  accentInput.addEventListener("input", () => paintAccent(accentInput.value));
}
for (const button of document.querySelectorAll("[data-accent]")) {
  button.addEventListener("click", () => paintAccent(button.dataset.accent));
}

const filterForm = document.getElementById("traffic-filter");
filterForm.addEventListener("submit", (event) => {
  event.preventDefault();
  state.filter.host = document.getElementById("filter-host").value.trim();
  state.filter.decision = document.getElementById("filter-decision").value;
  state.filter.status = document.getElementById("filter-status").value;
  void loadTab();
});

async function boot() {
  if (!invoke) {
    setBanner("Tauri bridge unavailable — 앱을 데스크톱 런타임에서 실행하세요.", true);
    return;
  }
  try {
    const info = await invoke("app_info");
    if (!info.ready) {
      setBanner(info.error || "로컬 대시보드를 시작하지 못했습니다.", true);
      return;
    }
    void loadTab();
    void ensureCatalog().catch((error) => {
      setBanner(`명령 목록 불러오기 실패: ${errorText(error)}`, true);
    });
  } catch (error) {
    setBanner(`앱 시작 실패: ${errorText(error)}`, true);
  }
}

void boot();
setInterval(() => {
  void loadTab();
}, 5000);
