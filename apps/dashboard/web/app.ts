// Securitai Security dashboard client (TypeScript source).
//
// Compile to the embedded asset:
//   npx tsc app.ts --target es2020 --module es2020 --outFile app.js
// (or copy the body unchanged; the logic uses no TS-only runtime features).
//
// The token arrives in the URL fragment, is moved into sessionStorage, and the
// fragment is removed so the token never reaches the server, a log or a
// Referer header.

type Detection = {
  decided_at: number;
  decision: string;
  risk_score: number;
  confidence: number;
  reason: string;
};

type Incident = {
  title: string;
  severity: string;
  status: string;
  event_count: number;
  last_seen: number;
};

type QuarantineEntry = {
  quarantined_at: number;
  original_path: string;
  sha256: string;
  restored_at: number | null;
};

type Status = {
  tier: string;
  blocked: number;
  held: number;
  allowed: number;
  rules_total: number;
  storage: { incidents: number };
  enforcement: string;
  license?: { state?: string };
};


type TriageCounts = {
  observe: number;
  review: number;
  deterministic: number;
};

type TriageItem = {
  detection_id: string;
  decided_at: number;
  event_type: string;
  summary: string;
  decision: string;
  tier: string;
  model_only: boolean;
  block_gate: boolean;
  block_ready: boolean;
  evidence_classes: string[];
  review_required: boolean;
  risk_score: number;
  confidence: number;
  analysis_source: string;
  matched_rule_ids: string[];
  recommended_action: string;
  feedback_label: string | null;
};

type ReviewQueueReport = {
  generated_at: number;
  total: number;
  counts: TriageCounts;
  items: TriageItem[];
};

type JudgmentCard = {
  detection_id: string;
  decided_at: number;
  decision: string;
  tier: { tier: string; model_only: boolean; block_gate: boolean } | string;
  risk_score: number;
  confidence: number;
  uncertainty: number;
  analysis_source: string;
  analysis_status: string;
  matched_rule_ids: string[];
  reason: string;
  evidence: unknown[];
  event_type: string;
  event_summary: string;
  source_grounding?: unknown;
  audit_entries: number;
  recommended_action: string;
  review_steps: string[];
  block_readiness?: {
    eligible: boolean;
    evidence_classes: string[];
    note: string;
  } | null;
  feedback?: { label: string; analyst: string; note: string; created_at: number } | null;
};

type TransactionSummary = {
  transaction_id: string;
  started_at: number;
  completed_at: number | null;
  client_addr: string;
  mode: string;
  tls_mode: string;
  host: string;
  port: number;
  status: string;
  request_decision: string | null;
  response_decision: string | null;
  request_risk: number | null;
  response_risk: number | null;
  latency_ms: number | null;
  error: string | null;
  bytes_in: number;
  bytes_out: number;
};

type TransactionOverview = {
  transactions: number;
  blocked: number;
  held: number;
  tunneled: number;
  stored_bodies: number;
};

type TrafficResponse = {
  overview: TransactionOverview;
  transactions: TransactionSummary[];
};

type HttpMessage = {
  direction: string;
  head_line: string;
  headers: [string, string][];
  body_size: number;
  body_truncated: boolean;
};

type ModelInference = {
  model_id: string;
  model_version: string | null;
  direction: string;
  label: string | null;
  risk_score: number | null;
  confidence: number | null;
  ood: boolean;
  applicable: boolean;
  processing_us: number | null;
  error: string | null;
};

type TransactionDetail = {
  transaction: TransactionSummary;
  messages: HttpMessage[];
  inferences: ModelInference[];
};

type ModelEntry = {
  model_id: string;
  role: string;
  engine: string;
  available: boolean;
  unavailable_reason: string | null;
  weight: number;
  max_recommendation: string;
  directions: string[];
  reason: string;
};

type ModelsReport = {
  available?: boolean;
  reason?: string;
  bundle?: { models: number };
  executable?: number;
  unavailable?: number;
  bundle_dir?: string;
  models?: ModelEntry[];
};

type ActionArgSpec = {
  name: string;
  flag: string;
  kind: string;
  about: string | null;
  required: boolean;
  multiple: boolean;
  default: string | null;
  choices: string[];
  value_name: string | null;
  index: number | null;
};

type ActionSpec = {
  name: string;
  path: string[];
  about: string;
  about_ko: string | null;
  long_about: string | null;
  long_running: boolean;
  args: ActionArgSpec[];
};

type ProcessSummary = {
  id: string;
  action: string;
  command: string;
  executable?: string | null;
  pid: number | null;
  started_at: number;
  status: string;
  source?: string;
  managed?: boolean;
  output_lines: number;
};

const TOKEN_KEY = "securitai.dashboard.token";
const TABS = ["overview", "traffic", "triage", "detail", "models", "actions"];

function bootstrapToken(): string | null {
  const params = new URLSearchParams(location.hash.replace(/^#/, ""));
  if (params.has("token")) {
    sessionStorage.setItem(TOKEN_KEY, params.get("token") ?? "");
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem(TOKEN_KEY);
}

const token = bootstrapToken();
const banner = document.getElementById("banner") as HTMLParagraphElement;
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab"));
const state: {
  tab: string;
  selected: string | null;
  judgment: string | null;
  filter: { host: string; decision: string; status: string };
} = {
  tab: "overview",
  selected: null,
  judgment: null,
  filter: { host: "", decision: "", status: "" },
};

function setBanner(message: string, isError = false): void {
  banner.textContent = message;
  banner.classList.toggle("error", isError);
}

async function api<T>(path: string): Promise<T> {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token ?? ""}` },
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`${path} → HTTP ${response.status}`);
  }
  return (await response.json()) as T;
}

function formatTime(milliseconds: number | null | undefined): string {
  if (!milliseconds) return "—";
  return new Date(milliseconds).toLocaleString();
}

function fillRow(
  row: HTMLTableRowElement,
  values: (string | number | null | undefined)[],
  mono = false
): void {
  row.replaceChildren();
  for (const value of values) {
    const cell = document.createElement("td");
    if (mono) cell.className = "mono";
    cell.textContent = value === null || value === undefined ? "—" : String(value);
    row.append(cell);
  }
}

function setText(id: string, value: string | number | undefined): void {
  const node = document.getElementById(id);
  if (node) node.textContent = String(value);
}

function emptyRow(columns: number, message: string): HTMLTableRowElement {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = message;
  row.append(cell);
  return row;
}

function addMeta(
  parent: HTMLElement,
  label: string,
  value: string | number | null | undefined,
  mono = false
): void {
  const wrapper = document.createElement("div");
  const term = document.createElement("dt");
  term.textContent = label;
  const detail = document.createElement("dd");
  detail.textContent = value === null || value === undefined ? "—" : String(value);
  if (mono) detail.className = "mono";
  wrapper.append(term, detail);
  parent.append(wrapper);
}

function decisionText(
  decision: string | null,
  risk: number | null | undefined
): string {
  if (!decision) return "—";
  if (risk === null || risk === undefined) return decision;
  return `${decision} (${Number(risk).toFixed(2)})`;
}

function colorDecision(cell: Element | undefined, decision: string | null): void {
  if (!cell) return;
  if (decision) (cell as HTMLElement).className = `decision-${decision}`;
}

function showTab(name: string | undefined): void {
  if (!name || !TABS.includes(name)) return;
  state.tab = name;
  for (const button of tabButtons) {
    button.classList.toggle("active", button.dataset.tab === name);
  }
  for (const tab of TABS) {
    const panel = document.getElementById(`panel-${tab}`);
    if (panel) panel.hidden = tab !== name;
  }
  void loadTab();
}

async function loadTab(): Promise<void> {
  if (!token) {
    setBanner("토큰이 없습니다. 터미널에서 `securitai dashboard run`이 출력한 주소로 접속하세요.", true);
    return;
  }
  try {
    if (state.tab === "overview") await loadOverview();
    else if (state.tab === "traffic") await loadTraffic();
    else if (state.tab === "triage") await loadTriage();
    else if (state.tab === "detail") await loadDetail();
    else if (state.tab === "models") await loadModels();
    else if (state.tab === "actions") await loadActions();
  } catch (error) {
    setBanner(`불러오기 실패: ${(error as Error).message}`, true);
  }
}

async function loadOverview(): Promise<void> {
  const [status, events, incidents, quarantine, diagnostics] = await Promise.all([
    api<Status>("/api/status"),
    api<{ detections: Detection[] }>("/api/events?limit=25"),
    api<Incident[]>("/api/incidents?limit=25"),
    api<QuarantineEntry[]>("/api/quarantine?limit=25"),
    api<Record<string, unknown>>("/api/diagnostics"),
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

  const detectionBody = document.getElementById("detections") as HTMLTableSectionElement;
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

  const incidentBody = document.getElementById("incidents") as HTMLTableSectionElement;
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

  const quarantineBody = document.getElementById("quarantine") as HTMLTableSectionElement;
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


function selectJudgment(id: string): void {
  state.judgment = id;
  void loadJudgmentCard();
}

async function loadTriage(): Promise<void> {
  const data = await api<ReviewQueueReport>("/api/triage?limit=50");
  setText("triage-total", data.total);
  setText("triage-review", data.counts.review);
  setText("triage-deterministic", data.counts.deterministic);
  setText("triage-observe", data.counts.observe);
  const body = document.getElementById("triage-rows") as HTMLTableSectionElement;
  body.replaceChildren();
  if (data.items.length === 0) {
    body.append(emptyRow(8, "검토할 항목이 없습니다. 이벤트가 평가되면 여기에 표시됩니다."));
    return;
  }
  for (const item of data.items) {
    const row = document.createElement("tr");
    row.className = "clickable";
    row.tabIndex = 0;
    row.title = "판결 카드 보기";
    fillRow(row, [
      formatTime(item.decided_at),
      item.decision,
      item.tier,
      Number(item.risk_score).toFixed(2),
      item.event_type,
      item.summary,
      `${item.recommended_action}${item.block_gate ? " [게이트 차단]" : item.block_ready ? " [차단 준비]" : ""}`,
      item.feedback_label ?? "—",
    ]);
    colorDecision(row.children[1], item.decision);
    const open = () => selectJudgment(item.detection_id);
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

async function loadJudgmentCard(): Promise<void> {
  const empty = document.getElementById("card-empty") as HTMLParagraphElement;
  const content = document.getElementById("card-content") as HTMLDivElement;
  if (!state.judgment) {
    empty.hidden = false;
    content.hidden = true;
    return;
  }
  const card = await api<JudgmentCard>(
    `/api/judgment/${encodeURIComponent(state.judgment)}`
  );
  empty.hidden = true;
  content.hidden = false;
  const meta = document.getElementById("card-meta") as HTMLElement;
  meta.replaceChildren();
  addMeta(meta, "탐지 ID", card.detection_id, true);
  addMeta(meta, "시각", formatTime(card.decided_at));
  addMeta(meta, "결정", card.decision);
  const tier = typeof card.tier === "string" ? card.tier : card.tier.tier;
  addMeta(
    meta,
    "등급",
    typeof card.tier === "string"
      ? tier
      : `${tier}${card.tier.block_gate ? " · block gate" : ""}`
  );
  addMeta(meta, "위험도", Number(card.risk_score).toFixed(2));
  addMeta(meta, "신뢰도", Number(card.confidence).toFixed(2));
  addMeta(meta, "불확실성", Number(card.uncertainty).toFixed(2));
  addMeta(meta, "분석 출처", card.analysis_source);
  addMeta(meta, "규칙", card.matched_rule_ids.join(", ") || "없음");
  addMeta(meta, "권고", card.recommended_action);
  addMeta(
    meta,
    "블록 게이트",
    card.block_readiness
      ? `${card.block_readiness.eligible ? "준비됨" : "미충족"} · ${card.block_readiness.evidence_classes.join(", ") || "증거 없음"}`
      : "—"
  );
  addMeta(meta, "이벤트", `${card.event_type}: ${card.event_summary}`);
  const detail = document.getElementById("card-detail") as HTMLPreElement;
  detail.textContent = JSON.stringify(
    {
      reason: card.reason,
      evidence: card.evidence,
      review_steps: card.review_steps,
      source_grounding: card.source_grounding ?? null,
      block_readiness: card.block_readiness ?? null,
      feedback: card.feedback ?? null,
    },
    null,
    2
  );
  if (card.feedback) {
    const label = document.getElementById("feedback-label") as HTMLSelectElement;
    label.value = card.feedback.label;
    const analyst = document.getElementById("feedback-analyst") as HTMLInputElement;
    if (!analyst.value) analyst.value = card.feedback.analyst;
    const note = document.getElementById("feedback-note") as HTMLInputElement;
    note.value = card.feedback.note;
  }
}

async function loadTraffic(): Promise<void> {
  const params = new URLSearchParams({ limit: "50" });
  if (state.filter.host) params.set("host", state.filter.host);
  if (state.filter.decision) params.set("decision", state.filter.decision);
  if (state.filter.status) params.set("status", state.filter.status);

  const data = await api<TrafficResponse>(`/api/transactions?${params.toString()}`);
  setText("t-card-total", data.overview.transactions);
  setText("t-card-blocked", data.overview.blocked);
  setText("t-card-held", data.overview.held);
  setText("t-card-tunneled", data.overview.tunneled);
  setText("t-card-bodies", data.overview.stored_bodies);

  const body = document.getElementById("transactions") as HTMLTableSectionElement;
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

function selectTransaction(id: string): void {
  state.selected = id;
  showTab("detail");
}

async function loadDetail(): Promise<void> {
  const empty = document.getElementById("detail-empty") as HTMLParagraphElement;
  const content = document.getElementById("detail-content") as HTMLDivElement;
  if (!state.selected) {
    empty.hidden = false;
    empty.textContent = "트래픽 탭에서 트랜잭션을 선택하세요.";
    content.hidden = true;
    return;
  }

  const data = await api<TransactionDetail>(
    `/api/transactions/${encodeURIComponent(state.selected)}`
  );
  const transaction = data.transaction;
  if (!transaction) throw new Error("트랜잭션을 찾을 수 없습니다");

  empty.hidden = true;
  content.hidden = false;

  const meta = document.getElementById("detail-meta") as HTMLElement;
  meta.replaceChildren();
  addMeta(meta, "ID", transaction.transaction_id, true);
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

  const messagesBody = document.getElementById("detail-messages") as HTMLTableSectionElement;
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

  const inferenceBody = document.getElementById("detail-inferences") as HTMLTableSectionElement;
  inferenceBody.replaceChildren();
  if (data.inferences.length === 0) {
    inferenceBody.append(emptyRow(7, "이 트랜잭션에 기록된 모델 추론이 없습니다."));
  } else {
    for (const inference of data.inferences) {
      const notes: string[] = [];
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

async function loadModels(): Promise<void> {
  const report = await api<ModelsReport>("/api/models");
  const note = document.getElementById("model-note") as HTMLParagraphElement;
  const body = document.getElementById("models") as HTMLTableSectionElement;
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

let actionCatalog: ActionSpec[] | null = null;
let actionSpec: ActionSpec | null = null;

async function post<T>(path: string, payload: unknown): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token ?? ""}`,
      "Content-Type": "application/json",
      "X-Securitai-Csrf": "1",
    },
    cache: "no-store",
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `${path} → HTTP ${response.status}`);
  }
  return data as T;
}

let catalogPromise: Promise<void> | null = null;

async function ensureCatalog(): Promise<void> {
  if (actionCatalog) return;
  if (!catalogPromise) {
    catalogPromise = api<{ actions: ActionSpec[] }>("/api/actions")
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

async function loadActions(): Promise<void> {
  await ensureCatalog();
  await loadProcesses();
}

function renderActionList(): void {
  const list = document.getElementById("action-list") as HTMLElement;
  if (!actionCatalog) return;
  const search = document.getElementById("action-search") as HTMLInputElement;
  const query = search.value.trim().toLowerCase();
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

function renderField(arg: ActionArgSpec): HTMLElement {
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

  let input: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
  if (arg.choices && arg.choices.length > 0) {
    const select = document.createElement("select");
    if (!arg.required) {
      const blank = document.createElement("option");
      blank.value = "";
      blank.textContent = "—";
      select.append(blank);
    }
    for (const choice of arg.choices) {
      const option = document.createElement("option");
      option.value = choice;
      option.textContent = choice;
      select.append(option);
    }
    input = select;
  } else if (arg.multiple) {
    input = document.createElement("textarea");
  } else {
    const text = document.createElement("input");
    text.type = "text";
    input = text;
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

function selectAction(name: string): void {
  actionSpec = (actionCatalog || []).find((action) => action.name === name) || null;
  if (state.tab !== "actions") showTab("actions");
  renderActionList();
  const form = document.getElementById("action-form") as HTMLFormElement;
  const title = document.getElementById("action-title") as HTMLElement;
  const about = document.getElementById("action-about") as HTMLElement;
  const fields = document.getElementById("action-fields") as HTMLElement;
  const result = document.getElementById("action-result") as HTMLElement;
  const error = document.getElementById("action-error") as HTMLElement;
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
  const background = document.getElementById("action-background") as HTMLInputElement;
  background.checked = false;
  if (background.parentElement) background.parentElement.hidden = !actionSpec.long_running;
}

function collectParams(): Record<string, unknown> {
  const params: Record<string, unknown> = {};
  const nodes = document.querySelectorAll<HTMLElement>("#action-fields [data-arg]");
  for (const node of Array.from(nodes)) {
    const arg = (actionSpec?.args || []).find((item) => item.name === node.dataset.arg);
    if (!arg) continue;
    if (arg.kind === "flag") {
      params[arg.name] = (node as HTMLInputElement).checked;
      continue;
    }
    const value = (node as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement).value;
    if (arg.multiple) {
      const items = value
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      if (items.length > 0) params[arg.name] = items;
    } else if (value !== "") {
      params[arg.name] = value;
    }
  }
  return params;
}

async function loadProcesses(): Promise<void> {
  const data = await api<{ processes: ProcessSummary[] }>("/api/processes");
  const body = document.getElementById("processes") as HTMLTableSectionElement;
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
          setBanner((error as Error).message, true);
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

async function showProcess(id: string): Promise<void> {
  const data = await api<{ process: ProcessSummary; output: string[] }>(
    `/api/processes/${encodeURIComponent(id)}`
  );
  const node = document.getElementById("process-output") as HTMLElement;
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

type ActionResultEnvelope = {
  action?: string;
  argv?: string[];
  background?: boolean;
  error?: string;
  result?: {
    stdout?: string;
    stderr?: string;
    exit_code?: number | null;
    duration_ms?: number;
    process?: ProcessSummary;
  };
};

function renderActionResult(response: ActionResultEnvelope): string {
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

(document.getElementById("action-search") as HTMLInputElement).addEventListener(
  "input",
  renderActionList
);
(document.getElementById("action-form") as HTMLFormElement).addEventListener(
  "submit",
  async (event: Event) => {
    event.preventDefault();
    if (!actionSpec) return;
    const error = document.getElementById("action-error") as HTMLElement;
    const result = document.getElementById("action-result") as HTMLElement;
    error.hidden = true;
    result.hidden = false;
    result.textContent = "실행 중…";
    try {
      const response = await post<ActionResultEnvelope>("/api/actions", {
        name: actionSpec.name,
        params: collectParams(),
        background: (document.getElementById("action-background") as HTMLInputElement).checked,
      });
      result.textContent = renderActionResult(response);
      await loadProcesses();
    } catch (failure) {
      result.hidden = true;
      error.textContent = (failure as Error).message;
      error.hidden = false;
    }
  }
);

for (const button of tabButtons) {
  button.addEventListener("click", () => showTab(button.dataset.tab));
}


const feedbackForm = document.getElementById("feedback-form") as HTMLFormElement;
feedbackForm.addEventListener("submit", async (event: Event) => {
  event.preventDefault();
  if (!state.judgment) return;
  const error = document.getElementById("feedback-error") as HTMLElement;
  error.hidden = true;
  try {
    await post("/api/feedback", {
      detection_id: state.judgment,
      label: (document.getElementById("feedback-label") as HTMLSelectElement).value,
      analyst: (document.getElementById("feedback-analyst") as HTMLInputElement).value.trim(),
      note: (document.getElementById("feedback-note") as HTMLInputElement).value.trim(),
    });
    await loadJudgmentCard();
    await loadTriage();
  } catch (failure) {
    error.textContent = (failure as Error).message;
    error.hidden = false;
  }
});

const filterForm = document.getElementById("traffic-filter") as HTMLFormElement;
filterForm.addEventListener("submit", (event: Event) => {
  event.preventDefault();
  state.filter.host = (document.getElementById("filter-host") as HTMLInputElement).value.trim();
  state.filter.decision = (document.getElementById("filter-decision") as HTMLSelectElement).value;
  state.filter.status = (document.getElementById("filter-status") as HTMLSelectElement).value;
  void loadTab();
});

void loadTab();
if (token) {
  void ensureCatalog().catch((error) => {
    setBanner(`명령 목록 불러오기 실패: ${(error as Error).message}`, true);
  });
}
setInterval(() => {
  void loadTab();
}, 5000);
