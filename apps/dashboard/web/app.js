// Seruritai Security dashboard client (compiled from app.ts).
//
// The token arrives in the URL fragment, is moved into sessionStorage, and the
// fragment is removed so the token never reaches the server, a log or a
// Referer header.

const TOKEN_KEY = "seruritai.dashboard.token";

function bootstrapToken() {
  const params = new URLSearchParams(location.hash.replace(/^#/, ""));
  if (params.has("token")) {
    sessionStorage.setItem(TOKEN_KEY, params.get("token") ?? "");
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem(TOKEN_KEY);
}

const token = bootstrapToken();
const banner = document.getElementById("banner");

function setBanner(message, isError = false) {
  banner.textContent = message;
  banner.classList.toggle("error", isError);
}

async function api(path) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token ?? ""}` },
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`${path} → HTTP ${response.status}`);
  }
  return await response.json();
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
    cell.textContent = value === null ? "—" : String(value);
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

async function refresh() {
  if (!token) {
    setBanner("토큰이 없습니다. 터미널에서 `seruritai dashboard run`이 출력한 주소로 접속하세요.", true);
    return;
  }
  try {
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
        row.children[1].className = `decision-${detection.decision}`;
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
  } catch (error) {
    setBanner(`불러오기 실패: ${error.message}`, true);
  }
}

void refresh();
setInterval(() => {
  void refresh();
}, 5000);
