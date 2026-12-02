# API 명세

## 1. Rust API

### 1.1 `securitai_core` — 도메인 타입

```rust
use securitai_core::{SecurityEvent, EventSource, EventType, validate_event};

let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
    .with_feature("method", "GET")
    .with_feature("url", "https://example.test/search")
    .with_feature("query", "q=hello");

validate_event(&event)?;           // 유형별 스키마 검증
let json = serde_json::to_string(&event)?;
```

제공: `SecurityEvent`, `Subject`, `EventType`(11종), `EventSource`, `Priority`, `EventId`, `ContextId`, `Severity`, `Recommendation`, `Evidence`, `EngineConfig`, `EnforcementMode`, `RedactionPolicy`, `validation::validate_event`, `hash::{sha256_hex, sha256_file}`.

### 1.2 `securitai_event` — 이벤트 엔진

```rust
use securitai_event::EventEngine;

let engine = EventEngine::new(4_096, 5);           // capacity, dedup window(초)
let outcome = engine.ingest(event).await;          // Accepted | Duplicate | Rejected | QueueFull
let summary = engine.drain(|event| Ok(()), 1_000).await;
let metrics = engine.metrics();                    // 처리 수, 지연 p50/p95, 드롭, 중복
```

`IngestOutcome`은 절대 panic하지 않습니다. `QueueFull`은 드롭 카운터에 반영됩니다.

### 1.3 `securitai_rules` — 규칙 엔진

```rust
use securitai_rules::{RuleSet, load_rules, default_rules};

let rules = RuleSet::new(default_rules()?)?;      // 검증 + 중복 id 거부
let evaluation = rules.evaluate(&event);          // RuleEvaluation { matches, ... }
let conflicts = rules.conflicts();
```

### 1.4 `securitai_risk` — 분석기 trait

```rust
use securitai_risk::{RiskAnalyzer, AnalysisInput, AnalyzerOutput, AnalyzerError};

pub trait RiskAnalyzer: Send + Sync {
    fn id(&self) -> &'static str;
    fn reliability(&self) -> f32 { 1.0 }
    fn is_available(&self) -> bool { true }
    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError>;
}
```

로컬 AI Provider(`securitai_ai::StaticModelAnalyzer`)가 이 trait을 구현합니다. 엔진은 번들이 설정되었고 라이선스가 AI를 허용할 때만 이 분석기를 추가하며, 그 외에는 규칙 분석기만으로 동작합니다.

```rust
use securitai_ai::StaticModelAnalyzer;

let analyzer = StaticModelAnalyzer::load("models/export")?;   // SHA-256 검증 + 레이아웃 검사
let score = analyzer.score_event(&event);                     // label, risk, confidence
assert_eq!(score.probabilities.len(), 14);
```

- `SECURITAI_MODELS_DIR`(또는 CLI `--models`)로 번들 위치를 지정합니다. `EngineConfig.models_dir`이 `None`이면 로드하지 않습니다.
- 별도 NEXUS 번들은 저장소의 `models/nexus`에서 자동 탐색합니다. `SECURITAI_NEXUS_BUNDLE` 또는 전역 CLI 옵션 `--nexus-bundle DIR`은 기본 경로를 덮어씁니다. 전체 NEXUS ONNX 인벤토리는 `manifest.json`에 있으며, `nexus_bundle.json`도 호환됩니다. 현재 proxy는 PE 본문에 A, HTTP 요청 이력에 F만 적용합니다. NEXUS는 `engine/ai`의 legacy `ai-http-static` 번들과 별도입니다. `diagnostics`는 legacy 상태를 `Legacy HTTP classifier (ai-http-static)`로 표시합니다. 따라서 그 상태에 나오는 `SECURITAI_MODELS_DIR` 설정은 legacy bundle에만 적용되며, NEXUS 설정이 아닙니다. proxy 분석에는 유효한 AI entitlement가 필요합니다.
- 모델 신뢰도는 번들의 `scoring.reliability`(0.65)를 따르며, 모델 단독으로는 block 임계값에 도달하지 못합니다.
- HTTP 요청 외 이벤트에는 0점·신뢰도 0을 반환합니다.

### 1.5 `securitai_policy` — 정책과 entitlement

```rust
use securitai_policy::{Policy, PolicyEngine, StaticEntitlement};

let policy = Policy::free_default();
let outcome = PolicyEngine::new().decide(
    &policy,
    &StaticEntitlement::free(),
    &event,
    &assessment,
    evaluation.rule_ids(),
);
// outcome.decision: Allow | AllowAndLog | Hold | Block
```

`Entitlement` trait(`tier`, `has_premium`, `allows_advanced_policy`, `allows_ai_analysis`)은 `licensing::LicensedEntitlement`가 구현합니다. `SecurityEngine::bootstrap`은 저장된 라이선스 캐시를 서명 검증해 등급을 정하고, 캐시가 없으면 Free로 동작합니다. 테스트는 `bootstrap_with_entitlement`로 고정 등급을 주입합니다. `engine.license_state()`가 검증 결과(`premium` / `premium_grace` / `free` / `invalid` / `device_mismatch`)를 노출합니다.

### 1.6 `securitai_storage` — 저장소

```rust
use securitai_storage::Storage;

let storage = Storage::open("/path/securitai.db")?;   // 마이그레이션 자동
storage.record_evaluation(&event, &detection)?;       // 트랜잭션
let stats = storage.stats()?;
let chain = storage.verify_audit_chain()?;
storage.export_json("/path/export.json")?;
```

### 1.7 `securitai_runtime` — 조합 루트

```rust
use securitai_runtime::{SecurityEngine, EngineConfig};

let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir("/path/data"))?;

let result = engine.evaluate(&event)?;        // 동기: 검증→규칙→위험도→정책→저장
let result = engine.scan_file("/path/file")?; // SHA-256 후 동일 파이프라인
let outcome = engine.ingest(event).await;     // 비동기 큐
let summary = engine.process_pending(100).await;
let status = engine.status()?;
let diagnostics = engine.diagnostics()?;
```

`SecurityEngine::bootstrap`은 `enforcement = Enforce`를 거부합니다. `status()`와 `diagnostics()`는 미구현 기능 목록을 항상 포함합니다.

## 2. CLI JSON 출력

모든 구현 명령은 `--json`에서 JSON을 출력합니다.

```bash
seruritai --json status
seruritai --json --db /tmp/demo.db events ingest examples/events/malicious-sqli.json
seruritai --json --db /tmp/demo.db events list --limit 5
seruritai --json --db /tmp/demo.db rules list
seruritai --json --db /tmp/demo.db scan ./README.md
```

`scan`/`evaluate` 결과(`EvaluatedEvent`):

```json
{
  "event": { "event_id": "…", "event_type": "file_modified", "features": { "path": "…", "sha256": "…" } },
  "evaluation": { "inspected_rules": 14, "matches": [ { "rule_id": "…", "risk_score": 82, "action": "block" } ] },
  "assessment": {
    "risk_score": 84.0, "confidence": 0.72, "uncertainty": 0.28,
    "evidence": [ { "origin": "rule:sec.http.sqli", "detail": "…", "weight": 0.84 } ],
    "recommended_action": "block", "analysis_source": "rules", "status": "complete",
    "contributions": [ { "analyzer": "rules", "risk_score": 84.0, "weight": 1.0 } ]
  },
  "outcome": { "decision": "block", "reason": "…", "analysis_failure": false, "matched_rule_ids": ["sec.http.sqli"] },
  "detection_id": "…",
  "tier": "free"
}
```

추가로 구현된 CLI 명령:

| 명령 | 목적 |
|---|---|
| `agent run --watch <dir> [--duration N]` | FSEvents + `ps` 관찰 에이전트(관찰 모드). `--json`은 `AgentSummary` |
| `quarantine add/list/restore/delete` | 수동 격리(복사 + 해시 검증), 복원, 폐기 |
| `incidents [--limit N]` | 사건 그룹 목록(`IncidentRecord`) |
| `proxy run --mode reverse --listen --upstream [--mitm-host HOST] [--duration N]` | HTTP reverse proxy. 기본 HTTPS CONNECT는 불투명 터널이며 지정 호스트에 한해 TLS 종단 검사 가능. block→403, hold→통과·기록 |
| `net dns --listen --upstream [--duration N]` | 로컬 DNS 포워더. block→NXDOMAIN |
| `net connections [--scan]` | TCP 연결 수집(+엔진 평가) |
| `license status/activate/deactivate/issue` | 라이선스 상태·설치·해제·개발 키 발급 |
| `update check/apply/rollback/sign-dev` | 서명 매니페스트 검증, 적용, 롤백 |
| `dashboard run --listen [--duration N]` | loopback 읽기 전용 대시보드 |
| `nexus status/verify [--bundle DIR]` | NEXUS 모델 번들 적용성·무결성·실행 상태 확인 |

종료 코드: `0` 성공, `1` 오류, `3` 이 단계에서 미구현된 명령(현재 CLI 명령 중 해당 없음; 비-macOS `agent service`만 3).

### 1.8 모델 명령

| 명령 | 설명 |
|---|---|
| `model status [--models DIR]` | legacy static HTTP 모델과 NEXUS HTTP 번들의 가용성·실행 게이트 |
| `model score <event.json>` | HTTP 이벤트 1건을 모델로 채점 (라벨, 위험도, 확률 14개) |
| `model verify [--models DIR]` | 저장된 sklearn 기준 출력으로 패리티 재생, 실패 시 종료 코드 1 |
| `nexus status [--bundle DIR]` | 기본 또는 지정 NEXUS 번들의 모델 로드 상태, 적용성, 제한 사항 보고 |
| `nexus verify [--bundle DIR]` | 모델 해시와 실행 가능성 검증, latency 포함. 프록시 피처 어댑터의 학습 parity는 검사하지 않음 |

`model status/score/verify`는 진단 명령이라 라이선스 없이도 동작합니다. legacy static 모델은 번들 설정과 AI entitlement가 있어야 파이프라인에 참여합니다. NEXUS HTTP bundle은 저장소에서 자동 탐색하지만 Premium entitlement에서만 proxy 파이프라인에 로드됩니다.
`nexus status/verify`는 Securitai에 포함된 8개 모델의 번들을 기본으로 사용합니다. 기본 경로보다 `SECURITAI_NEXUS_BUNDLE`, 전역 `--nexus-bundle`, 명령별 `--bundle`이 우선합니다. Premium entitlement에서만 proxy가 자동 로드·실행하며, Free에서는 로드하지 않습니다. HTTP 요청 16개가 쌓인 뒤 F 모델이 적용되며, context 점수만 제공하고 단독 차단은 하지 않습니다. A는 본문이 PE 파일로 파싱될 때만 실행됩니다.

## 3. 로컬 HTTP API — 대시보드 (구현)

`seruritai dashboard run`은 loopback에만 바인딩하는 **읽기 전용** HTTP/1.1 서버입니다.

| 메서드 | 경로 | 인증 | 목적 |
|---|---|---|---|
| GET | `/` , `/index.html` | 없음 | 대시보드 UI |
| GET | `/app.js` | 없음 | 클라이언트(TypeScript에서 컴파일) |
| GET | `/api/health` | 없음 | 준비 상태 확인 |
| GET | `/api/status` | Bearer | `StatusSnapshot` |
| GET | `/api/events?limit=` | Bearer | 이벤트 + 탐지 |
| GET | `/api/incidents?limit=` | Bearer | 사건 그룹 |
| GET | `/api/quarantine?limit=` | Bearer | 격리 목록 |
| GET | `/api/rules` | Bearer | 규칙 목록 |
| GET | `/api/policy` | Bearer | 정책 조회 |
| GET | `/api/diagnostics` | Bearer | 진단 |

보안 계약:

- 토큰은 `<data_dir>/dashboard-token`(0600)에 저장되고, URL **fragment**로 전달되어 서버·로그·`Referer`에 남지 않습니다. 클라이언트는 `sessionStorage`에 보관하고 fragment를 즉시 제거합니다.
- `Host`가 loopback이 아니면 403(DNS rebinding 방어), `Origin`이 loopback이 아니면 403.
- 모든 응답에 `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, CSP.
- **상태를 바꾸는 엔드포인트가 없습니다** → CSRF 표면 없음. 변경은 CLI에서 하며 감사 로그에 기록됩니다.
- 인증 비교는 길이·내용을 상수 시간으로 비교합니다.

## 4. 안정성 계약

| 항목 | 보장 |
|---|---|
| 이벤트 검증 | 잘못된 이벤트는 처리되지 않고 거부되며 카운터에 기록 |
| 큐 포화 | 상한 초과 없음. 저우선 이벤트만 축출되고 드롭 수가 노출됨 |
| 처리 실패 | 재시도 후 dead-letter로 이동, 파이프라인은 계속 진행 |
| DB 오류 | 평가 결과는 저장 실패로 반환되며, 다음 이벤트 처리는 계속 가능 |
| 정책 변경 | 변경 전 검증 + 감사 로그 기록 |
| 엔진 모드 | `enforce` 요청은 부트스트랩 단계에서 거부 |
