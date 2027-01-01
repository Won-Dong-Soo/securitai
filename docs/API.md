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

- Premium 엔진은 `SECURITAI_MODELS_DIR`(또는 CLI `--models`)가 없으면 기본 위치의 정적 AI/NEXUS 번들을 자동으로 찾아 로드합니다. `--no-ai`(또는 `SECURITAI_NO_AI=1`)를 명시해야 규칙 전용으로 실행됩니다.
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

`engine.zeroday_posture()`는 6개 불변 조건 계층(`InvariantLayer`)과 지표(`ZeroDayMetrics`)를 반환합니다. `engine.self_check()`는 `evaluate_with`로 프로브 10건을 평가한 `SelfCheckReport`를 반환하며 이벤트·탐지·감사 로그를 쓰지 않습니다. `engine.zero_day_active()`는 내장 제로데이 6단계 하이브리드 모델(`ai-zeroday`, sparse n-gram + 구조화 MLP, hold 전용)의 로드 여부를 반환합니다. `engine.enable_source_context(context)`는 로컬 앱 소스 접지 분석기(`source-context`, reliability 0.50, hold 전용)를 붙이고 `engine.source_context()`/`source_context_active()`로 조회합니다. `SourceContext::analyze(path)`와 `SourceContext::from_listener_port(port)`가 스캔·탐색을 제공하며, `ZeroDayMetrics.source_context_active`에 반영됩니다. CLI는 `proxy run --app-source <path> --app-source-port <port> --no-app-source`를 지원합니다.

가상 패치는 `engine.install_virtual_patch(rule, ttl_hours)`, `list_virtual_patches()`, `remove_virtual_patch(id)`, `expire_virtual_patches()`로 관리합니다. 공각면 스캔은 `surface::scan(&roots, limit)`이 읽기 전용 `SurfaceReport`를 반환하고, SBOM은 `sbom::cyclonedx(lock_text, version)`이 CycloneDX 1.5 JSON 문서를 반환합니다.

## 2. CLI JSON 출력

모든 구현 명령은 `--json`에서 JSON을 출력합니다.

```bash
securitai --json status
securitai --json --db /tmp/demo.db events ingest examples/events/malicious-sqli.json
securitai --json --db /tmp/demo.db events list --limit 5
securitai --json --db /tmp/demo.db rules list
securitai --json --db /tmp/demo.db scan ./README.md
```

`scan`/`evaluate` 결과(`EvaluatedEvent`):

```json
{
  "event": { "event_id": "…", "event_type": "file_modified", "features": { "path": "…", "sha256": "…" } },
  "evaluation": { "inspected_rules": 31, "matches": [ { "rule_id": "…", "risk_score": 82, "action": "block" } ] },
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
| `events list/ingest/export/prune` | 이벤트 조회, JSON 인제스트, DB 전체 JSON 내보내기, 보존 기간 적용 |
| `rules list/test/conflicts/install/enable/disable` | 내장·사용자 규칙 51종 조회, 이벤트 평가, 충돌 검사, 설치·활성화 |
| `agent run --watch <dir> [--duration N]` | FSEvents + `ps`/`tasklist` 관찰 에이전트(관찰 모드). 시작 시 이미 실행 중인 프로세스와 `securitai-cli`·LaunchAgent가 실행한 자체 `securitai` 프로세스를 `mode=startup_scan`으로 모두 평가하고, 이후 새 PID는 `mode=process_poll`로 평가(`ps`/`tasklist.exe` 스냅샷 도구만 제외). `--json`은 `AgentSummary` |
| `agent service install/status/uninstall` | macOS LaunchAgent plist 생성·확인·제거. 자동 로드하지 않음 |
| `set_admin_path <win\|linux\|mac> --host HOST [--user securitai-maint] [--identity PATH] [--port 22] [--dry-run]` | Securitai 게이트웨이를 거치지 않는 **일회성** 유지보수 실행 런처(`securitai-maintenance`)를 선택한 OS 형식으로 생성. 상시 서비스·리스너·터널·예약 작업을 만들지 않음. 런처는 SSH로 NAS의 잠금 계정에 연결해 `status`, `check`, `upgrade` 세 작업만 원격의 강제 명령 실행기에 전달. 서버 설치는 `scripts/install-maintenance-endpoint.sh <공개키>` 사용 |
| `quarantine add/list/restore/delete` | 수동 격리(복사 + 해시 검증), 복원, 폐기 |
| `incidents [--limit N]`, `incidents list`, `incidents timeline <id>` | 사건 그룹 목록, 사건 하나의 context 타임라인 |
| `zeroday [posture]` | 익스플로이트 체인 6단계 불변 조건별 통제·공백과 지표(내장 `ai-zeroday` 모델·로컬 `source-context` 활성 여부 포함)를 보고 |
| `zeroday self-check` | 고정 프로브 10건을 현재 규칙·정책으로 재평가(쓰기 없음). 하나라도 제한되지 않으면 종료 코드 1 |
| `zeroday score <event.json>` | 이벤트 1건을 내장 `ai-zeroday` 6단계 모델로 채점(읽기 전용). 6단계 확률·임계값·양성 여부와 sparse/dense 공격 확률·매칭 n-gram 수·문서 크기·단계 선택 branch를 JSON 또는 텍스트로 출력 |
| `surface [scan] --path <dir> [--limit N]` | 읽기 전용 공격면 목록(실행 파일·스크립트·매크로 문서·아카이브·실행 비트 불일치)과 축소 권고 |
| `patch add <rule.json> --ttl-hours N`, `patch list`, `patch remove <id>`, `patch expire` | TTL 가상 패치 규칙 설치·조회·제거·만료. 만료 규칙은 시작 시·에이전트 주기·명시 명령으로 제거 |
| `sbom [--out FILE]` | 빌드에 포함된 Cargo.lock 기반 CycloneDX 1.5 JSON 생성 |
| `privileged status` | 권한 상승 여부와 시스템 수준 통제 가용성 보고 |
| `privileged hosts-block <domain...> [--hosts-file F] [--dry-run]`, `privileged hosts-unblock [--dry-run]` | 관리자 권한으로 hosts 파일에 표시된 0.0.0.0 차단 블록 추가·제거(Unix 전용). 비권한 실행은 거부 |
| `decision replay <id>` | 저장된 결정을 현재 엔진으로 다시 평가해 지문 차이를 보고 |
| `decision counterfactual <id>` | 결정을 뒤집는 최소 매칭 규칙 제거 집합 |
| `bench reproduce <corpus> [--out]` | 라벨 코퍼스 평가 보고서(엔진·코퍼스 해시·tpr/fpr·p50/p95) |
| `bench gate <corpus> --fp-budget --min-tpr` | 예산 초과·재현율 미달 시 종료 코드 1 |
| `policy diff [--policy F] [--rules F] [--limit N]` | 저장된 결정과 후보 재계산의 차이(후보는 설치하지 않음) |
| `policy export --target coraza\|modsecurity\|cloudflare [--out]` | HTTP 규칙을 외부 WAF 룰셋으로 컴파일 |
| `contain file <path> [--dry-run]`, `contain restore <path> [--mode 755]` | 실행 권한 제거(+/macOS quarantine)와 복원 |
| `model activate <bundle> --slot a\|b [--dry-run]`, `model rollback` | 매니페스트 해시 검증 후 모델 슬롯 전환 |
| `fleet export --out <file> [--key F]`, `fleet merge <files> --out <file> [--key F]` | 카운터 롤업 내보내기·병합(다이제스트/HMAC 검증) |
| `proxy run --listen --mode forward\|reverse --upstream` | HTTP 프록시. block→403, hold→통과·기록, 엔진 실패→503 |
| `proxy run --throttle-*`, `tcp run --throttle-*` | `allow_and_log` 볼륨 초과 시 임시 거부(HTTP 429+Retry-After, TCP accept-close). 기본 60회/60초, ban 5분(지수 백오프). `--throttle-mode score\|window`, `--throttle-tarpit`, `--throttle-trusted-proxy` |
| `throttle list [--active]`, `throttle unban <ip>`, `throttle reset <ip>` | 저장된 클라이언트 ban 조회·해제. 키는 주소의 SHA-256 |
| `throttle export/merge/import` | 호스트별 활성 ban을 파일로 내보내고, 병합·적용. 다이제스트(+`--key` HMAC) 검증 |
| `proxy run --observe` | 차단하지 않고 기록(BLOCK→HOLD) |
| `proxy run --mitm-host <host> --ca-dir <dir>` | 지정 호스트만 opt-in HTTPS TLS 종단 |
| `proxy ca --ca-dir <dir>` | 검사 CA 인증서 경로 확인(자동 설치 없음) |
| `tcp run --listen --upstream [--observe] [--smb]` | 평문 TCP 게이트웨이. 기본 enforce, BLOCK 시 연결 종료 |
| `net dns --listen --upstream [--duration N]` | 로컬 DNS 포워더. block→NXDOMAIN |
| `net connections [--scan]` | TCP 연결 수집(+엔진 평가) |
| `transactions list/show` | 양방향 결정이 포함된 트랜잭션 조회 |
| `nexus status/verify` | A–F ONNX 번들 로드·해시·1회 추론 확인 |
| `license status/activate/deactivate/issue` | 라이선스 상태·설치·해제·개발 키 발급 |
| `update check/apply/rollback/sign-dev` | 서명 매니페스트 검증, 적용, 롤백 |
| `dashboard run --listen [--duration N]` | loopback 대시보드(조회 + 모든 CLI 명령 제어) |
| `dashboard tail [--limit N] [--alerts-only] [--format htop]` | 저장소 폴링으로 최근 결정 추적. TTY에서는 기본 htop형 화면으로 최근 결정과 최신 이벤트의 `ai-zeroday` 6단계·sparse/dense·임계값 진단을 계속 갱신. `--format compact/narrow/card/full`은 기존 스트림 출력, 비TTY `auto`는 compact. `--after`/`--checkpoint`로 이어읽기 |
| `dashboard explain <id> [--counterfactual]`, `doctor`, `snapshot` | 결정 근거·감사(+반사실), DB/체크포인트/관찰 상태, 브라우저 없는 요약 |

종료 코드: `0` 성공, `1` 오류, `3` 이 단계에서 미구현된 명령(현재 CLI 명령 중 해당 없음; 비-macOS `agent service`만 3).

### 1.6 모델 명령

| 명령 | 설명 |
|---|---|
| `model status [--models DIR]` | 현재 번들 버전·특징 수·클래스·아티팩트별 서빙 상태·게이트 안내 |
| `model score <event.json>` | HTTP 이벤트 1건을 `ai-http-semantic`으로 채점 (라벨, 위험도, 확률) |
| `model verify [--models DIR]` | 레거시 `models/export`의 sklearn 기준 출력으로 패리티 재생, 실패 시 종료 코드 1 |
| `nexus status [--bundle DIR]` | NEXUS A–F 모델별 로드 여부·적용 범위·한계 |
| `nexus verify [--bundle DIR]` | 번들 해시와 실행 가능한 모든 모델의 1회 추론 지연 |

`zeroday score <event.json>`은 DB나 라이선스 없이 내장 `ai-zeroday` 모델만으로 이벤트 1건을 채점합니다. `SecurityEvent` 객체 또는 `{"event": ...}` 래퍼를 받습니다. `--json` 출력은 `analyzer`, `model_version`, `trained_at`, `event_id`, `event_type`, `applies`, `threshold`, `threshold_margin`, `attack_probability`, `sparse_attack_probability`, `dense_attack_probability`, `matched_features`, `document_bytes`, `stage_source`, `stage_source_probability`, `predicted_stage`, `positive`, `stage_probabilities`를 포함합니다. `matched_features`는 sparse vocabulary에서 일치한 n-gram 수이고, `stage_source`는 예측 단계를 고른 branch(HTTP 요청은 `sparse`, 그 외는 `dense`)와 그 단계의 확률을 나타냅니다. `stage_probabilities`는 앙상블의 `normal`→`reachability`→`trigger`→`execution`→`persistence`→`impact` 순서 6개 항목입니다. 모델 대상이 아닌 이벤트는 `applies=false`, `positive=false`로 표시합니다.

`model status/score/verify`와 `nexus status/verify`는 진단 명령이라 라이선스 없이도 동작합니다. 엔진 파이프라인에 모델이 실제로 참여하려면 번들 설정 **그리고** AI를 허용하는 라이선스가 필요합니다. 현재 HTTP semantic 모델은 `http-logistic-3.0`(53,737 weights, threshold 0.9422, AI-only block 0.999814)이고, TCP/SMB 모델은 각각 `tcp-logistic-20261206`(24,844 weights, 0.76), `smb-structural-20261207`(58 weights, 0.5)입니다.

## 3. 로컬 HTTP API — 대시보드 (구현)

`securitai dashboard run`은 loopback에만 바인딩하는 HTTP/1.1 서버입니다. 조회 화면과 더불어, CLI 명령 트리 전체를 `POST /api/actions`로 실행합니다. 카탈로그는 `securitai-cli-spec`의 clap 정의에서 생성되므로 **새 명령·인자는 재구현 없이 자동으로 UI에 노출**됩니다. `/api/diagnostics`와 `/api/models`는 30초 TTL 캐시를 사용해 대시보드의 5초 폴링이 매번 전체 무결성 검사와 NEXUS probe를 실행하지 않게 합니다.

터미널 모니터는 `securitai dashboard tail`입니다. TTY(폭 80 이상)에서 `--format auto`는 htop형 전체 화면을 선택해 최근 결정 목록과 최신 이벤트의 `ai-zeroday` 진단(판정, 공격 확률·임계값 마진, 단계 선택 branch와 확률, sparse/dense 공격 확률·매칭 n-gram 수·문서 바이트, 6단계 막대)을 매 폴링마다 다시 그립니다. `--format htop`은 파이프에서도 프레임을 일반 텍스트로 출력하며, `--json` 경로는 기존처럼 결정 JSON만 스트리밍합니다. `--quiet`/`--alerts-only`는 목록과 최신 상세에 동일하게 적용됩니다.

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
| GET | `/api/transactions?limit=&host=&status=&decision=` | Bearer | 트랜잭션 + 요약 |
| GET | `/api/transactions/{id}` | Bearer | 메시지 + 모델 추론 |
| GET | `/api/models` | Bearer | NEXUS 번들/모델 가용성 |
| GET | `/api/actions` | Bearer | CLI 명령 카탈로그(인자 스키마) |
| POST | `/api/actions` | Bearer + CSRF | CLI 명령 실행 — `{"name","params":{},"background":false}` |
| GET | `/api/processes` | Bearer | 대시보드 감독 프로세스 + CLI·LaunchAgent가 실행 중인 Securitai 프로세스(읽기 전용, `managed=false`) |
| GET | `/api/processes/{id}` | Bearer | 프로세스 상태 + 출력(외부 프로세스 `os-<pid>`는 출력 없음) |
| POST | `/api/processes/{id}/stop` | Bearer + CSRF | 대시보드가 감독하는 프로세스 중지(외부 프로세스는 거부) |

보안 계약:

- 토큰은 `<data_dir>/dashboard-token`(0600)에 저장되고, URL **fragment**로 전달되어 서버·로그·`Referer`에 남지 않습니다. 클라이언트는 `sessionStorage`에 보관하고 fragment를 즉시 제거합니다.
- `Host`가 loopback이 아니면 403(DNS rebinding 방어), `Origin`이 loopback이 아니면 403.
- 모든 응답에 `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, CSP.
- 변경(`POST`)에는 `X-Securitai-Csrf` 헤더가 필요합니다. 교차 사이트 폼/fetch는 프리플라이트 없이 이 헤더를 붙일 수 없고, 없으면 403입니다.
- 명령은 셸을 거치지 않고 **argv 배열**로 동일 바이너리에 전달되며, `--db`는 실행 중인 대시보드의 데이터베이스로 고정됩니다. 모든 호출은 감사 체인에 `action:<명령>`으로 기록됩니다.
- 게이트웨이/에이전트/DNS처럼 오래 실행되는 명령은 자식 프로세스로 감독되며, 출력 조회와 중지를 제공합니다.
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
