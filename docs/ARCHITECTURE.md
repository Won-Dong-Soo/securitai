# 아키텍처

## 1. 모듈 의존성

```
apps/cli / apps/dashboard / apps/desktop
  ├─► apps/cli-spec
  └─► engine/runtime
        ├─► engine/rules / risk / policy / storage / context / nexus
        └─► engine/core

web-module/proxy ─► engine/runtime / web-module/middleware
adapters/* ─► engine/core
agents/* ─► engine/runtime
```

- 의존 방향은 한쪽(위 → 아래)뿐이며 순환은 없습니다.
- `engine/core`는 다른 엔진 크레이트에 의존하지 않습니다. 네 가지 보안 영역이 하나의 이벤트 스키마를 공유하게 하는 기반입니다.
- `engine/runtime`만이 모듈을 조립합니다. 플랫폼 에이전트(macOS/Windows/Linux)는 이 `SecurityEngine`을 호출하고 파이프라인을 다시 구현하지 않습니다.

## 2. 이벤트 파이프라인

```
producer(adapter / CLI / 파일 스캔)
      │  SecurityEvent (JSON)
      ▼
① 검증      engine/core::validate_event
      │       스키마 버전, 유형별 필수 필드, 키 수/길이/깊이/전체 크기, NUL 거부
      ▼
② 중복 제거  engine/event::DedupCache
      │       (source, event_type, subject, context_id, features) + 시간 윈도
      ▼
③ 큐        engine/event::EventQueue
      │       우선순위 힙, 용량 제한, 오버플로 시 저우선 이벤트만 축출, 개수 기록
      ▼
④ 규칙      engine/rules::RuleSet::evaluate
      │       이벤트 유형 인덱스 → 조건 평가 → 우선순위/위험도 정렬
      ▼
⑤ 위험도    engine/risk::RiskEngine::analyze
      │       분석기 출력 → 가중 최대 + 상호보강 보너스, 신뢰도/불확실성 산출
      ▼
⑥ 정책      engine/policy::PolicyEngine::decide
      │       임계값 + 신뢰도 + 이벤트 유형별 폴백 → allow / allow_and_log / hold / block
      ▼
⑦ 저장      engine/storage::record_evaluation
              events + detections (트랜잭션), 제한적 결정은 해시 체인 감사 로그에도 기록
```

⑨ OS 실행 전 차단은 존재하지 않습니다. **관찰 모드**이며 `EnforcementMode::Enforce`는 부트스트랩에서 거부됩니다. 결정을 실제로 소비하는 곳은 HTTP 프록시(403), TCP 게이트웨이(연결 종료), DNS 프록시(NXDOMAIN), 명시적 사용자 명령(`quarantine add`)입니다.

## 3. 위험도 집계 (평균이 아님)

`RiskAssessment`는 분석기 결과를 다음 규칙으로 합칩니다.

```text
w_i    = 분석기 신뢰도 (0..=1)
base   = max_i ( score_i * w_i )
bonus  = min(12, 4 * score_j >= 40 인 다른 분석기 수)
risk   = clamp(base + bonus, 0, 100)
conf   = (Σ c_i*w_i / Σ w_i) * 이벤트유형가중치 * (1 - 0.30 * 실패비율)
uncert = clamp(max(1 - conf, Σ u_i*w_i / Σ w_i), 0, 1)
```

- 평균을 쓰지 않는 이유: SQLi 84점과 무신호 분석기 0점을 평균 내면 42점이 되어 "허용 및 기록"으로 떨어집니다. 가장 강한 근거를 보존해야 합니다.
- 상호보강 보너스는 상한이 있어 약한 신호 두 개가 차단을 만들 수 없습니다.
- **이벤트 유형 가중치(파일/프로세스 1.0, HTTP 0.95, 네트워크 0.85, DNS 0.75)는 점수가 아니라 신뢰도에 곱합니다.** 원격 채널은 더 확신이 필요할 뿐, 로컬 증거를 희석하지 않습니다.
- 분석기가 실패해도 점수를 낮추지 않습니다. 실패는 신뢰도만 낮추고 `AnalysisStatus::Partial`로 표시됩니다. 전부 실패하면 `Failed`가 되고 정책 폴백이 작동합니다.

## 4. 정책 결정

| 조건 | 결정 |
|---|---|
| 위험도 > `hold_max`(기본 80) 이고 신뢰도 ≥ `min_confidence_block`(0.60) | `block` |
| 위험도 > 80 이지만 신뢰도 부족 | `hold` |
| 45 < 위험도 ≤ 80 | `hold` (검토 대기) |
| 15 < 위험도 ≤ 45 | `allow_and_log` |
| 위험도 ≤ 15, 신뢰도 충분 | `allow` |
| 위험도 ≤ 15, 신뢰도 낮음 | `allow_and_log` |
| 분석 실패 | 이벤트 유형별 폴백 (프로세스/HTTP/네트워크 = `hold`, 파일/ DNS / 행동 = `allow_and_log`) |

- 분석 실패 시 **자동 차단은 하지 않습니다.** 우리 오류로 인한 오탐 차단이 더 위험하기 때문입니다. 대신 통과시키지 않고 보류(`hold`)합니다.
- 0점 이벤트를 신뢰도만으로 보류하지 않습니다. 그렇게 하면 조용한 DNS 트래픽 전부가 보류되어 기본 정책이 쓸모없어집니다.
- `RuleAction::Block`은 근거(위험도)를 제공하고, 최종 결정은 정책 엔진이 내립니다. 규칙의 `risk_score`는 정책 임계값과 정합해야 합니다(내장 규칙의 block 규칙은 모두 82 이상).
- Premium 전용 `advanced` 정책은 entitlement가 허용할 때만 적용되고, 무시된 경우 `advanced_ignored: true`로 응답과 로그에 남습니다.

## 5. 저장소 스키마 (schema v3)

`events`, `detections`, `rules`, `policies`, `incidents`, `quarantined_files`, `device_info`, `license_cache`, `model_registry`, `audit_logs`, `application_settings` + `schema_migrations`.

- v3 마이그레이션은 tail 필터용 인덱스 `idx_detections_decision_decided_at`, `idx_detections_event`, `idx_events_type_timestamp`를 추가합니다.
- SQLite 연결은 저사양 호스트에 맞춰 `cache_size=-8192`(8MiB), `mmap_size=64MiB`, `wal_autocheckpoint=512`, `journal_size_limit=32MiB`로 제한합니다.

- 마이그레이션은 `PRAGMA user_version`과 `schema_migrations` 테이블을 함께 사용합니다. 이 빌드보다 최신 스키마를 만나면 조용히 열지 않고 오류를 냅니다.
- `detections.event_id`는 `ON DELETE CASCADE`이므로 보존 기간 정리가 이벤트와 탐지를 함께 삭제합니다.
- 이벤트 저장 시 민감 키를 `[redacted]`로 치환하고, 규칙 분석은 원본으로 수행합니다(주입 패턴을 봐야 하므로).
- `audit_logs`는 `prev_hash` + `entry_hash` 체인입니다. 임의의 행을 수정하면 `verify_audit_chain`이 해당 지점을 보고합니다.
- 손상된 DB는 삭제하지 않고 `.corrupt-<timestamp>`로 옮긴 뒤 새 DB를 만드는 절차(`quarantine_corrupt_database`)를 제공합니다.
- AI 모델 파일은 DB에 넣지 않습니다. 모델 아티팩트는 `models/`(번들은 `models/export/`)에 두고, DB·감사 로그에는 버전·경로·로드 결과(`engine.model`)만 기록합니다.

## 6. macOS API / 권한 조사 (Phase 0 결과)

| API | 필요한 것 | 현재 상태 |
|---|---|---|
| Endpoint Security (`com.apple.developer.endpoint-security.client`) | Apple에 **승인 요청**해야 하는 entitlement. 승인 없으면 `es_new_client`가 `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`로 실패. 시스템 확장(sysext) 패키징, notarization, root 실행 필요 | **미보유**. 실제 실행 전 차단은 구현하지 않았고, 코드에도 가정하지 않았음 |
| FSEvents / `libproc` | 별도 entitlement 없음. 파일 변경 관찰·프로세스 목록 조회만 가능(차단 불가) | Phase 2에서 **구현**(관찰 에이전트) |
| Network Extension (`com.apple.developer.networking.networkextension`) | 유료 개발자 계정으로 사용 가능(현재 별도 승인 절차 없음). macOS에서 app extension은 App Store 전용, system extension은 Developer ID 공증 필요. `content-filter-provider`, `app-proxy-provider` 등 용도별 값 지정 | **미구현**(Phase 4: 시스템 전역 필터) |
| Full Disk Access | 사용자가 시스템 설정에서 부여. 프로그래밍 방식으로 얻을 수 없음 | 미요청 |

개인용 macOS 에이전트가 모든 HTTPS 내용을 자동으로 볼 수 있다고 가정하지 않습니다. 웹 보호는 프록시(`web-module/proxy`)와 애플리케이션 미들웨어 진입점(검사 지점이 명확한 곳)에서 담당합니다. 평문 HTTP는 기본 검사하고, HTTPS는 `proxy run --mitm-host`로 지정한 호스트만 로컬 CA로 TLS 종단해 검사합니다. CA 인증서는 자동 설치·신뢰 등록하지 않으며, MITM을 쓰지 않는 HTTPS는 검사 범위 밖입니다.

## 7. 확장성 (Windows / Linux)

- `securitai_core::SecurityEvent`와 `RiskAnalyzer` trait가 플랫폼 중립 경계입니다. 새 에이전트는 이벤트를 만들고 `SecurityEngine`에 넣기만 하면 됩니다.
- 차단 계층은 `EnforcementMode` 뒤에 숨습니다. 플랫폼별 구현은 `engine/enforcement` + `adapters/*`에 추가하고, 검증 전에는 `Observe`만 허용합니다.
- 규칙·정책·저장소는 OS에 의존하지 않으므로 그대로 재사용합니다.

## 8. 계획서 구조 대응표

| 계획서 경로 | 상태 |
|---|---|
| `apps/cli` | 구현 |
| `apps/dashboard` | 구현 (loopback 웹 대시보드, 토큰·Origin·CSRF 검증, 전 CLI 명령 제어 + 프로세스 감독) |
| `apps/desktop` | Tauri v2 데스크톱 콘솔. macOS `cargo check` 검증, Windows NSIS/MSI 설정(`tauri.windows.conf.json`), CLI sidecar 포함. Windows 번들은 Windows 호스트에서 빌드 |
| `engine/core`, `event`, `rules`, `policy`, `risk`, `storage` | 구현 |
| `engine/context` | 구현 (상한/TTL 문맥, 폭주 탐지, 사건 그룹화) |
| `engine/inference` | `engine/ai`로 구현 (HTTP semantic + TCP + SMB + NEXUS A–F, 번들 SHA-256 검증) |
| `engine/enforcement` | 구현 (capability 정직 보고 + 복사 기반 격리. 실행 전 차단 훅은 없음) |
| `engine/runtime` | 계획서에 없음 — 조합 루트로 추가 |
| `adapters/file` | 구현 (FSEvents 감시, 필터, 이벤트 매핑) |
| `adapters/network` | 구현 (로컬 DNS 포워더, netstat 연결 수집) |
| `adapters/http`, `adapters/behavior` | 별도 크레이트 없이 `web-module/middleware`와 `engine/context`가 담당 |
| `agents/platform` | 구현 (trait, 공용 관찰 루프, `ps` 파서) |
| `agents/macos`, `linux` | 구현 (관찰 전용) |
| `agents/windows` | 관찰 구현(`notify` + `tasklist /fo csv`). Windows 빌드에서만 capability를 주장하며 실제 하드웨어 미검증 |
| `web-module/middleware` | 구현 (HTTP 파서/정규화, WAF 코어) |
| `web-module/proxy` | 구현 (HTTP forward/reverse, opt-in TLS MITM, block→403, 평문 TCP 게이트웨이) |
| `licensing` | 구현 (Ed25519 라이선스, 기기 바인딩, 오프라인 유예) |
| `update` | 구현 (서명 검증, 스테이징 검증, 원자적 교체/롤백. 다운로드 없음) |
| `model-runtime` | **부분 구현** (`ai-http-semantic`, `ai-tcp-semantic`, `ai-smb-structural`, NEXUS A–F 서빙. network anomaly·behavior extractor 미서빙) |
| `scripts/install.sh`, `scripts/uninstall.sh` | 구현 (사용자 prefix 설치, sudo 불필요) |
| `agents/macos/src/service.rs` | 구현 (LaunchAgent plist 생성 + `plutil -lint`. 자동 로드 없음) |
| `tests` | 구현 (integration / security / performance) |
| `docs` | 구현 |

### 로컬 AI 추론 (`engine/ai`)

현재 HTTP 판단은 `models/ai-http-semantic/model.json`을 `include_str!`로 포함한 **`http-logistic-3.0`**입니다. 2–5 character n-gram, **53,737 weights**, threshold 0.9422, AI-only block threshold 0.999814입니다. 입력은 `features.semantic`(쿼리·폼·본문의 디코딩/base64 뷰)만이며 method·path·헤더·쿠키·JSON 본문·인증 제출은 보지 않습니다. path-only 요청은 abstain합니다.

```
SecurityEvent ─► features.semantic ─► 2–5 char n-gram ─► L2 logistic ─► P(attack)
```

- 위험도 = `100 × P(attack)`, 신뢰도 = `positive_confidence`(0.90). 0.999814 이상이면 AI-only block이 가능하고, 그 미만은 hold/allow 경로로 내려갑니다. block 임계값은 정상 2,482건에서 오탐 0으로 보정했습니다(518건 스코어 불가 제외).
- HTTP 요청/API 이벤트 외에는 0점·신뢰도 0을 반환해 집계에 영향을 주지 않습니다.
- TCP는 `ai-tcp-semantic`(24,844 weights, threshold 0.76), SMB는 `ai-smb-structural`(58 weights, 76 features, threshold 0.5)을 각각 `include_str!`로 포함합니다. 게이트웨이는 규칙 + 모델을 함께 사용하고, 해석할 수 없는 chunk에서는 모델이 abstain합니다.
- NEXUS A–F는 `models/nexus/nexus_bundle.json`을 ONNX Runtime으로 실행합니다. `nexus status`는 로드·적용 범위·한계를, `nexus verify`는 해시와 1회 추론을 확인합니다.
- 레거시 `models/export`는 14-class static bundle이며 `model verify` 패리티용입니다. 현재 HTTP semantic 경로와 별개이고, `static_classifier.joblib`은 런타임에서 읽지 않습니다.
- Premium은 `EngineConfig.models_dir`/`nexus_bundle`이 비어 있으면 기본 경로의 번들을 자동으로 로드합니다. 규칙 전용 실행은 `--no-ai`(=`SECURITAI_NO_AI`)를 명시한 경우뿐입니다. 상태는 `AiState::{Active, Locked, Disabled, Failed}`로 `status.ai`·`diagnostics.notes`·`engine.model` 감사 항목에 남고, NEXUS는 `status.nexus`에 별도로 남습니다.
- 패리티: `model verify`가 sklearn 1.9.1 기준 5행을 재생해 확률(≤1e-6)과 첫 행 희소 벡터(≤1e-9)를 비교합니다. 현재 최대 편차는 각각 2.2e-16 / 4.4e-16입니다.
- 테스트는 저장소에 커밋된 28KB 픽스처(`engine/ai/tests/fixtures/http-bundle`, `scripts/make_test_fixture.py`로 생성)로 상시 수행하고, 4.4GB joblib 기반 레거시 번들 패리티는 `cargo test -p securitai-ai --lib -- --ignored`로 명시 실행합니다.

### 감사 로그 헤드 고정

해시 체인은 내부 일관성만 증명합니다. DB 전체를 재작성한 공격자는 체인도 함께 다시 계산할 수 있습니다. 그래서 각 audit append는 마지막 엔트리 해시(체인 헤드)를 DB 밖 사이드카(`<db>.audit-head`, 0600)에 기록하고, `verify_audit_chain`이 재계산한 헤드와 비교합니다.

| 핀 상태 | 의미 | `valid` |
|---|---|---|
| `match` | DB와 사이드카 일치 | true |
| `missing` | 사이드카 없음(핀 도입 전 DB 또는 삭제) | true + 경고 |
| `mismatch` | 사이드카와 DB 헤드 불일치 → `BROKEN at audit-head` | **false** |
| `disabled` | 인메모리 DB(테스트) | true |

`missing` 상태에서 다음 append가 헤드를 다시 고정하지 않는 이유: 삭제 증거를 덮어쓰지 않기 위해서입니다. 새 로그(빈 체인)이거나 기존 핀이 직전 헤드와 일치할 때만 핀을 전진시킵니다.

구현된 파이프라인 확장 지점:

```
adapters/file ─┐
agents/*      ─┤
web proxy     ─┼──► SecurityEvent ──► validate → dedup → queue → rules → risk → policy
DNS proxy     ─┤                                                   │
netstat 수집  ─┘                                                   ├─► storage (events/detections/audit)
                                                                   ├─► engine/context (문맥·폭주·사건)
                                                                   └─► 웹/TCP/DNS 게이트웨이가 그 결정을 소비
```
