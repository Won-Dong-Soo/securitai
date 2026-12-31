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

## 5. 저장소 스키마 (schema v5)

`events`, `detections`, `rules`, `policies`, `incidents`, `quarantined_files`, `device_info`, `license_cache`, `model_registry`, `audit_logs`, `application_settings` + `schema_migrations`.

- v3 마이그레이션은 tail 필터용 인덱스 `idx_detections_decision_decided_at`, `idx_detections_event`, `idx_events_type_timestamp`를 추가합니다.
- v4 마이그레이션은 `rules.expires_at`과 `idx_rules_expires_at`을 추가합니다. `expires_at`이 있는 행은 TTL 가상 패치이고 NULL이면 영구 규칙입니다.
- v5 마이그레이션(`005_zeroday_ops.sql`)은 `analyst_feedback`, `break_glass_tokens`, `circuit_state`, `playbook_runs` 테이블을 추가합니다. 분석가 라벨, 브레이크글래스 토큰 해시·사용·사후 검토, 재시작 간 회로 상태, 승인 플레이북 실행·롤백 기록이 여기에 저장됩니다. 승인 패스프레이즈는 Argon2id 해시(`v1$salt$hash`)만 `application_settings`에 저장합니다.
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

## 9. 제로데이 불변 조건 방어 (`engine/runtime/src/zeroday.rs`)

제로데이 취약점의 정체는 모르지만, 익스플로이트가 성립하려면 체인의 단계를 지나야 합니다: 도달 → 트리거 → 완화 우회 → 실행 → 권한 상승·지속 → 영향. 이 모듈은 그 단계를 기준으로 방어 상태를 설명합니다.

- 내장 규칙 `sec.inv.*` 4종은 취약점 이름 없이 단계 자체를 겨냥합니다(사용자 쓰기 가능 경로 실행, 다운로드→셸 파이프, 인코딩/은닉 인터프리터, 시스템 지속성 경로).
- `zeroday posture`(`SecurityEngine::zeroday_posture`)는 6개 `InvariantLayer`마다 `covered` / `partial` / `gap`과 통제·공백을 보고합니다. 구현되지 않은 OS 수준 통제(사전 실행 차단, W^X/CFI, 시스템 전역 필터)는 숨기지 않고 `gap`으로 표시합니다.
- `zeroday self-check`(`SecurityEngine::self_check`)는 고정 프로브 10건을 `evaluate_with`로 현재 규칙·정책에 재평가합니다. DB에 이벤트·탐지·사건·감사를 쓰지 않으며, 제한되지 않는 프로브가 하나라도 있으면 종료 코드 1을 반환합니다.
- `ZeroDayMetrics`는 규칙 수, 활성 불변 규칙 수, AI 상태, 정책 임계값, 제한 결정 수, 격리 미해제 수, 함대 차단 해시 수, 감사 체인 상태를 포함합니다.

## 10. 나머지 제로데이 방어 기능

- 공격면 목록 (`engine/runtime/src/surface.rs`): `surface scan`이 지정 폴더를 읽기 전용으로 걸어 실행 파일·스크립트·매크로 문서·아카이브와 실행 비트 불일치를 분류하고 축소 권고를 출력합니다. 파일을 삭제·차단·실행하지 않습니다. 심볼릭 링크와 숨김 디렉터리·`node_modules`·`target`은 건너뛰고, 파일 20,000개 또는 `--limit`에서 멈춰 `truncated`를 표시합니다.
- 가상 패치 (schema v4): `engine.install_virtual_patch(rule, ttl_hours)`가 규칙을 검증·서명한 뒤 `rules.expires_at`을 설정합니다(1~8760시간). 만료 규칙은 엔진 시작, `agent run`과 HTTP 프록시의 30초 주기, `patch expire`에서 제거됩니다. TCP 게이트웨이는 재시작하거나 `patch expire`를 실행할 때까지 규칙을 유지합니다.
- 복구 지표 (`Storage::recovery_metrics`): 이벤트→결정 지연, 차단 결정→격리까지의 평균 시간, 미해제 격리 중 가장 오래된 나이를 계산해 `ZeroDayMetrics`에 넣습니다. 표본이 없으면 `None`(CLI는 `n/a`)입니다.
- SBOM (`engine/runtime/src/sbom.rs`): 빌드 시 포함된 `Cargo.lock`에서 크레이트 이름·버전·체크섬을 파싱해 CycloneDX 1.5 JSON을 만듭니다. 취약점 자문 매칭은 포함하지 않습니다.
- 권한 기반 통제 (`engine/enforcement/src/privileged.rs`): `privilege_status()`가 권한 상승 여부와 통제 가용성을 보고합니다. `apply_hosts_block`/`remove_hosts_block`은 Unix에서 관리자 권한을 확인한 뒤 hosts 파일의 표시 블록(`# BEGIN/END securitai-block`)만 원자적으로 교체합니다. 사전 실행 차단(Endpoint Security+공증된 시스템 확장), 시스템 전역 네트워크 필터(Network Extension), 메모리 완화 강제(W^X/CFI/PAC/ASLR)는 서명된 OS 구성요소가 없으므로 항상 `unavailable`로 보고합니다.

## 11. 제로데이 단계 모델 (`ai-zeroday`)

- 학습은 런타임 저장소 밖(`~/securitai-aitraining/securitai/train_zeroday.py`)에서 수행하고 `models/ai-zeroday/model.json`(1.6 MiB, schema 2)만 저장소에 둡니다. `engine/ai/src/zeroday.rs`의 `ZeroDayAnalyzer`가 `include_str!`로 내장 모델을 읽습니다.
- 모델은 **하이브리드 앙상블**입니다: ① 16,000 character 2–5-gram sparse 멀티클래스 로지스틱(비영 가중치 89,831) ② 167개 구조화 특징을 입력으로 받는 167→128→64→6 ReLU MLP(파라미터 30,150). 두 branch의 클래스 확률을 가중 기하평균(0.75/0.25)으로 결합합니다.
- 문서 표현(`event_document`)과 구조화 특징 추출기(`structured_features`)는 Python 학습 스크립트와 Rust 런타임이 동일해야 합니다. HTTP 경로/쿼리는 양쪽에서 같은 바이트 루프로 퍼센트 디코딩하고 분리합니다. `models/ai-zeroday/parity.json`이 문서, 구조화 특징 벡터, sparse/dense/앙상블 확률을 매 테스트마다 비교합니다.
- 모델은 6개 단계(`normal`, `reachability`, `trigger`, `execution`, `persistence`, `impact`)를 출력합니다. 보정 임계값 0.9141515 미만이면 기권(risk 0, confidence 0)하고, 양성이면 `recommendation=Review`, `positive_risk=100`을 반환합니다. 보정 분할 FPR 목표는 0.15%(allowed_fp 3)입니다.
- `zeroday score <event.json>`은 DB·라이선스·엔진 부트스트랩 없이 내장 모델을 직접 호출해 이벤트 1건의 6단계 확률, 앙상블 공격 확률, sparse/dense branch 공격 확률, 일치 n-gram 수, 문서 크기, 단계 선택 branch와 그 확률, 임계값·마진, 양성 여부를 텍스트 또는 JSON(`--json`)으로 출력합니다. 모델 대상이 아닌 이벤트는 `applies=false`, `positive=false`로 표시하며 탐지·감사 기록을 만들지 않습니다. `dashboard tail`은 TTY에서 htop형 전체 화면으로 저장소의 새 결정을 계속 추적하고, 최신 이벤트를 같은 내장 모델로 읽기 전용 채점해 같은 진단과 판정을 보여줍니다(비TTY는 compact 스트림, `--format htop`은 프레임 텍스트 출력).
- `reliability`는 0.55로 상한이 걸려 있어 집계 결과 `risk <= 55`이므로 모델 단독으로는 `hold`까지만 가능합니다. `block`은 규칙 매칭이나 다른 분석기와의 보강이 있어야 합니다.
- 엔진 부트스트랩은 `--no-ai`가 아니고 entitlement가 AI를 허용하면 모델을 로드하고 `engine.zero_day` 감사 로그를 남깁니다. `status`의 `analysis_sources`와 `zeroday posture`의 `zero_day_model_active`에 표시됩니다. API 요청(`api_request`)은 JSON 직렬화 패턴 학습을 피하려고 모델 대상에서 제외합니다.
- 데이터는 CAPEC HTTP canonical 이벤트와 합성 안전 행위 이벤트입니다. HTTP Request Smuggling·Input Data Manipulation 계열과 합성 변형 4종은 학습에서 제외해 미지 계열 지표를 측정했습니다. 벤치마크 분할은 고정하고 정상 HTTP 쿼리 1,800건만 학습에 추가했습니다. 고정 테스트 7,322건에서 정상 오탐 3/2,250(0.13%), 본 합성 공격 100%, 미지 합성 계열 100%, 미지 CAPEC HTTP 계열 83.55%입니다. 상세 수치와 한계는 `models/README.md`를 참조합니다.
- 4B LLM은 채택하지 않았습니다. 프록시의 이벤트별 동기 판정에 수 GB 모델과 초 단위 지연을 추가하지 않기 위해서이며, 현재 구조에는 내장 가능한 이 하이브리드 모델이 맞습니다.

## 12. 로컬 소스 컨텍스트 접지 (`source-context`)

- `engine/runtime/src/source_context.rs`의 `SourceContext::analyze(path)`는 지정한 파일/디렉터리를 읽기 전용으로 스캔해(최대 400파일, 파일당 256 KiB, 전체 8 MiB, 깊이 12) 라우트 정의와 위험 sink(`sql`, `command`, `file`, `template`, `deserialize`)를 추출합니다. `node_modules`, `.git`, `target` 등은 제외하고 심볼릭 링크는 따라가지 않습니다. 소스 내용은 이벤트·로그·저장소에 쓰지 않습니다.
- `SourceContext::from_listener_port(port)`는 같은 장비의 LISTEN 프로세스를 `lsof`로 찾아 PID·명령·cwd·실행파일을 얻고, cwd(없으면 실행파일이 속한 소스 루트)를 분석합니다. 루트가 소스 트리로 보이지 않으면 명시적 오류를 반환합니다.
- `SecurityEngine::enable_source_context(context)`는 `SourceContextAnalyzer`를 위험 집계기에 동적으로 등록하고 `engine.source_context` 감사를 남깁니다. 한 엔진에 한 번만 붙일 수 있습니다. `zeroday posture`의 `ZeroDayMetrics.source_context_active`와 trigger 통제 문구에 반영됩니다.
- 요청(HTTP/API)이 소스 라우트와 매칭되고, 같은 파일에 해당 sink가 있으며, 페이로드(query·body·semantic·analysis)가 그 sink 범주의 마커를 포함할 때만 기여합니다. 기여는 `risk 100`, `reliability 0.50`으로 상한이 걸려 집계 risk 최대 50, 즉 `hold`까지만 가능하고 `block`은 불가합니다. 규칙·다른 분석기의 매칭이 없으면 `hold`로 전달됩니다.
- CLI: `proxy run --app-source <path>`가 명시 경로를 우선 사용하고, reverse 모드에서 loopback 업스트림이면 `--app-source-port` 또는 업스트림 포트로 자동 탐색합니다. `--no-app-source`는 자동 탐색을 끕니다. 자동 탐색 실패는 경고만 출력하고 프록시는 계속 동작하며, 명시 경로 오류는 시작을 중단합니다.
- 한계: 파일 단위 sink 연관, 프레임워크 패턴 기반 라우트 추출이라는 휴리스틱입니다. 지원하지 않는 언어·동적 라우팅·간접 호출은 잡지 못하며, 정확도 보장이나 단독 차단 근거가 아닙니다. transformers/MLX 같은 별도 ML 런타임은 필요하지 않습니다.


## 13. 제로데이 운영 계층 (`engine/runtime/src/{triage,feedback,block_gate,circuit,drift,exposure,patch_lab,redteam,signals,survival,breakglass,playbooks,advisory,fuzzing,shadow_patch}.rs`)

- **교차 증거 블록 게이트** (`block_gate.rs`, 정책 `block_gate` 절): 기본은 `Option::None`(비활성)이며, `zeroday block-gate enable/disable`은 이인 승인(+Argon2id 패스프레이즈)과 정책 버전 증가, `policy.update.approval`·`block_gate.enable/disable` 감사를 요구합니다. 게이트는 `hold`·비분석실패·`applied_max_decision`이 `block`을 허용·`min_risk`/`min_confidence` 충족일 때만 평가하고, 서로 다른 증거 종류가 `min_evidence`(2..=6)개 이상이며 그중 하나 이상이 결정론적 앵커(`deterministic_rule`, 4단계 완전 `circuit_chain`, `canary_route`)일 때만 `PolicyOutcome`을 `block`으로 승격합니다. `imported_signal`, `source_flow`, `model_signal`은 보강 증거일 뿐 앵커가 될 수 없습니다. 승격은 `block-gate:` 이유·`block_gate.promote` 감사·`BlockGateReport`를 남기고, risk/assessment/규칙/모델은 바꾸지 않습니다. 게이트는 정책 JSON(`block_gate`)으로 저장되며 replay fingerprint의 policy digest에 포함됩니다. 동적 증거는 오프라인 replay에서 재구성되지 않습니다.
- **3색 분류와 판결 카드** (`triage.rs`, `feedback.rs`): `review_queue`는 최근 저장 결정을 `observe`/`review`/`deterministic`으로 나누고 규칙 없이 제한된 결정을 `model_only`로 표시합니다. `judgment_card`는 저장 탐지·이벤트·증거·감사·소스 접지·현재 정책의 `block_readiness`를 한 카드로 보여주고 최신 분석가 라벨을 포함합니다. `review_queue` 항목은 `block_gate`, `block_ready`, `evidence_classes`를 포함합니다. 라벨(`confirmed_threat`/`false_positive`/`needs_more_info`)은 `analyst_feedback`에 저장되고 `analyst.feedback` 감사를 남기며 결정·규칙·모델을 자동 변경하지 않습니다. 대시보드는 `GET /api/triage`, `GET /api/judgment/<id>`, `POST /api/feedback`(CSRF 필요)과 검토 큐 탭을 제공합니다.
- **행위 회로 차단기** (`circuit.rs`): `context_id` 또는 PID별 `download → execute → persist → exfil` 단계를 15분 창에서 추적합니다. 전이는 risk 62·confidence 0.72의 hold-only 기여를 만듭니다. 전이 시 SQLite `circuit_state`에 스냅샷을 저장하고 기동·신규 컨텍스트에서 복원하므로 같은 DB를 쓰는 재시작 프로세스에서 체인이 이어집니다(단일 호스트 근사 공유이며 분산 스트림은 없음). 메모리 상태는 최대 1,024 컨텍스트, 최근 32 브리치입니다. 2~3단계 전이는 hold-only이며, 4단계가 모두 찬 체인만 명시적 블록 게이트의 결정론적 앵커가 됩니다.
- **하이브리드 드리프트** (`drift.rs`): `ai-zeroday` 기여의 `sparse_probability_attack`/`dense_probability_attack` 차이와 양성 비율을 최근 256건에서 집계하고 상태별 권고를 함께 보고합니다. 판정을 바꾸지 않고 `stable`/`watch`/`drift`만 보고합니다.
- **노출·카나리·데이터 흐름** (`exposure.rs`, `source_context.rs`): `api_map`은 라우트별 sink 가중치(`sql`/`command` 5, `deserialize` 4, `file` 3, `template` 2), 결정론적/회전 카나리 경로, 라우트 로컬 경량 데이터 흐름(`tainted_flows`, `reachable`, `flow_sinks`)을 계산합니다. 미지원 확장자는 `unsupported_languages`로 집계하고 추측하지 않습니다. 카나리 경로 요청은 risk 61의 hold-only 신호이며, `source-context:flow` 증거가 흐름을 입증하면 보강 증거로, 카나리 히트는 명시적 게이트에서 두 번째 증거와 함께 앵커로 계산됩니다. `exposure_map_with_advisories`는 가상 패치 만료 임박 알림과 오프라인 자문 피드 매칭을 결합하며 온라인 CVE 조회는 하지 않습니다. 프록시는 opt-in `--serve-canary`에서 카나리 경로에 Securitai 흔적 없는 디코이 404를 반환하고 `canary_served` 트랜잭션을 남기며, `--rotate-canary-salt`로 경로 salt를 회전합니다.
- **가상 패치 실험실과 섀도 평가** (`patch_lab.rs`, `shadow_patch.rs`): `patch lab`은 후보 규칙을 설치하지 않고 최근 저장 이벤트를 현재 규칙과 후보 규칙으로 두 번 평가해 새로 제한되는 이벤트와 샘플을 보고합니다. 프록시 `--shadow-patch`는 실제 요청을 후보 규칙으로 기록만 평가하고 `--shadow-scope`/`--shadow-client` 범위를 지키며 판정을 바꾸지 않습니다.
- **해시 신호 피드** (`signals.rs`): 최근 제한 탐지에서 지표별 SHA-256 해시만 추출합니다(HTTP payload, DNS query, process command, network endpoint, file hash/path, behavior). 번들은 만료 시각·digest·선택적 HMAC-SHA256 서명을 가지며 `--min-hits`로 관측 횟수를 필터링합니다. `publish`/`fetch`는 로컬 디렉터리에서 서명 번들과 서명 철회 목록을 검증·병합하고 seen digest로 중복 적용을 막으며 미리보기와 `--apply`를 분리합니다. 철회된 해시는 저장 세트와 매칭에서 제외됩니다. 일치하는 이벤트는 risk 58의 hold-only 신호를 받으며, 명시적 게이트에서는 비앵커 보강 증거로만 계산됩니다.
- **승인 요소·브레이크글래스·플레이북** (`breakglass.rs`, `playbooks.rs`, `engine.rs`): 가상 패치 설치/갱신·정책 저장·플레이북은 두 개의 서로 다른 로컬 계정과 선택적 Argon2id 패스프레이즈 요소를 요구합니다. 브레이크글래스는 관리자 권한으로 발급한 1..=60분 단일 사용 토큰(SHA-256 해시만 저장)과 사용 후 `pending` 사후 검토를 요구합니다. 플레이북은 `virtual_patch` 설치/롤백과 `hosts_block` 추가/롤백을 dry-run 또는 실제로 실행하고 `playbook_runs`에 기록합니다(실제 hosts 수정은 관리자 권한 필요).
- **적대적 하네스와 생존 예산** (`redteam.rs`, `fuzzing.rs`, `survival.rs`): `redteam_report`는 고정 19건을 `evaluate_with`로 읽기 전용 평가합니다. `fuzz_report`는 결정론적 변이로 공격 회수율·정상 제한률을 측정하고 DB를 쓰지 않습니다. `defense_budget`은 규칙·AI·감사 상태로 `normal`/`rules_only`/`restricted`를 판정하고 검출 5초·격리 60초·미해제 격리 24시간 목표와 플레이북을 보고합니다. `restricted` 모드에서 프록시는 업스트림 연결 전에 503을 반환합니다.
- **오프라인 자문과 백업** (`advisory.rs`, CLI): 오프라인 자문 JSON의 digest/HMAC·신선도·만료를 검증하고 VEX `not_affected`를 제외한 뒤 내장 SBOM semver와 매칭합니다. `zeroday backup`은 `VACUUM INTO`로 백업하고 `zeroday restore --confirm`은 새 DB 경로에 무결성·schema·감사 체인을 검증해 복원합니다. 한계와 후속 상태는 `docs/ZERODAY_ROADMAP.md`, 검증 현황은 `docs/RELEASE_VERIFICATION.md`에 정리합니다.
