# 단계 현황

각 단계는 계획서 §12의 완료 기준으로 판정했습니다. **구현하지 않은 것을 완료로 표시하지 않습니다.**

| Phase | 내용 | 상태 | 근거 / 남은 일 |
|---|---|---|---|
| 0 | 환경 조사 | **완료** | Rust 1.98.1 / macOS arm64. macOS ES·NE entitlement 조사(`docs/ARCHITECTURE.md` §6) |
| 1 | Securitai Core | **완료** | 이벤트 스키마·검증, Event/Rule/Risk/Policy 엔진, SQLite, CLI |
| 2 | Endpoint Protection | **부분 완료** | FSEvents 파일 감시 + `ps` 프로세스 폴링 에이전트(`agent run`), 수동 격리/복구(`quarantine add/list/restore/delete`, 해시 검증). **실행 전 차단·자동 격리는 미구현**: `com.apple.developer.endpoint-security.client`(Apple 승인) + 공증 system extension + root 필요 |
| 3 | Web Protection | **부분 완료** | HTTP/1.1 파서(`securitai-waf`: 스머글링·폴딩·크기 거부), forward/reverse 프록시(`proxy run`, block→403, hold→통과·기록, 엔진 실패 시 503), 미들웨어 진입점(`inspect`). **HTTP 규칙 31종** + `http-logistic-3.0` semantic AI. HTTPS는 `--mitm-host` opt-in TLS 종단만 지원하며 CA 자동 설치·신뢰 등록은 없음 |
| 4 | Network Protection | **부분 완료** | 로컬 DNS 포워더(`net dns`, block→NXDOMAIN, hold→통과), `netstat` TCP 연결 수집 + 선택적 평가(`net connections --scan`). **시스템 전역 필터는 미구현**: Network Extension 필요 |
| 5 | Behavior Protection | **완료** | 상한/TTL 문맥 저장(`engine/context`), 프로세스 폭주 탐지 → `system_behavior` 이벤트, 사건 그룹화(`record_incident` upsert), CLI `incidents` |
| 6 | AI Integration | **부분 완료 (HTTP/TCP/SMB)** | HTTP `ai-http-semantic` `http-logistic-3.0`(2–5 character n-gram, **53,737 weights**, threshold 0.9422, block threshold 0.999814). held-out **1,660/1,665 = 99.70%**, 정상 오탐 **0/3,178**. TCP `tcp-logistic-20261206`(**24,844 weights**, threshold 0.76) held-out **877/877**, 정상 0/1,123. SMB `smb-structural-20261207`(58 weights, 76 features, threshold 0.5) held-out **504/504**, 정상 0/1,702. NEXUS A–F는 `nexus status/verify`로 확인. **network anomaly·behavior extractor는 재현 불가 사유와 함께 미서빙** |
| 7 | Licensing / Premium | **완료** | Ed25519 서명 라이선스(오프라인 검증), 기기 바인딩, 7일 오프라인 유예, `license_cache` 영속화, `license status/activate/deactivate/issue`. Free tier는 항상 완전 동작 |
| 8 | GUI / Productization | **부분 완료** | Tauri v2 데스크톱 콘솔(`apps/desktop`, macOS `.app` 번들 빌드, Windows `.exe` sidecar + NSIS/MSI 설정) + loopback 웹 대시보드(토큰·Host/Origin/CSRF 검사·CSP), **전 CLI 명령 제어**, `dashboard tail/explain/doctor/snapshot`, 서명 업데이트 검증/적용/롤백, 설치 스크립트, macOS LaunchAgent 설치. **Windows GUI 번들은 Windows 호스트에서 빌드 필요**, **업데이트 다운로드 미구현** |
| 9 | Cross-platform | **부분 완료** | CLI는 macOS arm64·Linux x86_64(NAS) 빌드/실행, Windows MSVC `cargo xwin check/build` 검증. `agents/platform` trait + 공용 관찰 루프, Windows는 `notify` + `tasklist /fo csv`. **Windows 실제 하드웨어 실행 미검증**, 부모 PID 미제공으로 트리 문맥 퇴화, 실행 전 차단은 전 플랫폼 없음 |

## 검증 근거

| 항목 | 검증 방법 | 결과 |
|---|---|---|
| 전체 빌드 | `cargo build --workspace` | 통과 (문서 갱신 전 코드 기준) |
| 전체 테스트 | `cargo test --workspace` | 통과 (마지막 코드 변경 기준; 이번 문서 갱신에서는 재실행하지 않음) |
| HTTP semantic 모델 | `models/ai-http-semantic/metrics.json` | held-out 공격 1,660/1,665 = **99.70%**, 정상 오탐 0/3,178 = **0.00%** |
| HTTP AI-only block 임계값 | `block_threshold_calibration` | 0.999814, 정상 2,482건에서 오탐 0 (스코어 불가 518건 제외) |
| HTTP 프록시 | 실제 `proxy run` + 10,000건 자체 코퍼스 | 규칙+AI **7,000/7,000**, 정상 오탐 **0/3,000**, p50 81.4ms / p95 154.4ms |
| 위장 공격 held-out | 실제 `proxy run` + 1,662건 | 공격 **1,662/1,662**, 정상 오탐 **2/726** |
| TCP semantic | `models/ai-tcp-semantic/metrics.json` | held-out 공격 **877/877**, 정상 오탐 **0/1,123**, probe 15/15 |
| SMB structural | `models/ai-smb-structural/metrics.json` | held-out 공격 **504/504**, 정상 오탐 **0/1,702**, probe 10/10 |
| 격리/복구 | 임시 DB에서 `quarantine add` → `list` → `restore --target` → `cmp` | 복원본이 원본과 바이트 동일, `restored` 표시 |
| 사건 그룹화 | SQLi 이벤트 2건(동일 `context_id`) 인제스트 → `incidents` | `high / open / Blocked activity in ctx:demo` |
| 라이선스 | `license issue --dev-key` → `activate` → `status` | `tier premium`, 만료일 표시 |
| 업데이트 | `update sign-dev` → `check` → `apply` → `rollback` | v1→v2 교체, `.previous` 백업, 롤백 후 v1 복원 |
| 웹 프록시 | 실제 HTTP 서버 앞단에서 benign/sqli 요청 | `benign=200`, `sqli=403`, stats 1 forwarded / 1 blocked |
| 대시보드 | `dashboard run` 후 curl | `health=200`, 토큰 없음 `401`, 토큰 있음 `200`, 사건 JSON 반환 |
| 에이전트 | `agent run --watch <dir>` 중 `.pdf.sh` 생성 | `file_created` block(risk 82), 인시던트 생성 |
| DNS | 가짜 업스트림 + 3개 block 규칙 | 정상 도메인 전달, 차단 도메인 NXDOMAIN |
| 감사 핀 | `diagnostics` + 사이드카 삭제 | 신규 DB `pinned head matches`(0600), 삭제 후 `pinned head 없음`이 유지되고 재생성되지 않음 |
| LaunchAgent | `agent service status` + 단위 테스트의 `plutil -lint` | plist 경로·label·미설치 상태 보고, 생성 plist가 lint 통과 |
| AI 패리티 (legacy static) | `model verify` (sklearn 1.9.1 기준 5행) | 예측 5/5, 확률 편차 2.2e-16, 특징 인덱스 동일·값 편차 4.4e-16 |
| AI 게이트 | Free/Premium + 임시 DB | Free: `locked`, Premium: `active`, 빈 번들: `failed` + rules 유지 |
| AI 판정 | SQLi 이벤트 수집(Premium) | `analysis_source=rules+ai-http-semantic`, risk/confidence와 근거 기록 |
| AI 고정 픽스처 | `cargo test -p securitai-ai` (커밋된 28KB 번들) | 매 실행마다 sklearn 기준 4행 재생 일치, 변조 블롭 거부, 양성/주입 분리 확인 |

## 운영 계약 (이번 추가)

| 항목 | 구현 | 한계·검증 |
|---|---|---|
| 결정 재현 | `decision replay`, `decision_fingerprints` 테이블(스키마 bump 없음) | 입력 지문(엔진·스키마·이벤트 해시·규칙·정책·분석기·등급)과 결과를 비교. 지문이 없는 결정은 거부. 시퀀스 규칙은 여러 이벤트에 걸치므로 replay가 한 이벤트로는 재현하지 못함 |
| 반사실 | `decision counterfactual`, `dashboard explain --counterfactual` | 매칭된 규칙만 후보. 단일 제거로 뒤집히는지, 전체 제거 시 결정은 따로 보고. 정책 변경은 다루지 않음 |
| 오탐 예산 | `bench gate --fp-budget --min-tpr` | `hold`+`block`을 표시로 계산. 자체 코퍼스 라벨이 기준이며 제3자 검증은 아님 |
| 벤치 재현 | `bench reproduce --out` | 엔진 버전·이벤트 스키마·코퍼스 SHA-256·tpr/fpr·p50/p95를 기록. `evaluate_with`라 탐지/사건/감사를 저장하지 않음 |
| 정책 PR | `policy diff --policy/--rules` | 저장된 결정과 후보 재계산을 비교하고 후보는 설치하지 않음. 후보 규칙의 오래된 integrity는 비교용으로만 무시. 시퀀스 효과는 `current drift`로 별도 표시 |
| WAF 컴파일 | `policy export --target coraza\|modsecurity\|cloudflare` | HTTP 규칙만 대상. `any`는 ModSecurity에서 규칙 N개로 펼치고, 시퀀스·비-HTTP·표현 불가 연산자는 "Skipped rules"에 이유와 함께 남김 |
| 실행 개입 | `contain file/restore` | 실행 비트 제거 + macOS quarantine 속성. ES 없이 가능한 **시간 벌기**이며 커널 차단이 아님. 서명 앱·이미 승인된 앱은 막지 못함. 테스트는 임시 파일로만 수행 |
| 사건 타임라인 | `incidents timeline <id>` | 같은 `context_id`의 이벤트를 시간순으로, 각 결정·위험도·요약과 함께 표시. 문맥이 없는 사건은 거부 |
| 프로세스 계보 | `features.lineage` (에이전트 관찰) | 이미지 + 부모 관찰 시작 시각 + 정규화 argv의 128비트 지문. 부모가 관찰되지 않았으면 `-`로 남으며 증명이 아니라 상관 단서 |
| 시퀀스 규칙 | `sequence {within_ms, steps}` (2..=8) | 상관 키는 context 또는 PID. 진행 상태 최대 2,048, 윈도우 만료 시 드롭. 단일 이벤트 평가기는 시퀀스 규칙을 건너뜀 |
| 모델 슬롯 | `model activate --slot a\|b`, `model rollback` | 번들 `manifest.json`의 파일 해시를 검증한 뒤 슬롯을 기록. 런타임 추론 경로는 여전히 `--models`/`SECURITAI_MODELS_DIR`가 결정하므로 자동 반영은 아님 |
| 플릿 롤업 | `fleet export/merge` | 이벤트 본문 없이 카운터만. `--key`가 있으면 HMAC-SHA256 서명, 병합은 다이제스트·서명 검증. 중앙 백엔드·RBAC·멀티테넌시는 여전히 없음 |

검증 (임시 DB, 2026-12-05, schema v3 유지): 결정 지문 저장 → replay `reproducible yes`, 규칙 추가 후 `no` (`rules 47 -> 48`); 반사실 `sec.http.sqli 제거 → allow`, `dashboard explain --counterfactual` 동일; `.zip → .sh` 배치가 `block`(risk 95, `local.seq.zip-then-sh`)로 기록되고 후보에서 규칙 비활성화 시 diff `changed 1`, 타임라인이 allow(0)→block(95) 표시; `bench gate` PASS(0.01 예산, p50 1.31ms)와 오탐 예산 실패 시 종료 코드 1; `policy diff` 후보 규칙의 오래된 integrity 무시(비교용); `contain file` 755→644(+quarantine)·`restore` 755와 `--mode` 지정; `incidents timeline`이 같은 context의 2건을 시간순 표시; `fleet export` 서명 → 병합 2호스트, 변조 롤업·잘못된 키 거부; `model activate` 슬롯 a/b·`rollback` 전환과 번들 변조 거부; `policy export`가 48개 중 3개를 Coraza로 컴파일하고 나머지는 이유와 함께 생략.

제한: 시퀀스 진행 상태는 프로세스 메모리라 이벤트별 `events ingest` 호출 사이에는 이어지지 않습니다. 지속 평가는 `agent run`/`proxy`/`tcp` 런타임에서만 유지됩니다.

## 요청 평판 게이트 (이번 추가)

`proxy run`과 `tcp run`이 **`allow_and_log` 결정의 볼륨**을 클라이언트별 슬라이딩 윈도(기본 60초)로 세고, 한도(기본 60회)를 넘으면 지수 백오프 ban(기본 5분, 최대 1시간) 동안 입장을 거부합니다. HTTP는 429 + `Retry-After`, TCP는 accept 직후 close입니다. 구현은 `engine/throttle`의 순수 상태 기계 + `client_throttle` 테이블(스키마 bump 없음) + 두 게이트웨이 배선입니다.

- **세지 않는 것**: `block`(이미 거부), `hold`(통과), 응답 방향 결정. 거부된 요청도 strike를 늘리지 않아 자기 강화 루프를 막습니다.
- **공유·영속**: ban은 SQLite에 저장되어 재시작과 다른 게이트웨이에서도 유지됩니다. 카운트 윈도/점수는 프로세스 메모리라 재시작 시 비어 있습니다(ban은 유지).
- **scope 고정**: 기존 ban이 있으면 TCP 관찰이 그 scope를 덮지 않습니다. HTTP 전용 ban은 TCP에서 통과하고 `http`로 남으며, ban 만료 후 새 ban에서만 설정 scope를 씁니다.
- **프라이버시·NAT**: 저장 키는 주소의 SHA-256. `--throttle-subnet-prefix 24|64`, `--throttle-exempt <CIDR>`, `--throttle-scope http|tcp|both`, `--throttle-tcp-unit connection|chunk`, `--throttle-dry-run`, `--no-throttle`.
- **시간 감쇠 점수**: `--throttle-mode score --throttle-score-per-request --throttle-score-threshold --throttle-score-half-life`는 고정 윈도 대신 반감 점수로 판단합니다. 점수는 재시작 시 초기화되고 ban은 유지됩니다.
- **tarpit**: `--throttle-tarpit <ms>`(0..60000)은 거부 전에 지연을 넣어 빠른 재시도를 늦춥니다. 지연 중에도 게이트웨이 작업을 점유하므로 짧게 유지해야 합니다.
- **신뢰 프록시**: `--throttle-trusted-proxy <CIDR>`가 있을 때만 `X-Forwarded-For`를 읽고, 오른쪽에서 왼쪽으로 신뢰 프록시를 건너뛰어 첫 비신뢰 주소를 클라이언트로 씁니다. 직접 피어가 신뢰 목록에 없으면 헤더를 무시합니다.
- **fleet 공유**: `throttle export/merge/import`가 해시 키 기반 ban을 파일로 옮깁니다. 다이제스트와 선택적 HMAC-SHA256을 검증하고, 병합은 더 긴 ban·많은 strike·넓은 scope를 보존합니다. 자동 전송·중앙 서버·RBAC는 없습니다.
- **한계**: DDoS 방어가 아니며, IP를 분산하는 공격자는 우회합니다. NAT 뒤 정상 사용자가 함께 ban될 수 있어 기본 60회/60초와 dry-run을 먼저 권합니다.

검증 (임시 DB, 2026-12-06): `/logme`에 risk 30 규칙을 설치해 allow_and_log를 만들고 `--throttle-allow-and-log 2`로 4회 요청 → 3번째까지 통과, 4번째 `429` + `Retry-After`; `throttle list`에 ban 표시; 프록시 재시작 후에도 `429`; `throttle unban` 후 재시작하면 200/404 통과; `--throttle-exempt 127.0.0.1/32`는 limit 0에서도 통과; HTTP 전용 ban 후 TCP PING은 `PONG`을 받고 DB scope는 `http` 유지; TCP ban(scope both)이 HTTP에서도 `429`; `--throttle-dry-run`은 ban을 저장하지 않고 `would throttle`만 기록; `--observe`는 3회 모두 통과하고 ban 0건; 신뢰 프록시의 X-Forwarded-For가 별도 클라이언트 키로 ban되고 직접 주소는 통과; tarpit 150ms가 거부 응답을 지연; score 모드는 두 번째 요청에서 ban을 만들고 세 번째가 `429`; `throttle export --key` → `merge` 2호스트 → `import`가 다른 DB에 적용되고 변조·잘못된 키를 거부. 단위 테스트 20개, 게이트웨이 통합 테스트 6개(HTTP 영속·unban, HTTP 전용 scope, TCP 공유, XFF, score, tarpit) 통과.

## 남은 작업 (우선순위)

1. **Apple entitlement 확보**: `com.apple.developer.endpoint-security.client` 승인 + 공증된 system extension + root. 승인 후 `agents/macos`에 `es_new_client` 수집기를 추가하면 규칙/위험도/정책 계층은 변경 없이 실행 전 차단까지 이어집니다.
2. **자동 격리 연결**: 위 훅이 생기면 `QuarantineStore`를 정책 결정에 연결합니다(현재는 수동 CLI만).
3. **Network Extension content filter**: 시스템 전역 연결 제어. 현재는 DNS/HTTP 프록시를 거치는 트래픽만 제어합니다.
4. **AI 잔여 미탐**: 바이너리 역직렬화 2건과 쿠키 세션 문맥만으로 라벨된 CSIC 5건. 전자는 구조화 바이너리 분석기, 후자는 서버 측 세션 상관 분석이 필요합니다. `network_anomaly_detector`는 `*_code` 인코딩을 함께 받아야 서빙 가능합니다.
5. **GUI 배포**: macOS 서명/공증, Windows 호스트에서 NSIS/MSI 번들 생성 및 WebView2 설치 검증.
6. **Windows 실행 검증**: 실제 Windows에서 `tasklist` 출력·FSEvents 동등 동작 확인. 부모 PID가 필요하면 `Get-CimInstance Win32_Process`로 교체.
7. **감사 핀 운용**: 사이드카 삭제가 의심될 때의 복구 절차(운영자 승인 후 재고정)를 CLI로 제공.
8. **릴리스 서명 키**: `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`를 넣은 릴리스 빌드와 키 관리 절차.


## 제로데이 운영 계층 (확장 완료)

12개 구상과 후속 로드맵 13개 항목을 구현했습니다. 항목별 상태·한계·외부 차단은 `docs/ZERODAY_ROADMAP.md`, 릴리스 검증 현황은 `docs/RELEASE_VERIFICATION.md`에 있습니다.

- `zeroday triage/card/feedback`: 3색 보류 큐, 판결 카드, 로컬 분석가 라벨(감사 기록) 및 대시보드 검토 큐 탭.
- `zeroday map/exposure`: 라우트·경량 데이터 흐름·미지원 확장자 보고, 카나리 경로, 가상 패치 만료 알림, 오프라인 자문 피드 SBOM 매칭.
- `patch lab`, `patch add/renew`, `proxy run --shadow-patch/--shadow-scope/--shadow-client`: 저장 이벤트 실험과 실트래픽 섀도 평가(판정 불변).
- 영속 회로 차단기(schema v5 `circuit_state`, 재시작 복원)와 하이브리드 드리프트 권고.
- `zeroday signals export/import/publish/fetch/revoke`: 해시 전용 서명 번들·철회 목록, `--min-hits`, 미리보기/적용 분리, 로컬 디렉터리 피드.
- `zeroday approval` Argon2id 패스프레이즈 요소, `patch break-glass-issue/remove/list/review` 단일 사용 토큰·사후 검토, `zeroday playbook` dry-run/실행/롤백.
- `zeroday fuzz` 결정론적 읽기 전용 변이 퍼징과 CI 게이트, `zeroday redteam` 회귀 하네스.
- `zeroday block-gate status/enable/disable`: 이인 승인(+패스프레이즈) 후 독립 증거 2종 이상과 결정론적 앵커가 갖춰진 hold만 block으로 승격하는 명시적 게이트. `triage/card`, 대시보드, 프록시 403, 감사·policy 버전·백업에 연결.
- `proxy run --serve-canary --rotate-canary-salt`, 제한 생존 모드 503 게이트, `zeroday backup` / `zeroday restore --confirm` 감사 체인 검증 복원.

검증: `securitai-policy` 26개, `securitai-runtime` 라이브러리 93개, `integration_pipeline` 33개, `zeroday_ops` 10개, 프록시 `zeroday_ops` 3개, 대시보드 8개 통과. 핫 패스 최적화로 release 성능 회귀 테스트(100개 정상 HTTP 이벤트, 임시 SQLite)가 중앙값 71.9ms에서 14.6ms로 줄었습니다(약 4.9배, 단일 호스트 마이크로벤치). `scripts/ci-gates.sh`가 fmt·전체 타깃 check·테스트·redteam·fuzz 게이트·백업/복원을 실행합니다. macOS Endpoint Security/Network Extension entitlement, 공증, Windows 실제 실행, 릴리스 서명 키는 이 호스트에서 검증할 수 없어 외부 차단으로 기록했습니다.
