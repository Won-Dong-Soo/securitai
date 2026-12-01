# Seruritai Security

로컬 중심 보안 플랫폼. 파일·프로그램 실행, 웹 요청, 네트워크 통신, 시스템 행동을 **하나의 이벤트 스키마**로 정규화하고, 규칙 기반 탐지 → 위험도 평가 → 정책 결정의 단일 파이프라인으로 처리합니다.

현재 상태: **Phase 0–9의 기반 구성요소 구현**. 실행 전 차단, 시스템 전역 네트워크 필터, 데스크톱 GUI, Windows 검증 등은 부분 구현 또는 미구현이며 자세한 상태는 [단계 현황](docs/PHASES.md)을 참고하세요. `engine/ai`는 사용자가 제공한 임시 joblib 모델을 순수 Rust 추론으로 연결하고(`model status/score/verify`), 별도 `engine/nexus`는 데이터셋별 NEXUS 모델을 프록시 트래픽의 제한된 맥락에 연결합니다.

운영체제 수준의 실행 전 차단·자동 격리·시스템 전역 네트워크 필터는 macOS entitlement(Apple 승인) 없이는 불가능하므로 **구현하지 않았고, 구현한 것처럼 보고하지 않습니다**. 엔진은 `enforcement: enforce` 설정을 부트스트랩에서 거부합니다.

## 지금 실제로 동작하는 것

| 영역 | 상태 | 내용 |
|---|---|---|
| 이벤트 스키마 | 동작 | 11종 이벤트, 유형별 필수 필드 검증, 크기/깊이/키 제한 |
| Event Engine | 동작 | 비동기 우선순위 큐, 중복 제거, 재시도, dead-letter, 지연 측정 |
| Rule Engine | 동작 | 선언형 JSON 규칙 14종 내장, all/any 결합, 우선순위, 충돌 검사, SHA-256 무결성 |
| Risk Engine | 동작 | 분석기 trait, 가중·상호보강 집계(평균 아님), 실패 시 불확실성 상승 |
| Policy Engine | 동작 | Free 기본 정책, allow/log/hold/block, 이벤트 유형별 실패 폴백, entitlement 게이트 |
| Storage | 동작 | SQLite 마이그레이션, 트랜잭션, 보존, JSON 내보내기, 해시 체인 감사 로그, 무결성 검사 |
| Endpoint 관찰 | 동작 | FSEvents 파일 감시(`notify`) + `ps` 프로세스 폴링, 온디맨드 SHA-256 스캔 |
| 격리 (수동) | 동작 | `quarantine add/list/restore/delete` — 복사 후 해시 검증, 명시 요청 없으면 원본 보존, 복원 시 덮어쓰기 거부 |
| 웹 방어 | 동작 | HTTP/1.1 파서(스머글링 거부, 크기 제한) + forward/reverse 프록시(`proxy run`). HTTPS는 기본 불투명 CONNECT 터널이며, 명시한 `--mitm-host`에만 선택적으로 TLS 종단 검사 |
| 미들웨어 WAF | 동작 | `securitai-waf::parse_head` + `inspect`로 애플리케이션 내부 검사 |
| 네트워크 관찰 | 동작 | 로컬 DNS 포워더(`net dns`, 차단 시 NXDOMAIN) + `netstat` TCP 연결 수집(`net connections`) |
| 행동 분석 | 동작 | 문맥 저장(상한·TTL), 프로세스 폭주 탐지(`system_behavior` 이벤트), 사건(incident) 그룹화 + `incidents` |
| 감사 무결성 | 동작 | 해시 체인 + **체인 헤드 외부 고정**(`<db>.audit-head`, 0600) 으로 일관되게 재작성된 DB도 탐지 |
| 라이선싱 | 동작 | Ed25519 서명 라이선스, 기기 바인딩, 오프라인 유예(7일), `license status/activate/deactivate/issue` |
| 업데이트 | 동작 | 서명 매니페스트 검증, SHA-256 확인, 원자적 교체 + `.previous` 백업, `update rollback` |
| 대시보드 | 동작 | `dashboard run` — loopback 전용, Bearer 토큰(0600 파일), Host/Origin 검사, 읽기 전용 |
| 플랫폼 추상화 | 동작 | `agents/platform` trait. macOS/Linux는 FSEvents+`ps`, Windows는 `notify`+`tasklist /fo csv` (Windows 빌드에서만 관찰 capability 보고) |
| 서비스 설치 | 동작 | `agent service install/uninstall/status` — `~/Library/LaunchAgents` plist 생성 + `plutil -lint` 검증, **자동 로드 안 함** |
| CLI | 동작 | status, scan, events, rules, policy, diagnostics, agent, quarantine, incidents, proxy, net, update, dashboard, license, model, nexus |
| AI (로컬 추론) | 동작(Premium) | 사용자 제공 `static_classifier.joblib` → Rust 번들로 변환해 오프라인 추론. `ai-http-static` 분석기, sklearn과 확률 편차 2e-16로 일치. 모델 신뢰도 0.65 → 단독 차단 불가. `model status/score/verify` |
| NEXUS 모델 | 부분 동작(Premium) | `engine/nexus`의 8개 ONNX 아티팩트(A–F)를 모델별 적용성에 따라 실행·기록. F는 실제 HTTP 요청 16개 시퀀스 피처를 사용하고, client-IP/destination 세션 상태와 학습 변환을 적용하되 context 점수만 제공합니다. 학습 파이프라인 전체와의 재생 parity는 별도 검증이 필요합니다 |

## 지금 동작하지 않는 것 (의도적으로 미구현)

- **실행 전 차단**: macOS `com.apple.developer.endpoint-security.client` entitlement(Apple 승인) + 공증된 system extension + root가 필요합니다. 이 빌드에는 없습니다. 모든 결정은 기록되지만 프로세스는 중단되지 않습니다.
- **자동 격리**: 같은 훅이 필요합니다. 수동 `quarantine add`만 가능합니다.
- **시스템 전역 네트워크 필터**: Network Extension content filter가 필요합니다. DNS 프록시와 HTTP 프록시를 **거쳐가는 트래픽만** 보호합니다.
- **HTTPS 운영 검증**: 기본 HTTPS CONNECT는 평문을 보지 않는 불투명 터널입니다. `--mitm-host`로 명시한 호스트만 로컬 CA를 이용해 선택적으로 검사하고, 업스트림 TLS 인증서는 검증합니다. 임시 CA를 사용한 loopback MITM 통합 테스트는 있지만, CA 신뢰 배포·운영 절차와 실제 배포 환경 검증은 남아 있습니다.
- **네트워크 이상 탐지 모델**: 함께 주신 `network_anomaly_detector.joblib`은 `src_ip_code`/`dst_ip_code`/`request_host_code` 정수 인코딩이 동봉되지 않아 입력을 재현할 수 없습니다. 추측값을 넣지 않고 미서빙으로 보고합니다(`model status`).
- **모델 정확도**: 학습 데이터(CSIC 2010)가 없어 정확도·오탐률을 측정하지 못했습니다. 임시 모델이며 timestamp 원-핫(184,107 카테고리) 누수로 일반화가 약합니다. 자세한 내용은 `models/README.md`.
- **데스크톱 GUI (SwiftUI/Tauri)**: 구현하지 않았습니다. UI는 loopback 웹 대시보드입니다.
- **업데이트 자동 다운로드**: 검증·적용·롤백은 구현했고, 파일을 가져오는 일은 운영자 몫으로 남겼습니다.
- **Windows 검증**: 관찰 구현은 있으나 이 빌드는 macOS에서만 실행·검증했습니다. CSV 파서만 단위 테스트했고, 실제 Windows 하드웨어 검증은 남아 있습니다. `tasklist`에 부모 PID가 없어 프로세스 트리 문맥이 한 버킷으로 퇴화합니다.
- **DB 전체 암호화**: SQLite 메타데이터·이벤트 DB 파일 자체는 암호화하지 않습니다. 캡처한 HTTP 요청/응답 본문은 기본적으로 별도 `body_blobs` 테이블에 AES-256-GCM으로 암호화되며, 키는 데이터 디렉터리의 `body-key`(0600) 또는 `SECURITAI_BODY_KEY`에서 가져옵니다. `SECURITAI_BODY_ENCRYPTION=off`는 암호화를 비활성화합니다.

`seruritai status` / `seruritai diagnostics`는 위 목록을 항상 함께 출력합니다. AI가 실제로 로드되면 해당 항목만 목록에서 제외됩니다.

## 빌드와 테스트

```bash
cargo build --workspace          # 디버그 빌드 (경고 0)
cargo build --release            # 릴리스 빌드
cargo test --workspace           # 357개 통과 + 2 ignored (프로덕션 번들 패리티, 로컬 NEXUS 프록시 probe)
```

요구 사항: Rust 1.82+ (검증 환경: rustc 1.98.1), macOS 또는 Linux. SQLite는 `rusqlite` bundled 기능으로 함께 컴파일됩니다.

## 사용

```bash
# 상태 / 스캔 / 이벤트
cargo run -p securitai-cli -- status
cargo run -p securitai-cli -- scan ./README.md
cargo run -p securitai-cli -- events ingest examples/events/mixed-batch.json
cargo run -p securitai-cli -- events list --limit 10

# 규칙 / 정책 / 진단
cargo run -p securitai-cli -- rules list
cargo run -p securitai-cli -- rules test examples/events/suspicious-process.json
cargo run -p securitai-cli -- policy show
cargo run -p securitai-cli -- diagnostics

# 엔드포인트 관찰 에이전트 (파일 + 프로세스, 관찰 모드)
cargo run -p securitai-cli -- agent run --watch ~/Downloads --duration 60

# 수동 격리 / 복원 (원본은 --remove-original 없이는 보존)
cargo run -p securitai-cli -- quarantine add ./suspicious.bin --reason "user report"
cargo run -p securitai-cli -- quarantine list
cargo run -p securitai-cli -- quarantine restore <ID> --target ./restored.bin
cargo run -p securitai-cli -- incidents

# 웹 방어 프록시 (HTTP/HTTPS, block=403 / hold=통과·기록)
cargo run -p securitai-cli -- proxy run --mode reverse --listen 127.0.0.1:8787 --upstream 127.0.0.1:8080
# HTTPS 검사 호스트를 명시할 때만 TLS 종단 (클라이언트가 로컬 CA를 신뢰해야 함)
cargo run -p securitai-cli -- proxy run --listen 127.0.0.1:8787 --mitm-host example.test

# 네트워크 관찰
cargo run -p securitai-cli -- net dns --listen 127.0.0.1:5353 --upstream 1.1.1.1:53
cargo run -p securitai-cli -- net connections --scan

# 라이선스 (개발 키로 테스트 라이선스 발급)
cargo run -p securitai-cli -- license status
cargo run -p securitai-cli -- license issue --user me@example.test --days 30 --out ./license.json --dev-key
cargo run -p securitai-cli -- license activate ./license.json
cargo run -p securitai-cli -- license deactivate

# 업데이트 (서명 검증 + 원자적 교체 + 롤백)
cargo run -p securitai-cli -- update check ./manifest.json
cargo run -p securitai-cli -- update apply ./manifest.json --artifact ./seruritai-v2 --current ./current-bin
cargo run -p securitai-cli -- update rollback --current ./current-bin

# 로컬 대시보드 (읽기 전용, 토큰은 URL fragment로 전달)
cargo run -p securitai-cli -- dashboard run --listen 127.0.0.1:8788

# NEXUS 모델 상태 및 로컬 번들 검증
cargo run -p securitai-cli -- nexus status
cargo run -p securitai-cli -- nexus verify

# proxy에서 NEXUS 사용 (유효한 AI 허용 라이선스 필요)
cargo run -p securitai-cli -- --nexus-bundle "$HOME/securitai-aitraining/artifacts/nexus" proxy run --mode reverse --upstream 127.0.0.1:5000 --listen 127.0.0.1:8787
```

데이터베이스 기본 경로는 macOS에서 `~/Library/Application Support/Seruritai Security/securitai.db`이며, `--db <PATH>` 또는 `SECURITAI_DB` 환경변수로 바꿀 수 있습니다. 데모에는 임시 경로를 권장합니다:

```bash
cargo run -p securitai-cli -- --db /tmp/seruritai-demo/demo.db status
```

## 구조

```
engine/core        공통 도메인 타입(이벤트 스키마, 검증, 해시, 설정)
engine/event       비동기 이벤트 엔진(큐, 중복 제거, 지표)
engine/rules       선언형 규칙 엔진 + 내장 규칙 14종
engine/risk        위험도 분석기 trait + 집계기
engine/ai          로컬 모델 번들 로더 + TF-IDF/원-핫/OvR 추론 (오프라인)
engine/nexus       데이터셋별 NEXUS ONNX 모델 로더, 적용성·피처 어댑터
engine/policy      정책 엔진 + Free 기본 정책 + entitlement 게이트
engine/storage     SQLite 저장소, 감사 로그, 보존, 내보내기, 격리/사건/라이선스 캐시
engine/enforcement capability 정직 보고 + 복사 기반 격리 저장소
engine/context     행동 문맥 저장(상한/TTL), 폭주 탐지, 사건 그룹화
engine/runtime     조합 루트(SecurityEngine) — 모듈을 연결하는 유일한 곳
adapters/file      FSEvents 감시 + 필터 + 이벤트 매핑
adapters/network   로컬 DNS 포워더 + netstat 연결 수집
web-module/middleware  HTTP 파서/정규화 (WAF 코어, 프레임워크 비의존)
web-module/proxy       HTTP forward/reverse 프록시 (403 차단, 선택적 allowlisted TLS MITM)
agents/platform    플랫폼 trait + 공용 관찰 루프 + `ps` 파서
agents/macos       FSEvents + `ps` 관찰 + LaunchAgent 설치(`service.rs`)
agents/linux       FSEvents(`inotify`) + `ps` 관찰
agents/windows    notify + tasklist 관찰(Windows 빌드 전용), 실행 차단 없음
licensing          Ed25519 라이선스, 기기 바인딩, 오프라인 유예
update             서명 매니페스트 검증, 스테이징 검증, 원자적 교체/롤백
apps/cli           `seruritai` CLI
apps/dashboard     loopback 읽기 전용 대시보드(HTML + TypeScript 클라이언트)
tests/             통합 / 보안 / 성능 테스트
docs/              아키텍처, 이벤트 스키마, 규칙, API, 단계 현황
```

`engine/runtime`은 계획서 구조에 없던 조합 루트로, 모듈 간 순환 의존 없이 파이프라인을 한 곳에서 조립하기 위해 추가했습니다.

## 설치

```bash
./scripts/install.sh          # 릴리스 빌드 후 ~/.local/bin/seruritai 로 설치
./scripts/uninstall.sh        # 바이너리 제거 (데이터는 남김)
```

root가 필요한 시스템 경로 설치는 하지 않습니다. `SECURITAI_PREFIX`로 설치 위치를 바꿀 수 있습니다.

## 문서

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 모듈 의존성, 파이프라인, 위험도/정책 공식, macOS 권한 조사
- [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) — 이벤트 봉투와 유형별 필수 필드
- [docs/RULES.md](docs/RULES.md) — 규칙 포맷, 연산자, 무결성, 내장 규칙 목록
- [docs/API.md](docs/API.md) — Rust API, CLI, 대시보드 HTTP API, 미구현 항목
- [docs/PHASES.md](docs/PHASES.md) — Phase 0–9 상태표와 남은 작업

## 보안 고려 사항 (현재 구현 기준)

- 규칙은 데이터이며 코드를 실행하지 않습니다. 필드 경로는 화이트리스트 루트만 허용하고 `__` 접두사를 거부합니다.
- 모든 SQL은 바인딩 파라미터를 사용합니다.
- 저장 직전 `authorization`, `cookie`, `password`, `token` 등 민감 키를 `[redacted]`로 치환합니다.
- 감사 로그는 이전 엔트리 해시를 포함하는 체인으로 변조를 탐지하고, 체인 헤드를 DB 밖 사이드카(`<db>.audit-head`, 0600)에 고정합니다. DB 전체를 일관되게 재작성하면 핀 불일치로 `BROKEN at audit-head`가 됩니다. 사이드카를 지우면 `pinned head 없음`으로 **경고가 유지**되며(다음 append가 삭제를 덮어써 지우지 않음) 복구는 운영자가 명시적으로 판단해야 합니다.
- 대시보드는 loopback에만 바인딩하고, Bearer 토큰(`dashboard-token`, 0600)과 Host/Origin 검사를 요구하며, 상태를 바꾸는 엔드포인트가 없습니다.
- HTTP 프록시는 `Content-Length`/`Transfer-Encoding` 충돌, 헤더 폴딩, 과대 헤더·본문을 거부합니다. 엔진이 결정을 못 내면 503으로 **fail closed** 합니다.
- **개발 서명 키 주의**: 이 빌드는 라이선스·업데이트 검증에 개발 키를 사용합니다. 릴리스 빌드는 `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`를 넣어야 하며, 개발 키로 서명한 라이선스/매니페스트는 테스트 전용입니다(`license status`, `diagnostics`가 경고를 표시).
- DNS 프록시는 차단 결정에만 NXDOMAIN을 반환하고, `hold`는 통과시킵니다. 0.75 신뢰도 가중치 때문에 원격 채널은 **여러 규칙이 일치**해야 block에 도달합니다.

## 알려진 한계

- 프로세스 관찰은 `ps` 폴링이라 아주 짧게 사는 프로세스를 놓칠 수 있습니다(자기 자신과 `ps`는 무시).
- SQLite 연결은 뮤텍스 하나로 보호합니다(로컬 단일 에이전트 워크로드 전제).
- Windows 관찰은 미구현입니다.
- GUI는 미구현입니다. AI는 임시 모델 기준으로만 검증되었습니다(정확도 미측정).
