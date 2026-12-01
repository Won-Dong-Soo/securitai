# 단계 현황

각 단계는 계획서 §12의 완료 기준으로 판정했습니다. **구현하지 않은 것을 완료로 표시하지 않습니다.**

| Phase | 내용 | 상태 | 근거 / 남은 일 |
|---|---|---|---|
| 0 | 환경 조사 | **완료** | Rust 1.98.1 / macOS 27.2 arm64. macOS ES·NE entitlement 조사(`docs/ARCHITECTURE.md` §6) |
| 1 | Securitai Core | **완료** | 이벤트 스키마·검증, Event/Rule/Risk/Policy 엔진, SQLite, CLI. `cargo test --workspace` 통과 |
| 2 | Endpoint Protection | **부분 완료** | FSEvents 파일 감시 + `ps` 프로세스 폴링 에이전트(`agent run`), 수동 격리/복구(`quarantine add/list/restore/delete`, 해시 검증). **실행 전 차단·자동 격리는 미구현**: `com.apple.developer.endpoint-security.client`(Apple 승인) + 공증 system extension + root 필요 |
| 3 | Web Protection | **부분 완료** | HTTP/1.1 파서(`securitai-waf`: 스머글링·폴딩·크기 거부), 역프록시(`proxy run`, block→403, hold→통과·기록, 엔진 실패 시 503), 미들웨어 진입점(`inspect`). **semantic AI + HTTP 가드레일 18종**으로 held-out 99.35% 탐지/1.20% 오탐(mac·NAS 동일). **TLS 종단 미구현**(평문 HTTP만) |
| 4 | Network Protection | **부분 완료** | 로컬 DNS 포워더(`net dns`, block→NXDOMAIN, hold→통과), `netstat` TCP 연결 수집 + 선택적 평가(`net connections --scan`). **시스템 전역 필터는 미구현**: Network Extension 필요 |
| 5 | Behavior Protection | **완료** | 상한/TTL 문맥 저장(`engine/context`), 프로세스 폭주 탐지 → `system_behavior` 이벤트, 사건 그룹화(`record_incident` upsert), CLI `incidents` |
| 6 | AI Integration | **완료(HTTP)** | `ai-http-semantic` L2 로지스틱(2–5 character n-gram, 29,588 weights, threshold 0.7951)을 Rust에 내장. held-out **98.52% recall / 1.00% FP**, 규칙 결합 **99.35% / 1.20%**. 기존 joblib `ai-http-static` 패리티(확률 2e-16)도 유지. network anomaly·behavior extractor는 재현 불가 사유와 함께 미서빙 |
| 7 | Licensing / Premium | **완료** | Ed25519 서명 라이선스(오프라인 검증), 기기 바인딩, 7일 오프라인 유예, `license_cache` 영속화, `license status/activate/deactivate/issue`. Free tier는 항상 완전 동작 |
| 8 | GUI / Productization | **부분 완료** | Tauri v2 데스크톱 콘솔(`apps/desktop`, macOS `.app` 46MB 번들 빌드, Windows `.exe` sidecar + NSIS/MSI 설정) + loopback 웹 대시보드(토큰·Host/Origin/CSRF 검사·CSP), **전 CLI 명령 제어**, 서명 업데이트 검증/적용/롤백, 설치 스크립트, macOS LaunchAgent 설치. **Windows GUI 번들은 Windows 호스트에서 빌드 필요**, **업데이트 다운로드 미구현** |
| 9 | Cross-platform | **부분 완료** | CLI는 macOS arm64·Linux x86_64(NAS) 빌드/실행, Windows MSVC `cargo xwin check/build` 검증. `agents/platform` trait + 공용 관찰 루프, Windows는 `notify` + `tasklist /fo csv`. **Windows 실제 하드웨어 실행 미검증**, 부모 PID 미제공으로 트리 문맥 퇴화, 실행 전 차단은 전 플랫폼 없음 |

## 단계별 검증 근거

| 항목 | 검증 방법 | 결과 |
|---|---|---|
| 전체 빌드 | `cargo build --workspace` | 경고 0 |
| 변경 관련 테스트 | `cargo test -p securitai-ai -p securitai-waf -p securitai-rules -p securitai-runtime` | **99개 통과, 1 ignored, 실패 0** |
| GUI 번들 | `cd apps/desktop && bun run build:unsigned` | **macOS `Securitai.app` 46MB 빌드 성공** (CLI sidecar 포함) |
| Windows CLI | `cargo xwin build -p securitai-cli --release --target x86_64-pc-windows-msvc` | **PE32+ `.exe` 26MB 생성** (실제 Windows 호스트 실행은 미검증) |
| HTTP 탐지 | 실제 `proxy run` + held-out 2,078건 | **1,072/1,079 = 99.35%, 오탐 12/999 = 1.20%** (mac p50 5.81ms / NAS p50 5.49ms) |
| 격리/복구 | 임시 DB에서 `quarantine add` → `list` → `restore --target` → `cmp` | 복원본이 원본과 바이트 동일, `restored` 표시 |
| 사건 그룹화 | SQLi 이벤트 2건(동일 `context_id`) 인제스트 → `incidents` | `high / open / Blocked activity in ctx:demo` |
| 라이선스 | `license issue --dev-key` → `activate` → `status` | `tier premium`, 만료일 표시 |
| 업데이트 | `update sign-dev` → `check` → `apply` → `rollback` | v1→v2 교체, `.previous` 백업, 롤백 후 v1 복원 |
| 웹 프록시 | 실제 HTTP 서버 앞단에서 benign/sqli 요청 | `benign=200`, `sqli=403`, stats 1 forwarded / 1 blocked |
| 대시보드 | `dashboard run` 후 curl | `health=200`, 토큰 없음 `401`, 토큰 있음 `200`, 사건 JSON 반환 |
| 에이전트 | `agent run --watch <dir>` 중 `.pdf.sh` 생성 | `file_created` block(risk 82), 인시던트 생성 |
| DNS | 가짜 업스트림 + 3개 block 규칙 | 정상 도메인 전달, 차단 도메인 NXDOMAIN |
| 감사 핀 | `diagnostics` + 사이드카 삭제 | 신규 DB `pinned head matches`(0600), 삭제 후 `pinned head 없음`이 유지되고 재생성되지 않음 |
| LaunchAgent | `agent service status`(읽기 전용) + 단위 테스트의 `plutil -lint` | plist 경로·label·미설치 상태 보고, 생성 plist가 lint 통과 |
| AI 패리티 | `model verify` (sklearn 1.9.1 기준 5행) | 예측 5/5, 확률 편차 2.2e-16, 특징 인덱스 동일·값 편차 4.4e-16 |
| AI 게이트 | Free/Premium + 임시 DB | Free: `locked`, Premium: `active`, 빈 번들: `failed` + rules 유지 |
| AI 판정 | SQLi 이벤트 수집(Premium) | `analysis_source=rules+ai-http-static`, risk 62.3 → hold(모델 단독 차단 불가 확인) |
| AI 고정 픽스처 | `cargo test -p securitai-ai` (커밋된 28KB 번들) | 매 실행마다 sklearn 기준 4행 재생 일치, 변조 블롭 거부, 양성/주입 분리 확인 |
| AI 정규화 | 3클래스 픽스처 | sklearn은 single-label multiclass에서 시그모이드를 행 합으로 정규화 → 번들에 기록해 Rust가 동일 적용 |

## 남은 작업 (우선순위)

1. **Apple entitlement 확보**: `com.apple.developer.endpoint-security.client` 승인 + 공증된 system extension + root. 승인 후 `agents/macos`에 `es_new_client` 수집기를 추가하면 규칙/위험도/정책 계층은 변경 없이 실행 전 차단까지 이어집니다.
2. **자동 격리 연결**: 위 훅이 생기면 `QuarantineStore`를 정책 결정에 연결합니다(현재는 수동 CLI만).
3. **Network Extension content filter**: 시스템 전역 연결 제어. 현재는 DNS/HTTP 프록시를 거치는 트래픽만 제어합니다.
4. **AI 잔여 미탐**: 바이너리 역직렬화 2건과 쿠키 세션 문맥만으로 라벨된 CSIC 5건. 전자는 구조화 바이너리 분석기, 후자는 서버 측 세션 상관 분석이 필요합니다. `network_anomaly_detector`는 `*_code` 인코딩을 함께 받아야 서빙 가능.
5. **GUI 배포**: macOS 서명/공증, Windows 호스트에서 NSIS/MSI 번들 생성 및 WebView2 설치 검증.
6. **Windows 실행 검증**: 실제 Windows에서 `tasklist` 출력·FSEvents 동등 동작 확인. 부모 PID가 필요하면 `Get-CimInstance Win32_Process`로 교체.
7. **감사 핀 운용**: 사이드카 삭제가 의심될 때의 복구 절차(운영자 승인 후 재고정)를 CLI로 제공.
8. **릴리스 서명 키**: `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`를 넣은 릴리스 빌드와 키 관리 절차.
