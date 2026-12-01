# 단계 현황

각 단계는 계획서 §12의 완료 기준으로 판정했습니다. **구현하지 않은 것을 완료로 표시하지 않습니다.**

| Phase | 내용 | 상태 | 근거 / 남은 일 |
|---|---|---|---|
| 0 | 환경 조사 | **완료** | Rust 1.98.1 / macOS 27.2 arm64. macOS ES·NE entitlement 조사(`docs/ARCHITECTURE.md` §6) |
| 1 | Seruritai Core | **완료** | 이벤트 스키마·검증, Event/Rule/Risk/Policy 엔진, SQLite, CLI. `cargo test --workspace` 통과 |
| 2 | Endpoint Protection | **부분 완료** | FSEvents 파일 감시 + `ps` 프로세스 폴링 에이전트(`agent run`), 수동 격리/복구(`quarantine add/list/restore/delete`, 해시 검증). **실행 전 차단·자동 격리는 미구현**: `com.apple.developer.endpoint-security.client`(Apple 승인) + 공증 system extension + root 필요 |
| 3 | Web Protection | **부분 완료** | HTTP/1.1 파서(`securitai-waf`: 스머글링·폴딩·크기 거부), forward/reverse 프록시(`proxy run`, block→403, hold→통과·기록, 엔진 실패 시 503), 미들웨어 진입점(`inspect`). HTTPS CONNECT는 기본 불투명 터널이며 `--mitm-host` 지정 호스트에 한해 선택적 TLS 종단을 지원합니다. 임시 CA/loopback 원본을 사용한 MITM 통합 테스트는 통과했으며, CA 배포·운영 및 실제 배포 환경 검증은 남아 있습니다. |
| 4 | Network Protection | **부분 완료** | 로컬 DNS 포워더(`net dns`, block→NXDOMAIN, hold→통과), `netstat` TCP 연결 수집 + 선택적 평가(`net connections --scan`). **시스템 전역 필터는 미구현**: Network Extension 필요 |
| 5 | Behavior Protection | **완료** | 상한/TTL 문맥 저장(`engine/context`), 프로세스 폭주 탐지 → `system_behavior` 이벤트, 사건 그룹화(`record_incident` upsert), CLI `incidents` |
| 6 | AI Integration | **부분 완료** (임시 모델 + 별도 NEXUS 트랙) | 사용자 제공 joblib → Rust 번들 변환(`scripts/export_models.py`) + `engine/ai` HTTP 요청 추론. 별도 `engine/nexus`는 A–F 8개 ONNX 모델을 프록시 feature로 제한 적용하며, F의 HTTP sequence 어댑터는 16개 요청을 요구하고 context 점수만 제공합니다. 기존 A–E 번들 parity는 6/7 성공, D HDFS 모델은 inference panic으로 unavailable; F 어댑터와 학습 데이터 전체 간 replay parity는 미검증. network anomaly·behavior extractor는 재현 불가 사유와 함께 미서빙. 정확도 미측정 |
| 7 | Licensing / Premium | **완료** | Ed25519 서명 라이선스(오프라인 검증), 기기 바인딩, 7일 오프라인 유예, `license_cache` 영속화, `license status/activate/deactivate/issue`. Free tier는 항상 완전 동작 |
| 8 | GUI / Productization | **부분 완료** | loopback 읽기 전용 웹 대시보드(토큰·Host/Origin 검사·CSP, TS 클라이언트), 서명 업데이트 검증/적용/롤백, 설치 스크립트(`scripts/install.sh`), macOS LaunchAgent 설치(`agent service`, plist 생성 + `plutil -lint`, 자동 로드 안 함). **데스크톱 GUI 미구현**, **업데이트 다운로드 미구현** |
| 9 | Cross-platform | **부분 완료** | `agents/platform` trait + 공용 관찰 루프. macOS/Linux 관찰 구현, Windows는 `notify` + `tasklist /fo csv` 관찰 구현(Windows 빌드에서만 capability 보고). **Windows 실제 하드웨어 미검증**, 부모 PID 미제공으로 트리 문맥 퇴화, 실행 전 차단은 전 플랫폼 없음 |

## 단계별 검증 근거

| 항목 | 검증 방법 | 결과 |
|---|---|---|
| 전체 빌드 | `cargo build --workspace` | 경고 0 |
| 전체 테스트 | `cargo test --workspace --no-fail-fast` | 최근 실행: **363개 통과, 1개 실패, 1 ignored**. 실패: `securitai-adapter-network::dns::tests::blocked_names_get_nxdomain_and_clean_names_are_forwarded` (upstream answer count 0, expected 1); isolated rerun also failed. |
| 격리/복구 | 임시 DB에서 `quarantine add` → `list` → `restore --target` → `cmp` | 복원본이 원본과 바이트 동일, `restored` 표시 |
| 사건 그룹화 | SQLi 이벤트 2건(동일 `context_id`) 인제스트 → `incidents` | `high / open / Blocked activity in ctx:demo` |
| 라이선스 | `license issue --dev-key` → `activate` → `status` | `tier premium`, 만료일 표시 |
| 업데이트 | `update sign-dev` → `check` → `apply` → `rollback` | v1→v2 교체, `.previous` 백업, 롤백 후 v1 복원 |
| 웹 프록시 | 실제 HTTP 서버 앞단에서 benign/sqli 요청 | `benign=200`, `sqli=403`, stats 1 forwarded / 1 blocked |
| TLS MITM | loopback TLS 원본 + 임시 origin/proxy CA; OS trust store 변경 없음 | allowlisted HTTPS 요청 200, SQLi 요청 403, origin은 benign 요청만 수신 |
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
| NEXUS 번들 parity | `cargo test -p securitai-nexus --test parity -- --nocapture` | 기본 포함 F 모델의 ONNX shape/inference smoke 통과. 전체 학습 번들의 A–E parity는 명시적으로 전체 bundle을 선택해야 하며, 이전 전체-bundle 검증에서는 D HDFS만 unavailable. 프록시 피처 어댑터의 학습 parity는 이 테스트 범위 밖 |

### NEXUS 입력의 알려진 정확성 한계

- 과거에는 프록시 인스턴스별 shared observation window 때문에 B sequence와 E graph가 클라이언트·목적지 간 혼합됐습니다. 현재 client IP + destination hostname + port별 상태로 분리하고 1,024개 컨텍스트로 제한합니다(FIFO eviction). B는 review 상한, E는 기록 전용이어서 직접 차단 영향은 제한됐습니다. 같은 IP를 공유하는 프로세스는 네트워크 정보만으로 구분되지 않습니다.
- flow 입력은 패킷이 아닌 HTTP transaction 근사치입니다(`duration_us=0`, 본문 길이 기반 바이트, 요청당 1 observation, packet-level fields 미관측). B/C는 OOD로 표시되며 B/C의 점수 기여는 review를 넘지 않습니다.
- 기본 포함된 것은 F HTTP 모델 하나뿐입니다. 전체 학습 번들의 A–E 모델은 제공된 full bundle을 별도로 선택할 때만 사용할 수 있습니다.
- A는 EMBER 기반 97개 근사 피처를 PE 본문에서 재계산합니다. NEXUS 모델의 inference parity가 이 feature extraction parity를 의미하지 않습니다.

## 남은 작업 (우선순위)

1. **Apple entitlement 확보**: `com.apple.developer.endpoint-security.client` 승인 + 공증된 system extension + root. 승인 후 `agents/macos`에 `es_new_client` 수집기를 추가하면 규칙/위험도/정책 계층은 변경 없이 실행 전 차단까지 이어집니다.
2. **자동 격리 연결**: 위 훅이 생기면 `QuarantineStore`를 정책 결정에 연결합니다(현재는 수동 CLI만).
3. **Network Extension content filter**: 시스템 전역 연결 제어. 현재는 DNS/HTTP 프록시를 거치는 트래픽만 제어합니다.
4. **AI 실사용 모델**: 임시 baseline을 실제 데이터로 교체하고 정확도·오탐률을 측정. `network_anomaly_detector`는 `*_code` 인코딩을 함께 받아야 서빙 가능.
5. **데스크톱 GUI**: SwiftUI 또는 Tauri. 현재 UI는 loopback 웹 대시보드입니다.
6. **Windows 검증**: 실제 Windows에서 `tasklist` 출력·FSEvents 동등 동작 확인. 부모 PID가 필요하면 `Get-CimInstance Win32_Process`로 교체.
7. **감사 핀 운용**: 사이드카 삭제가 의심될 때의 복구 절차(운영자 승인 후 재고정)를 CLI로 제공.
8. **릴리스 서명 키**: `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`를 넣은 릴리스 빌드와 키 관리 절차.
