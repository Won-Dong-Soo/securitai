# 릴리스·플랫폼 검증 현황

이 문서는 로드맵 13번(릴리스·플랫폼 검증)의 현재 상태를 정직하게 기록합니다. 이 저장소가 실행된 호스트에서 실제로 검증한 것과, 외부 권한·서명 인프라가 있어야만 검증할 수 있는 것을 구분합니다.

## 1. 이 호스트에서 검증한 것

| 항목 | 명령 | 결과 |
|---|---|---|
| 포맷 | `cargo fmt --all -- --check` | 통과 |
| 전체 타깃 컴파일 | `cargo check --workspace --all-targets` | 통과 |
| 정책 모델·검증 | `cargo test -p securitai-policy --lib` | 26개 통과 (블록 게이트 포함) |
| 엔진 런타임 단위 테스트 | `cargo test -p securitai-runtime --lib` | 93개 통과 (블록 게이트 8개, 규칙 다이제스트 캐시 테스트 포함) |
| 통합 파이프라인 | `cargo test -p securitai-tests --test integration_pipeline` | 33개 통과 |
| 제로데이 운영 통합 | `cargo test -p securitai-tests --test zeroday_ops` | 10개 통과 (승인 후 게이트 block 승격 포함) |
| 프록시 섀도·카나리·생존·블록 게이트 | `cargo test -p securitai-proxy --test zeroday_ops` | 3개 통과 (게이트 block 업스트림 전 403) |
| 대시보드 검토 큐·피드백 API | `cargo test -p securitai-dashboard --lib` | 8개 통과 |
| 승인 계정·패스프레이즈 | `cargo test -p securitai-enforcement --lib` | 24개 통과 |
| 보안 회귀 | `cargo test -p securitai-tests --test security` | 5개 통과 |
| 성능 회귀 | `cargo test -p securitai-tests --test performance` | 13개 통과 |
| 프록시 전체 | `cargo test -p securitai-proxy` | 41개 통과, 1개 ignored |
| 레드팀 게이트 | `securitai zeroday redteam --json` | 공격 12/12, 정상 오탐 0/7, 종료 코드 0 |
| 변이 퍼징 게이트 | `securitai zeroday fuzz --iterations 64 --seed 20261224 --min-recall 0.70 --fail-on-benign-block` | 회수율 78.12%, 정상 제한 0, 종료 코드 0 |
| 백업·복원 | `securitai zeroday backup` → `securitai zeroday restore --confirm` | 무결성 `ok`, schema v5, 감사 체인 검증, 복원 DB에서 탐지 유지 |
| 블록 게이트 CLI | `zeroday block-gate status/enable/disable` | 기본 비활성, 이인 승인 후 활성화·정책 버전 증가·비활성화 확인 |
| 핫 패스 최적화 | `cargo test --release -p securitai-tests --test performance end_to_end_persistence_throughput_is_reasonable -- --nocapture` 3회 | 100개 정상 HTTP 이벤트 중앙값 71.9ms → 14.6ms (약 4.9배, 임시 SQLite 단일 호스트 측정) |

위 게이트를 한 번에 실행하려면:

```bash
bash scripts/ci-gates.sh
```

CI에서는 이 스크립트를 릴리스 전 필수 잡으로 연결하는 것을 전제로 합니다. 저장소에는 아직 GitHub Actions 워크플로 파일이 없으므로, 외부 CI 시스템에서 이 스크립트를 호출해야 합니다.

## 2. 이 호스트에서 검증할 수 없는 것 (외부 차단)

| 항목 | 필요한 것 | 현재 상태 |
|---|---|---|
| macOS Endpoint Security 실행 전 차단 | `com.apple.developer.endpoint-security.client` entitlement(Apple 승인), 공증된 system extension, root | 미검증·미활성. CLI는 관찰 모드이며 OS 차단을 주장하지 않음 |
| macOS Network Extension 시스템 전역 필터 | Network Extension entitlement, 서명·공증 | 미검증·미활성. HTTP/TCP 프록시와 DNS 포워더 경로만 검증 |
| macOS 앱 공증·서명 | Developer ID 인증서, Apple 공증 자격 | 이 호스트에서 수행 불가 |
| Windows 실제 실행 검증 | Windows 호스트, MSVC 툴체인, WebView2/NSIS | 미검증. 크로스 컴파일 확인은 별도 |
| 릴리스 서명 키 관리 | `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`가 들어간 릴리스 빌드와 키 보관 절차 | 이 호스트에서 수행 불가 |
| 대시보드 데스크톱 패키징 | Tauri 번들 서명·설치 검증 | 웹 대시보드는 검증, 데스크톱 번들은 미검증 |

## 3. 릴리스 전 체크리스트

1. `bash scripts/ci-gates.sh`가 통과해야 합니다.
2. 플랫폼 훅을 활성화하는 빌드는 위 외부 항목을 실제 서명·공증·호스트에서 검증한 뒤에만 배포합니다.
3. fuzz/redteam 기준을 낮추는 변경은 사유와 측정값을 함께 기록합니다. 모델·규칙 자동 변경은 없습니다.
4. 릴리스 노트에는 이 문서의 "외부 차단" 항목이 여전히 미검증인지 명시합니다.
