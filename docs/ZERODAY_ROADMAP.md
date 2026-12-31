# 제로데이 대응 운영 계층: 구현 현황

이 문서는 “제로데이 해킹을 막기 위한 12개 구상”과 그 후속 로드맵 13개 항목의 구현 현황을 기록합니다. 구현하지 않았거나 외부 권한이 필요한 기능은 완료로 표시하지 않습니다.

공통 원칙은 기존 엔진과 같습니다.

- 관찰 모드가 기본이며, 모델·문맥·가져온 신호는 단독으로 **보류(hold)** 까지만 기여합니다.
- `block`은 결정론적 규칙, 정책, 명시적 평판 경로가 만듭니다. 예외는 **명시적으로 켠 교차 증거 블록 게이트** 하나이며, 이때도 독립 증거 2종 이상과 결정론적 앵커(규칙·완전한 4단계 체인·카나리)가 필수이고 모델·신호 단독은 여전히 불가합니다.
- 로컬 데이터는 밖으로 나가지 않습니다. 신호 피드는 서명된 해시만 로컬 디렉터리로 이동합니다.
- 측정값이 없으면 `n/a`/`None`으로 두고, 없는 성능이나 차단 효과를 지어내지 않습니다.

## 1. 12개 구상 구현 현황

| # | 구상 | 구현된 내용 | CLI | 테스트 위치 | 한계 |
|---|---|---|---|---|---|
| 1 | 불확실성 3색 보류 큐 | 저장된 결정을 `observe` / `review` / `deterministic` 분류, `model_only` 표시, 최신 분석가 라벨 포함 | `zeroday triage`, `zeroday feedback set/list` | `triage.rs`, `feedback.rs`, `zeroday_ops.rs` | 읽기 전용 분류·로컬 라벨만 저장 |
| 2 | 소스 접지형 그림자 API 지도 | 라우트·파일·sink·우선순위·카나리 경로, 경량 데이터 흐름(`tainted_flows`, `reachable`, `flow_sinks`, `SourceGrounding.flow`), 미지원 확장자 보고 | `zeroday map --app-source` | `source_context.rs`, `exposure.rs` | 어휘 기반 흐름 추적이며 AST/CFG 증명이 아님 |
| 3 | 가상 패치 실험실과 만기 회수 | 저장 이벤트 재생 `patch lab`, 실트래픽 섀도 평가(`--shadow-patch`, 범위 제한), TTL 만료·회수 | `patch lab`, `patch add/renew/remove/expire`, `proxy run --shadow-patch` | `patch_lab.rs`, `shadow_patch.rs`, proxy 테스트 | `patch lab`의 최근 HTTP 트랜잭션 재생은 미구현 |
| 4 | 행위 회로 차단기 | `context_id`/PID 단위 download→execute→persist→exfil 15분 창, hold-only 기여, 상태를 SQLite `circuit_state`에 저장하고 재시작 시 복원 | 엔진 내부(`posture`/`survival`에서 간접 확인) | `circuit.rs`, `zeroday_ops.rs` | 단일 호스트 SQLite 공유이며 이벤트 스트림/분산 전파 없음 |
| 5 | 하이브리드 불일치 감시기 | 최근 256건 window의 sparse/dense 차이·양성 비율, `insufficient_data/stable/watch/drift` + 상태별 권고 | `zeroday drift` | `drift.rs` | 텔레메트리 전용, 자동 재보정·모델 교체 없음 |
| 6 | 소스 기반 카나리 sink | 결정론적 `/__securitai_canary__/...` 경로, 접근 시 risk 61 hold-only, salt 지정·회전, 프록시 로컬 디코이 404 | `zeroday map`, `proxy run --serve-canary --rotate-canary-salt` | `source_context.rs`, proxy 테스트 | 소스 파일을 수정하지 않음, 허용 목록·스캐너 예외 없음 |
| 7 | 프라이버시 보존 신호 교환소 | SHA-256 해시만 담은 schema·만료·digest·HMAC 번들, 미리보기/적용 분리, `--min-hits`, 서명 철회 목록, 디렉터리 게시/가져오기, seen 중복 방지 | `zeroday signals export/import/publish/fetch/revoke` | `signals.rs`, `zeroday_ops.rs` | 로컬 디렉터리 전송만 지원, 중앙 서버·객체 스토리지 없음 |
| 8 | 공격 표면 만기 지도 | 라우트 우선순위, 가상 패치 만료 여부·임박 알림, SBOM 컴포넌트, 오프라인 자문 피드 매칭 | `zeroday exposure [--advisory-feed ...]` | `exposure.rs`, `advisory.rs`, `zeroday_ops.rs` | 온라인 CVE 조회 없음, 라우트-패치 커버리지 매핑 없음 |
| 9 | 이인 승인 격리와 브레이크글래스 | 두 로컬 계정 + 선택적 Argon2id 패스프레이즈 요소, 단일 사용·시간 제한 브레이크글래스 토큰(관리자 발급), 사용 후 사후 검토 | `zeroday approval set-passphrase/status/clear`, `patch add --by/--second`, `patch break-glass-issue/remove/list/review` | `breakglass.rs`, `zeroday_ops.rs` | 로컬 계정 이름은 신원 증명이 아님, 패스프레이즈는 공유 비밀 |
| 10 | 로컬 적대적 레드팀 하네스 | 고정 공격 12건/정상 7건 읽기 전용 평가, 변이 퍼징(`redteam`), 결정론적 리콜/오탐 게이트 | `zeroday redteam`, `zeroday fuzz --min-recall --fail-on-benign-block` | `redteam.rs`, `fuzzing.rs` | 합성 코퍼스이며 독립 평가가 아님 |
| 11 | 분석가용 판결 카드 | 탐지·이벤트·증거·규칙·감사·소스 접지·3색 분류·권고·피드백 라벨을 결합, 대시보드 검토 큐와 연동 | `zeroday card <id>`, 대시보드 검토 큐 탭 | `triage.rs`, `dashboard` 테스트 | SLA 타이머는 없음, 라벨은 자동 재학습/규칙 변경에 쓰지 않음 |
| 12 | 방어 시간 예산과 오프라인 생존 모드 | `normal/rules_only/restricted` 판정과 플레이북, 제한 모드에서 프록시 503 전환, 오프라인 백업·복원 | `zeroday survival`, `zeroday backup`, `zeroday restore`, `proxy run` | `survival.rs`, proxy 테스트, `zeroday_ops.rs` | 읽기 전용 감사 큐·예외 경로는 미구현, 복원은 새 DB 파일에 대한 오프라인 절차 |

## 2. 후속 13개 항목 구현 현황

| # | 항목 | 상태 | 구현 내용 | 남은 한계 / 외부 차단 |
|---|---|---|---|---|
| 1 | GUI 검토 큐·판결 카드 | **부분 구현** | 대시보드 `GET /api/triage`, `GET /api/judgment/<id>`, `POST /api/feedback`, 검토 큐 탭·카드·라벨 폼. 라벨은 로컬 저장 + `analyst.feedback` 감사 | 데스크톱 GUI 반영, 검토 SLA 타이머, 승인/보류/거부 워크플로 버튼은 미구현 |
| 2 | 가상 패치 실트래픽 섀도·카나리 범위 | **부분 구현** | 프록시가 실제 요청을 후보 규칙으로 기록만 평가(`observe_shadow_patch`), `--shadow-scope`/`--shadow-client` 범위 제한, 평가/매치/새 제한 카운트, `--serve-canary` 로컬 디코이 404, `--rotate-canary-salt` | `patch lab`의 최근 HTTP 트랜잭션 재생, 샘플링·비동기 평가 상한은 미구현 |
| 3 | MFA/패스프레이즈 이인 승인·브레이크글래스 토큰 | **구현(권한 경로 일부 미검증)** | Argon2id 해시 `v1$salt$hash`만 저장, `SECURITAI_APPROVAL_PASSPHRASE` 공급, 패치/정책/갱신/플레이북에 적용. 브레이크글래스는 관리자 발급·1..60분·단일 사용·사용 후 `pending` 사후 검토·감사 | 실제 root에서 토큰 발급/사용/검토 성공 경로는 이 호스트에서 실행 불가(비관리자 거부 경로는 테스트). 공유 패스프레이즈는 사용자별 MFA가 아님 |
| 4 | 경량 AST/데이터흐름 소스 분석 | **부분 구현** | 라우트 핸들러 내 요청 입력/파라미터→sink 흐름을 경량 어휘 추적으로 추출, `SourceApiRoute.reachable/tainted_flows/flow_sinks`, `SourceGrounding.flow`, 미지원 확장자 보고 | tree-sitter 등 실제 AST/CFG 파서는 도입하지 않음. 지원 밖 언어는 추측하지 않고 미지원으로만 집계 |
| 5 | 카나리 실제 배포·수명주기 | **구현(로컬 옵트인)** | 프록시 opt-in `--serve-canary`로 카나리 경로에 Securitai 흔적 없는 디코이 404, 트랜잭션 `canary_served` 기록, salt 회전, 기본 결정론 경로 유지 | 소스 자동 수정·스테이징 배포 자동화 없음, salt는 재시작 간 영속되지 않음(회전 시 매번 새 랜덤), 정상 스캐너 허용 목록 없음 |
| 6 | 드리프트 대응·적대적 퍼징 | **부분 구현** | 결정론적 변이 퍼징(읽기 전용, 공격 회수율·정상 제한률·게이트 플래그), 드리프트 보고서에 상태별 권고 | 오프라인 재보정 후보 생성, 모델 패리티/오탐 예산 심사, 승인 기반 모델 배포 파이프라인은 미구현 |
| 7 | 분석가 피드백 라벨 | **구현(로컬)** | schema v5 `analyst_feedback`, 라벨 3종, 카드/큐/CLI/대시보드 API, 감사 기록, 재기록 시 최신 라벨 대체 | 자동 재학습·라벨 사용 추적(버전 고정), 보존 기간 자동 삭제, 동의 절차는 미구현 |
| 8 | 영속·분산 회로 상태 | **부분 구현** | 전이 시 SQLite `circuit_state` 저장, 기동/신규 컨텍스트 복원, 재시작 후 체인 유지 통합 테스트 | 단일 호스트 DB 공유만 지원, 게이트웨이-엔드포인트 간 이벤트 스트림/분산 동기화 없음, 오래된 상태 행 정리 정책 없음 |
| 9 | 승인 기반 대응 플레이북 | **부분 구현** | `virtual_patch` 설치/롤백, `hosts_block` 추가/롤백(모두 이인 승인+패스프레이즈, dry-run, 감사). 실제 hosts 수정은 관리자 권한 필요 | 세션 보류·프록시 DNS 차단·격리·자격 증명 회수 플레이북은 미구현. 자동 트리거가 아닌 운영자 명령 실행 |
| 10 | 오프라인 생존 모드 실제 동작 | **구현(핵심)** | 프록시가 `restricted` 모드에서 업스트림 연결 전 503 반환·통계 기록, 백업(`VACUUM INTO`)과 `--confirm` 복원(새 DB 경로), 무결성·schema·감사 체인 검증 | 읽기 전용 감사 큐/운영자 예외 해제 절차 없음, 복원은 실행 중 DB 핫스왑이 아님(운영자가 `--db`로 전환), 모드 캐시 5초 |
| 11 | 신호 교환 전송·철회·프라이버시 | **구현(로컬 파일 피드)** | 서명 필수 `publish`, `fetch --apply` 미리보기/적용, 만료·서명·digest 검증, `--min-hits`, seen digest 중복 방지, 철회 목록 서명·병합·즉시 제거, 병합(union) 적용 | 네트워크/오브젝트 스토리지 전송 없음, `--min-hits`는 단순 관측 횟수 필터이며 형식적 k-익명/PIA 아님, 해시 상관관계 위험 잔존 |
| 12 | SBOM 자문 매칭·만기 자동화 | **구현(오프라인)** | 오프라인 자문 JSON의 digest/HMAC·신선도·만료 검증, `not_affected` VEX 제외, 내장 SBOM semver 정확/범위 매칭, 패치 만료 임박 알림(`patch_alerts`), 프록시 30초 주기 만료 회수, 승인 기반 갱신 CLI | 온라인 CVE/자문 자동 동기화 없음, 자동 갱신/제거 정책은 사람 승인 필요, 자문 피드는 운영자가 공급 |
| 13 | 릴리스·플랫폼 검증 | **부분 구현 / 외부 차단** | `scripts/ci-gates.sh`(fmt, 전체 check, 런타임/통합/프록시/대시보드 테스트, redteam, fuzz 게이트, 백업/복원), `docs/RELEASE_VERIFICATION.md` | macOS Endpoint Security/Network Extension entitlement, 공증, Windows 실제 실행, 릴리스 서명 키는 이 호스트에서 검증 불가 |

## 3. 교차 증거 블록 게이트 (25개 항목 업그레이드)

기존 25개 항목은 관찰·검증·승인·복구 중심이었고, 모델·문맥·신호는 `hold`까지만 만들었습니다. 이번 업그레이드는 `engine/runtime/src/block_gate.rs`와 정책의 `block_gate` 절을 추가해, 운영자가 **이인 승인(+패스프레이즈)** 으로 게이트를 켠 경우에만 `hold`를 새 `block`으로 승격합니다.

### 동작 조건

- 기본 정책(`Policy::free_default`)은 `block_gate = None`이며 기존 동작(hold-only)을 유지합니다.
- `zeroday block-gate enable --min-evidence N --min-risk R --min-confidence C --by A --second B`는 정책 버전을 올리고 `policy.update.approval`, `block_gate.enable` 감사를 남깁니다. `--min-evidence`는 2..=6만 허용하고, `--min-confidence`는 정책의 `min_confidence_block`보다 낮을 수 없습니다.
- 게이트는 `policy_outcome.decision == hold`, `analysis_failure == false`, `applied_max_decision`이 `block`을 막지 않음, 위험도/신뢰도 하한 충족일 때만 평가합니다.
- 서로 다른 증거 종류가 `min_evidence`개 이상이고, 그중 하나 이상이 결정론적 앵커여야 합니다. 같은 종류의 기여가 여러 개 있어도 1종으로 셉니다.
- 승격 시 `PolicyOutcome`만 `block`으로 바뀌고 `block-gate:` 이유, `block_gate.promote` 감사, `BlockGateReport`(증거·임계값·사유)가 남습니다. 위험도 평가·규칙·모델·분석가 라벨은 바뀌지 않습니다.

### 증거 종류

| 종류 | 앵커 여부 | 연결된 항목 |
|---|---|---|
| `deterministic_rule` | 예 | 규칙 매칭, `zeroday triage/card`, `patch` 가상 패치/정책 |
| `circuit_chain` | 예 (4단계 완전 체인만) | 행위 회로 차단기(다운로드→실행→지속→유출), 2~3단계는 hold |
| `canary_route` | 예 | 소스 카나리 sink, `zeroday map`, `--serve-canary` |
| `imported_signal` | 아니오 | 서명·만료·철회 검증된 해시 신호 피드 |
| `source_flow` | 아니오 | 라우트 로컬 데이터흐름(`tainted_flows`, `flow_sinks`, `source-context:flow`) |
| `model_signal` | 아니오 | `ai-zeroday`, `ai-http-semantic`, `ai-tcp-semantic`, `ai-smb-structural`, `ai-http-static` |

### 25개 항목 연결

1. **3색 보류 큐**: `block_ready`/`block_gate`/`evidence_classes`를 항목에 추가하고 `[BLOCK-READY]`·`[GATE BLOCK]` 태그를 표시합니다.
2. **소스 API 지도·데이터흐름**: `source-context:flow` 증거를 추가해 `source_flow` 보강 증거로 사용합니다.
3. **가상 패치 실험실·TTL 패치·섀도 평가**: 설치된 패치 매칭은 `deterministic_rule` 앵커가 되고, 게이트 정책 버전·다이제스트가 replay에 반영됩니다.
4. **행위 회로 차단기**: SQLite 영속 체인 복원을 유지하며 완전한 4단계 체인만 앵커로 인정합니다.
5. **하이브리드 드리프트**: 판정을 바꾸지 않고 게이트 상태·증거 종류를 posture/status에서 투명하게 보고합니다.
6. **소스 카나리**: 카나리 히트는 두 번째 독립 증거가 있을 때만 앵커로 block을 만들 수 있습니다.
7. **프라이버시 신호 교환소**: 가져온 해시 일치는 보강 증거일 뿐 앵커가 아니며, 철회·미리보기·최소 히트 규칙을 유지합니다.
8. **공격 표면 만기 지도·오프라인 자문**: 정책 버전과 만료·자문 상태가 게이트 활성화의 운영 근거로 남고, 온라인 조회는 하지 않습니다.
9. **이인 승인·브레이크글래스**: 게이트 enable/disable도 두 로컬 계정과 Argon2id 패스프레이즈로 보호하고 감사합니다.
10. **레드팀·퍼징**: 읽기 전용 하네스·CI 게이트를 유지하면서 게이트 단위/통합/프록시 회귀 테스트를 추가했습니다.
11. **판결 카드·대시보드**: 카드에 `block_readiness`와 게이트 적용 여부를 표시하고, 대시보드 검토 큐가 준비/차단 상태를 표시합니다.
12. **생존 모드·백업/복원**: 게이트 정책은 SQLite 정책과 함께 백업·복원되며 restricted 모드 503 게이트는 그대로 유지됩니다.
13. **후속 13개 항목**: CLI `zeroday block-gate status/enable/disable`, 정책 절, 예시 `examples/policy-block-gate.json`, 대시보드 카탈로그·API, 프록시 403 차단, 문서·CI 게이트까지 연결했습니다.

### 정직한 한계

- 게이트는 정책 결정을 `block`으로 바꾸고 프록시·TCP·DNS 게이트웨이가 이를 집행합니다. OS 커널 수준 차단은 여전히 entitlement가 필요합니다.
- 동적 증거(카나리·회로·가져온 신호·소스 흐름·모델)는 오프라인 replay에서 재구성되지 않으므로 replay는 해당 분석기 차이를 보고합니다.
- `min_evidence` 2 미만, 결정론적 앵커 없음, 모델 단독, 신호 단독은 정책 검증과 게이트 평가에서 거부됩니다.
- 자동으로 게이트를 켜거나 모델·라벨로 정책을 바꾸지 않습니다.

## 4. 새 CLI 요약

```bash
# 내장 6단계 모델로 이벤트 1건 채점(읽기 전용)
securitai zeroday score examples/events/suspicious-process.json --json

# 검토 큐, 판결 카드, 분석가 라벨
securitai zeroday triage --limit 20
securitai zeroday card <detection_id>
securitai zeroday feedback set <detection_id> --label confirmed_threat --analyst alice --note "verified"
securitai zeroday feedback list

# 교차 증거 블록 게이트
securitai zeroday block-gate status
securitai zeroday block-gate enable --min-evidence 2 --min-risk 60 --min-confidence 0.70 --by alice --second bob
securitai zeroday block-gate disable --by alice --second bob
securitai policy set examples/policy-block-gate.json --by alice --second bob

# 승인 패스프레이즈와 브레이크글래스
SECURITAI_APPROVAL_PASSPHRASE=... securitai zeroday approval set-passphrase
securitai zeroday approval status
securitai patch add candidate-rule.json --ttl-hours 24 --by alice --second bob
securitai patch renew <rule_id> --by alice --second bob --ttl-hours 24
securitai patch break-glass-issue <rule_id> --operator root --reason "emergency" --ttl-minutes 15
securitai patch break-glass-remove <rule_id> --operator root --reason "emergency" --token <token>
securitai patch break-glass-review <token_id> --reviewer bob --note "reviewed"
securitai policy set policy.json --by alice --second bob

# 플레이북, 퍼징, 백업/복원
securitai zeroday playbook run-patch candidate-rule.json --by alice --second bob --dry-run
securitai zeroday playbook run-hosts-block malware.example --by alice --second bob --dry-run --hosts-file /tmp/hosts
securitai zeroday playbook rollback <run_id> --operator alice --reason "rollback"
securitai zeroday fuzz --iterations 64 --seed 20261224 --min-recall 0.70 --fail-on-benign-block
securitai zeroday backup --out backup.db
securitai zeroday restore backup.db --to restored.db --confirm

# 신호 피드와 철회
securitai zeroday signals publish --out-dir feed --days 7 --key key.bin --min-hits 2
securitai zeroday signals fetch --dir feed --key key.bin --apply
securitai zeroday signals revoke --kind http_payload --hash <64hex> --by alice --feed feed --key key.bin

# 오프라인 자문 피드와 만기 알림
securitai zeroday exposure --app-source ~/src/my-app --advisory-feed advisories.json --feed-key feed.key --max-feed-age-days 30 --expiring-hours 24

# 프록시 섀도 패치·카나리
securitai proxy run --mode reverse --upstream 127.0.0.1:3000 --shadow-patch candidate-rule.json \
  --shadow-scope /api/ --shadow-client 127.0.0.1 --serve-canary --rotate-canary-salt --app-source ~/src/my-app
```

## 5. 검증 요약

- `cargo test -p securitai-policy --lib`: 26개 통과.
- `cargo test -p securitai-runtime --lib`: 93개 통과 (블록 게이트 단위 테스트 8개, 규칙 다이제스트 캐시 무효화 테스트 포함).
- `cargo test -p securitai-tests --test integration_pipeline`: 33개 통과.
- `cargo test -p securitai-tests --test zeroday_ops`: 10개 통과 (기존 9개 + 규칙·카나리 hold의 승인 후 block 승격·감사·해제 회귀).
- `cargo test -p securitai-proxy --test zeroday_ops`: 3개 통과 (카나리 디코이·섀도 범위, 제한 모드 503, 게이트 block의 업스트림 전 403 차단).
- `cargo test -p securitai-dashboard --lib`: 8개 통과 (검토 큐/판결 카드/피드백 API 포함).
- `cargo test -p securitai-enforcement --lib`: 24개 통과.
- `cargo test -p securitai-tests --test security`: 5개 통과, `--test performance`: 13개 통과.
- `cargo test -p securitai-proxy`: 40개 통과, 1개 ignored (기존 ignored 포함).
- `scripts/ci-gates.sh` 구성: fmt, `cargo check --workspace --all-targets`, 위 테스트, redteam, fuzz 게이트, 백업·복원, `zeroday block-gate status` 스모크.
- CLI 스모크(임시 DB): 블록 게이트 상태/활성화/정책 표시/비활성화, 피드백 기록/조회, 승인 패스프레이즈 설정·누락 거부, 패치 설치/갱신·만료 임박 알림, 플레이북 dry-run/실행/롤백, fuzz 실행, 백업/복원 후 탐지 유지, 신호 게시/미리보기/적용/철회/재적용, 정책 승인 저장, 비관리자 브레이크글래스 발급 거부 확인.

## 6. 의도적으로 하지 않은 것

- 게이트 없이 또는 결정론적 앵커 없이 모델·문맥·가져온 신호만으로 `block`을 만드는 것.
- 소스 파일·페이로드 원문을 외부로 내보내는 것.
- 소스 파일을 자동으로 수정해 카나리를 심는 것.
- 자동 재학습·자동 모델 교체·자동 정책 변경·자동 게이트 활성화.
- 온라인 CVE/평판 서버와의 자동 통신. 자문과 신호는 오프라인 입력/로컬 디렉터리만 사용합니다.
- OS 커널 수준 차단(Endpoint Security/Network Extension entitlement 확보 전에는 관찰·프록시 경로만 동작).
