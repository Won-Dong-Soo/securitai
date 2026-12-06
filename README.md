# Securitai Security

로컬 중심 보안 플랫폼입니다. 파일·프로세스·웹 요청·네트워크 연결을 하나의 이벤트 스키마로 정규화하고, **규칙 → 위험도 → 정책 결정** 파이프라인으로 처리합니다.

> **상태: pre-1.0 / 로컬 검증 단계.** Phase 0–9 파이프라인은 구현되어 있지만, 아래의 미구현 항목 때문에 프로덕션 보안 제품으로 간주하면 안 됩니다. 운영 환경에서는 먼저 `--observe`로 오탐을 측정하세요.

## 한눈에

```
파일 / 프로세스 / HTTP / TCP / DNS
                │
                ▼
        이벤트 정규화·검증
                │
                ▼
   규칙 엔진 (내장 47종 + 사용자 규칙)
                │
                ▼
   위험도 분석 (규칙 + 선택적 로컬 AI)
                │
                ▼
   정책 결정: allow / allow_and_log / hold / block
                │
                ▼
   SQLite 감사 로그 · 대시보드 · 게이트웨이 집행
```

- **로컬 우선**: 기본 저장소는 SQLite이며, 모델 추론도 오프라인 번들로 동작합니다.
- **규칙은 데이터**: 규칙은 JSON이며 코드를 실행하지 않습니다. 필드 경로는 화이트리스트 루트만 허용합니다.
- **관찰 우선**: 엔드포인트 실행 차단과 자동 격리는 OS entitlement가 필요해 구현하지 않았습니다. 현재 결정은 기록·표시됩니다.
- **게이트웨이 집행**: `proxy run`과 `tcp run`은 실제 트래픽을 차단할 수 있습니다. 기본값과 관찰 모드를 아래에서 확인하세요.

## 지금 구현된 것

| 영역 | 상태 | 내용 |
|---|---|---|
| 이벤트 스키마 | 구현 | 11종 이벤트, 유형별 필수 필드, 크기·깊이·키 제한 |
| Event Engine | 구현 | 비동기 우선순위 큐, 중복 제거, 재시도, dead-letter, 지연 측정 |
| Rule Engine | 구현 | 내장 규칙 **47종**(비-HTTP 10 · HTTP 31 · SMB 6), all/any 결합, 우선순위, 충돌 검사, SHA-256 무결성 |
| Risk / Policy | 구현 | 분석기 trait, 상호보강 집계, Free 기본 정책, 유형별 실패 폴백, entitlement 게이트 |
| Storage | 구현 | SQLite 마이그레이션, 트랜잭션, 보존, JSON 내보내기, 해시 체인 감사 로그 |
| Endpoint 관찰 | 구현 | FSEvents/`notify` 파일 감시 + `ps`/`tasklist` 프로세스 폴링, 온디맨드 SHA-256 |
| 수동 격리 | 구현 | `quarantine add/list/restore/delete` — 복사 후 해시 검증, 원본은 명시 요청 없이 보존 |
| HTTP 게이트웨이 | 구현 | HTTP/1.1 파서(스머글링 거부, 크기 제한), forward/reverse 프록시, WAF + semantic AI |
| HTTPS 검사 | 선택 구현 | `--mitm-host`와 로컬 CA로 TLS 종단. CA 자동 설치·신뢰 등록은 하지 않음 |
| TCP 게이트웨이 | 구현 | 평문 TCP 양방향 검사, 기본 enforce(BLOCK 시 연결 종료), `--observe` 지원 |
| SMB 검사 | 구현(opt-in) | `--smb`: SMB1/SMB2 프레이밍, share/path/access/IOCTL/NTLMSSP, 연결 단위 sequence |
| 네트워크 관찰 | 구현 | 로컬 DNS 포워더(`net dns`) + `netstat` 연결 수집(`net connections`) |
| 행동 분석 | 구현 | 문맥 저장(상한·TTL), 프로세스 폭주 탐지, 사건 그룹화 |
| 대시보드 / tail | 구현 | loopback 전용 Bearer 토큰, Host/Origin/CSRF 검사, 조회 + CLI 제어 + tail |
| 라이선싱 / 업데이트 | 구현 | Ed25519 서명, 기기 바인딩, 오프라인 유예, 서명 매니페스트 검증·롤백 |
| NEXUS A–F 모델 | 구현 | `nexus status/verify`로 로드·적용 범위·해시·1회 실행 지연 확인 |
| 로컬 AI | 구현(Premium) | HTTP/TCP/SMB 오프라인 번들 추론. `--no-ai`로 규칙만 사용 |
| 운영 계약 | 구현 | `decision replay/counterfactual`, `bench reproduce/gate`, `policy diff/export`, `contain file/restore`, `incidents timeline`, `fleet export/merge`, `model activate/rollback`, 시퀀스 규칙. 결정 지문은 별도 테이블(스키마 버전 bump 없음). 제한은 `docs/PHASES.md` 참고 |
| 요청 평판 게이트 | 구현 | `proxy run`/`tcp run`이 `allow_and_log` 볼륨으로 클라이언트를 일시 거부(HTTP 429, TCP 연결 종료). `throttle list/unban/reset`, `--throttle-*`, 영속 ban |

## 빠른 시작

요구 사항: **Rust 1.82+** (검증 환경 rustc 1.98.1), macOS/Linux/Windows(MSVC). SQLite는 `rusqlite` bundled 기능으로 함께 빌드됩니다.

```bash
cargo build --workspace
cargo build -p securitai-cli --release

# 데모는 임시 DB를 사용
./target/debug/securitai --db /tmp/securitai-demo/demo.db status
./target/debug/securitai --db /tmp/securitai-demo/demo.db scan ./README.md
```

설치:

```bash
./scripts/install.sh      # 릴리스 빌드 후 ~/.local/bin/securitai
./scripts/uninstall.sh    # 바이너리 제거, 데이터는 보존
```

`SECURITAI_PREFIX`로 설치 위치를 바꿀 수 있습니다. 시스템 경로 설치나 root 권한은 사용하지 않습니다.

## 주요 명령

`cargo run -p securitai-cli --` 대신 릴리스 바이너리 `securitai`를 기준으로 표기합니다. 모든 명령은 `--json`과 `--db <PATH>`를 전역으로 받습니다.

### 상태·이벤트·규칙

```bash
securitai status
securitai diagnostics
securitai events ingest examples/events/mixed-batch.json
securitai events list --limit 10
securitai events export --output /tmp/events.json
securitai events prune --days 30

securitai rules list
securitai rules test examples/events/suspicious-process.json
securitai rules conflicts
securitai rules install ./custom-rules.json
securitai rules enable sec.http.sqli
securitai rules disable sec.http.sqli

securitai policy show
securitai incidents --limit 20
```

### 엔드포인트 관찰·격리

```bash
# 관찰 모드: 파일 + 프로세스, 기본 60초
securitai agent run --watch ~/Downloads --duration 60

# macOS LaunchAgent plist만 생성하며 자동 로드하지 않음
securitai agent service install --watch ~/Downloads
securitai agent service status
securitai agent service uninstall

# 수동 격리: 원본은 --remove-original 없이는 보존
securitai quarantine add ./suspicious.bin --reason "user report"
securitai quarantine list
securitai quarantine restore <ID> --target ./restored.bin
securitai quarantine delete <ID>
```

### 재현·벤치·배포 계약

```bash
# 1) 결정 재현: 입력(규칙·정책·모델·이벤트) 지문으로 다시 평가
securitai decision replay <DETECTION_ID>

# 12) 반사실: 결정을 뒤집는 최소 규칙 변경
securitai decision counterfactual <DETECTION_ID>
securitai dashboard explain <DETECTION_ID> --counterfactual

# 2·11) 라벨 코퍼스 재현과 오탐 예산 게이트
securitai bench reproduce corpus.json --out report.json
securitai bench gate corpus.json --fp-budget 0.01 --min-tpr 0.95

# 3) 정책 PR: 후보 정책·규칙이 뒤집는 결정을 비교(설치하지 않음)
securitai policy diff --rules candidate-rules.json --limit 200
securitai policy diff --policy candidate-policy.json

# 9) 정책 → 외부 WAF 컴파일
securitai policy export --target coraza --out securitai.conf
securitai policy export --target cloudflare --out securitai.json

# 4) 실행 권한 제거(선택적 시간 벌기, 커널 차단 아님)
securitai contain file ./download.bin
securitai contain restore ./download.bin

# 5) 사건 타임라인: 같은 context의 파일→프로세스→HTTP 상관
securitai incidents list
securitai incidents timeline <INCIDENT_ID>

# 8) 모델 번들 슬롯 활성화·롤백(매니페스트 해시 검증)
securitai model activate ./bundle --slot a --dry-run
securitai model activate ./bundle --slot a
securitai model rollback

# 10) 플릿 롤업: 카운터만 서명해 내보내고 병합
securitai fleet export --out fleet.json --key rollout.key
securitai fleet merge fleet-a.json fleet-b.json --out fleet.json --key rollout.key
```

- **결정 지문**: `decision_fingerprints` 테이블(스키마 `user_version`은 3 유지, 오래된 빌드는 이 테이블을 무시)에 엔진·이벤트 스키마·이벤트 해시·규칙·정책·분석기·등급·결정·위험도를 기록합니다. 지문 기능 이전 결정은 지문이 없어 replay가 명시적으로 거부합니다.
- **벤치**: `bench`는 `evaluate_with`로 평가하며 탐지·사건·감사를 **저장하지 않습니다**. `tpr`/`fpr`은 `hold`+`block`을 표시된 것으로 계산하고, p50/p95는 같은 경로의 지연입니다.
- **정책 diff**: 저장된 결정과 후보 재계산을 비교합니다(후보는 설치하지 않음). 시퀀스 규칙은 여러 이벤트에 걸쳐 완성되므로, 후보 비교에서 `current drift`로 따로 보고합니다.
- **contain**: 실행 비트 제거 + macOS `com.apple.quarantine` 속성. 서명된 앱·이미 승인된 앱·이미 실행 중인 프로세스는 막지 못하므로 **보안 경계가 아니라 시간 벌기**입니다. `contain restore`가 권한을 복원합니다.
- **모델 슬롯**: 번들의 `manifest.json`(`{"files":[{"path","sha256"}]}` 또는 배열)을 검증한 뒤 슬롯 a/b에 기록합니다. 런타임이 그 설정을 자동으로 읽지는 않으므로, 실제 추론 경로는 `--models`/`SECURITAI_MODELS_DIR`가 결정합니다.
- **플릿 롤업**: 이벤트 본문은 내보내지 않고 카운터만 내보냅니다. `--key`가 있으면 HMAC-SHA256으로 서명하고, 병합은 다이제스트(그리고 키가 있으면 서명)를 검증합니다.
- **시퀀스 규칙**: 규칙에 `sequence: {within_ms, steps}`를 넣으면 `conditions` 없이 여러 이벤트에 걸친 규칙이 됩니다. 상관 키는 `context_id`(없으면 프로세스 ID)입니다.

### 클라이언트 요청 평판 게이트

`proxy run`과 `tcp run`은 **`allow_and_log` 결정**을 클라이언트별 60초 슬라이딩 윈도로 세고, 한도를 넘으면 일정 기간 입장을 거부합니다. HTTP는 `429 Too Many Requests` + `Retry-After`, TCP는 accept 직후 연결 종료입니다. `block`/`hold`는 이미 다른 경로에서 처리되므로 세지 않고, 거부된 요청은 벌점(strike)을 늘리지 않습니다. `--throttle-mode score`는 고정 윈도 대신 시간에 따라 반감되는 점수로 판단하고, `--throttle-tarpit`은 거부 전에 지연을 넣습니다.

```bash
# 기본값: allow_and_log 60회/60초, 첫 ban 5분, 지수 백오프 최대 1시간
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080

# 한도·기간·면제 조정 (IPv4 /24, IPv6 /64로 묶어 셀 수도 있음)
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 \
  --throttle-allow-and-log 30 --throttle-window 60 \
  --throttle-ban 300 --throttle-max-ban 3600 \
  --throttle-scope both \
  --throttle-exempt 127.0.0.1/32,10.0.0.0/8

# 신뢰 프록시의 X-Forwarded-For를 실제 클라이언트로 사용
securitai proxy run ... \
  --throttle-trusted-proxy 10.0.0.0/8

# 시간 감쇠 점수 모드 (고정 윈도 대신): 2.0점에서 ban, 60초마다 반감
securitai proxy run ... \
  --throttle-mode score --throttle-score-per-request 1 \
  --throttle-score-threshold 2 --throttle-score-half-life 60

# 거부 전 150ms 지연 (최대 60초)
securitai proxy run ... --throttle-tarpit 150

# TCP: 연결 단위(기본) 또는 청크 단위
securitai tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379 \
  --throttle-allow-and-log 30 --throttle-tcp-unit connection

# 운영 전 관찰: 거부하지 않고 "would throttle"만 기록
securitai proxy run ... --throttle-dry-run

# 조회·해제 (ban은 SQLite에 저장되므로 재시작해도 유지)
securitai throttle list
securitai throttle unban 203.0.113.9
securitai throttle reset 203.0.113.9

# fleet 공유: 호스트별 export → 중앙 merge → 다른 호스트 import
securitai throttle export --out bans-a.json --key fleet.key
securitai throttle merge bans-a.json bans-b.json --out bans.json --key fleet.key
securitai throttle import bans.json --key fleet.key
```

- 저장 키는 주소의 SHA-256 다이제스트이며 평문 주소는 `client_throttle` 테이블에 남기지 않습니다. `--throttle-subnet-prefix 24`(IPv6는 64)를 주면 서브넷 전체가 한 클라이언트로 집계됩니다.
- ban은 두 게이트웨이가 같은 DB 테이블(`client_throttle`, 스키마 버전 bump 없음)을 읽고 쓰므로 HTTP에서 ban된 클라이언트가 TCP에서도 거부됩니다(`--throttle-scope`).
- **HTTP 전용 ban은 TCP 관찰로 넓어지지 않습니다.** TCP가 같은 클라이언트의 `allow_and_log`를 관찰해도 기존 ban의 scope를 덮지 않으며, 기존 ban이 만료된 뒤 새 ban을 만들 때만 설정된 scope를 씁니다.
- 카운트 윈도는 게이트웨이 프로세스 메모리에 있고, ban만 영속됩니다. `--observe`는 실제 거부 없이 기록하고 throttle도 dry-run으로 동작하며, `--no-throttle`은 킬 스위치입니다.
- `--throttle-trusted-proxy`를 준 경우에만 `X-Forwarded-For`를 읽습니다. 직접 피어가 신뢰 프록시가 아니면 헤더를 무시하고, 오른쪽에서 왼쪽으로 신뢰 프록시를 건너뛰어 첫 비신뢰 주소를 클라이언트로 씁니다.
- `throttle export/merge/import`는 해시된 클라이언트 키만 옮깁니다. 기본은 활성 ban, 파일에는 다이제스트가 있고 `--key`를 주면 HMAC-SHA256 서명까지 검증합니다. 병합은 더 긴 ban·더 많은 strike·더 넓은 scope를 보존합니다.
- 이 기능은 볼륨 폭주를 늦추는 평판 게이트이지 DDoS 방어(대역폭·SYN flood)가 아닙니다.

### HTTP 게이트웨이

```bash
# reverse 프록시: 모든 요청을 하나의 upstream으로 전달
securitai proxy run \
  --listen 127.0.0.1:8787 \
  --mode reverse \
  --upstream 127.0.0.1:8080

# forward 프록시: 클라이언트가 목적지를 지정
securitai proxy run --listen 127.0.0.1:8787 --mode forward

# 차단하지 않고 기록만: BLOCK은 HOLD로 기록되고 요청은 전달됨
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --observe

# 선택형 HTTPS 검사: 지정 호스트만 TLS 종단
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 \
  --mitm-host example.test --ca-dir ~/.local/share/securitai/ca
securitai proxy ca --ca-dir ~/.local/share/securitai/ca
```

`--mitm-host`는 opt-in입니다. CA 인증서를 운영체제나 브라우저에 자동으로 설치·신뢰 등록하지 않으므로, 필요한 경우 운영자가 직접 검토해 등록해야 합니다.

### TCP·SMB 게이트웨이

```bash
# 평문 TCP: 기본 enforce, BLOCK이면 연결 종료
securitai tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379

# 실제 운영 전에는 먼저 관찰 모드로 오탐 측정
securitai tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379 --observe

# SMB 파일 서버 앞단: SMB1/SMB2 메타데이터 검사
securitai tcp run --listen 127.0.0.1:9445 --upstream 127.0.0.1:445 --smb
```

TCP AI는 **client → server 방향의 평문 payload만** 채점합니다. TLS·바이너리 프로토콜처럼 해석할 수 없는 chunk에서는 AI가 abstain하고 규칙만 적용됩니다. SMB3 암호화/압축 프레임은 `opaque`로 계수하며 내용을 검사하지 않습니다.

### 네트워크·대시보드

```bash
securitai net dns --listen 127.0.0.1:5353 --upstream 1.1.1.1:53
securitai net connections --limit 40 --scan

# loopback 대시보드: 조회 + 모든 CLI 명령 제어
securitai dashboard run --listen 127.0.0.1:8788

# 브라우저 없이 최근 결정을 따라가기
securitai dashboard tail --limit 50 --interval-ms 1000
securitai dashboard tail --alerts-only          # BLOCK만
securitai dashboard tail --quiet                # ALLOW 숨김, BLOCK/HOLD 표시
securitai dashboard tail --health               # 매 poll마다 JSON health를 stderr로
securitai dashboard tail --json                 # 한 결정당 JSON 한 줄

securitai dashboard explain <DETECTION_ID>
securitai dashboard doctor
securitai dashboard snapshot --limit 20
```

`dashboard tail`은 스트리밍이 아니라 **저장소 폴링**입니다. `--after`와 `--checkpoint`로 재시작 후 이어읽을 수 있으며, 둘을 동시에 쓰면 거부합니다. 대시보드는 loopback에만 바인딩하고 `dashboard-token`(0600)과 Host/Origin 검사를 요구합니다.

### 라이선스·업데이트·모델

```bash
securitai license status
securitai license issue --user me@example.test --days 30 --out ./license.json --dev-key
securitai license activate ./license.json
securitai license deactivate

securitai update check ./manifest.json
securitai update apply ./manifest.json \
  --artifact ./securitai-v2 --current ./current-bin
securitai update rollback --current ./current-bin

securitai model status
securitai model score examples/events/benign-http.json
securitai model verify

securitai nexus status
securitai nexus verify
```

AI 관련 전역 플래그:

```bash
securitai --no-ai status        # 로컬 AI 없이 규칙만
securitai --ai-only proxy run   # HTTP 판단을 AI만으로 (규칙 미사용)
```

`--ai-only`는 AI 판단 경로 검증용입니다. 모델이 없으면 엔진이 시작을 거부합니다. `--dev-tier free|premium`은 개발 전용 티어 부여 플래그이며 배포 빌드에서 사용하면 안 됩니다.

## 모델과 판정 경로

- **HTTP semantic**: 페이로드 전용 L2 로지스틱 모델(`http-logistic-3.0`, 2–5 character n-gram, 53,737 weights, threshold 0.9422, AI-only block 0.999814). 헤더·쿠키·JSON 본문·인증 제출은 semantic 문서에서 제외해 세션 ID 과적합을 막고, 쿼리·본문이 없는 path-only 요청은 판단하지 않습니다.
- **HTTP 규칙**: 31종 HTTP 규칙이 SQLi, XSS, traversal, command injection, SSRF, XXE, SSTI, LDAP/NoSQL, CRLF, Log4Shell, Shellshock, 역직렬화, webshell, JWT, HPP, prototype pollution, GraphQL abuse 등을 담당합니다.
- **TCP semantic**: client → server 평문 payload만 채점하는 임베디드 로지스틱 모델. 실제 운영 프로토콜 분포로 재검증하기 전에는 `--observe`를 권장합니다.
- **SMB structural**: SMB 파서가 만든 구조화 feature만 사용합니다. 원시 바이너리나 파일 본문은 보지 않으며, 명령·share 종류·경로/확장자·access mask·create disposition·IOCTL·NTLMSSP 형태와 연결 단위 sequence를 사용합니다.
- **NEXUS A–F**: 게이트웨이가 사용하는 ONNX 번들입니다. `nexus verify`는 번들 해시와 각 실행 모델의 1회 추론 지연을 확인합니다.

## 실측 결과

아래 수치는 **자체 생성 코퍼스와 로컬 장비 측정**입니다. 독립적인 제3자 벤치마크나 실제 고객 트래픽 성능을 보장하지 않습니다.

### HTTP 프록시 — 10,000건, NAS 실측

정상 3,000 + 순수 공격 3,000 + 정상으로 위장한 공격 4,000. 기존 학습 코퍼스와의 중복은 `scripts/verify_benchmark.py`로 확인했습니다.

| 구성 | 공격 탐지 | 정상 오탐 | 정확도 | p50 / p95 |
|---|---:|---:|---:|---:|
| 하이브리드 (최종) | 7,000/7,000 = **100.00%** | 0/3,000 = **0.00%** | **100.00%** | 81.4ms / 154.4ms |

- 최종 측정 전 회차에서 미탐 7건이 있었고, 원인은 탐지기가 아니라 벤치마크 생성기의 폼 필드 덮어쓰기 버그였습니다. 수정 후 해당 7건과 나머지 10건을 개별 재전송해 모두 403을 확인했습니다.
- 정상 3,000건에는 로그인 폼, OAuth 동의, refresh 토큰, API 키, 서명된 JWT, 파일 업로드/다운로드, 견적·세관·CSV·GraphQL 정상 쿼리를 포함했습니다.
- 대기시간은 mac → NAS LAN 왕복과 프록시 검사를 포함합니다. 동시성 24에서 약 37초였습니다.

### 모델 단독 held-out (`metrics.json`)

HTTP semantic 단독 기준으로 공격 **1,660/1,665 = 99.70%**, 정상 오탐 **0/3,178 = 0.00%**입니다. AI-only block 임계값 0.999814는 정상 2,482건에서 오탐 0으로 보정했습니다(518건 스코어 불가 제외). 아래 위장 공격 수치는 규칙을 결합한 별도 코퍼스입니다.

### 위장 공격 held-out

공격 24종 × 200건을 정상 JSON·폼·멀티파트·브라우저 헤더로 위장하고, 정상 2,000건과 65/35로 나눈 뒤 학습에 쓰지 않은 held-out 1,662건을 실제 `proxy run`에 통과시켰습니다.

| 구성 | 공격 탐지 | 정상 오탐 | p50 / p95 |
|---|---:|---:|---:|
| macOS arm64 | 1,662/1,662 = **100.00%** | 2/726 = **0.28%** | 13.27ms / 17.41ms |

### 미학습 코퍼스

| 세트 | 구성 | 공격 탐지 | 정상 오탐 |
|---|---|---|---|
| 미학습 A | 23종 × 50 = 1,150 | 1,150/1,150 = **100.00%** | — |
| 미학습 B | 19종 × 40 + 정상 400 | 756/760 = **99.47%** | 0/400 = **0.00%** |

미학습 B의 미탐 4건은 SQL 함수 변형입니다. 규칙 보강 전에도 99.34% / 오탐 0%였습니다. 이 평가는 결과를 본 뒤 규칙을 보강했으므로 완전한 블라인드 평가는 아닙니다.

### TCP·SMB 게이트웨이

| 경로 | 데이터 | 결과 |
|---|---|---|
| TCP semantic | 합성 protocol payload, held-out | 공격 877/877, 정상 오탐 0/1,123, probe 15/15 |
| SMB structural | 합성 SMB trace, held-out | 공격 504/504, 정상 오탐 0/1,702, probe 10/10 |
| SMB gateway e2e | loopback SMB2 READ | p50 1,079µs / p95 1,474µs, 동시 16에서 1,850 req/s |

TCP 수치는 실제 운영 TCP 캡처 벤치마크가 아니며, SMB 수치는 합성 시나리오 기반입니다. 실제 공유에서는 반드시 `--observe`로 오탐을 먼저 측정하세요.

재현:

```bash
python3 scripts/bench_corpus.py --out /tmp/bench_corpus.json
python3 scripts/verify_benchmark.py --bench /tmp/bench_corpus.json \
  --reference /tmp/ref_broad.json --reference /tmp/ref_disguised.json \
  --reference /tmp/ref_attack.json --reference /tmp/corpus_hardening.json
python3 scripts/eval_proxy.py --corpus /tmp/bench_corpus.json \
  --host <NAS-IP> --port 8787 --split all --workers 24

cargo test --release -p securitai-proxy --test smb -- \
  --ignored --nocapture smb_gateway_benchmark
```

## 빌드와 테스트

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --no-deps
cargo test --workspace
```

플랫폼별:

```bash
# macOS GUI (.app, unsigned)
cd apps/desktop && bun install && bun run build:unsigned

# Windows CLI (MSVC 크로스)
cargo xwin build -p securitai-cli --release --target x86_64-pc-windows-msvc

# Windows GUI는 Windows 호스트에서
cargo build -p securitai-cli --release
./apps/desktop/scripts/prepare-sidecar.sh
cd apps/desktop && bun install && bun run build
```

Windows 크로스 검사에는 `cargo-xwin`과 MSVC SDK 10.0.22621이 필요합니다. Linux에서는 `build-essential`과 `pkg-config`가 필요합니다.

## 구조

```
engine/core          공통 도메인 타입, 이벤트 스키마, 검증, 해시, 설정
engine/event         비동기 이벤트 엔진(큐, 중복 제거, 지표)
engine/rules         선언형 규칙 엔진 + 내장 규칙 47종
engine/risk          위험도 분석기 trait + 집계기
engine/ai            로컬 모델 번들 로더 + HTTP/TCP/SMB 추론
engine/nexus         A–F ONNX 번들 로드·검증
engine/policy        정책 엔진 + Free 기본 정책 + entitlement 게이트
engine/storage       SQLite 저장소, 감사 로그, 보존, 내보내기, 격리/사건/라이선스 캐시
engine/enforcement   capability 정직 보고 + 복사 기반 격리 저장소
engine/context       행동 문맥 저장(상한/TTL), 폭주 탐지, 사건 그룹화
engine/runtime       조합 루트(SecurityEngine) — 모듈을 연결하는 유일한 곳
adapters/file        FSEvents/notify 감시 + 필터 + 이벤트 매핑
adapters/network     로컬 DNS 포워더 + netstat 연결 수집
web-module/middleware  HTTP 파서/정규화 (WAF 코어, 프레임워크 비의존)
web-module/proxy     HTTP forward/reverse + HTTPS MITM(opt-in) + 평문 TCP 게이트웨이
agents/platform      플랫폼 trait + 공용 관찰 루프 + 프로세스 파서
agents/macos         FSEvents + ps 관찰 + LaunchAgent 설치
agents/linux         inotify + ps 관찰
agents/windows       notify + tasklist 관찰 (Windows 빌드 전용)
licensing            Ed25519 라이선스, 기기 바인딩, 오프라인 유예
update               서명 매니페스트 검증, 스테이징 검증, 원자적 교체/롤백
apps/cli             securitai CLI
apps/cli-spec        CLI/대시보드가 공유하는 clap 명령 정의
apps/dashboard       loopback 대시보드 + tail (HTML + TypeScript)
apps/desktop         Tauri v2 데스크톱 콘솔
tests                통합·보안·성능 테스트
docs                 아키텍처, 이벤트 스키마, 규칙, API, 단계 현황
```

`engine/runtime`은 모듈 간 순환 의존 없이 파이프라인을 한 곳에서 조립하기 위한 조합 루트입니다.

## 보안 기본값

- 규칙은 데이터이며 코드를 실행하지 않습니다. 필드 경로는 화이트리스트 루트만 허용하고 `__` 접두사를 거부합니다.
- 모든 SQL은 바인딩 파라미터를 사용합니다.
- 저장 직전 `authorization`, `cookie`, `password`, `token` 등 민감 키를 `[redacted]`로 치환합니다.
- 감사 로그는 이전 엔트리 해시를 포함하는 체인입니다. 체인 헤드는 DB 밖 사이드카(`<db>.audit-head`, 0600)에 고정해, DB 전체를 일관되게 재작성해도 탐지됩니다. 사이드카를 삭제하면 경고가 유지되며 복구는 운영자가 판단해야 합니다.
- HTTP 프록시는 `Content-Length`/`Transfer-Encoding` 충돌, 헤더 폴딩, 과대 헤더·본문을 거부합니다. 엔진이 결정을 못 내면 **503 fail closed**입니다.
- 대시보드는 loopback에만 바인딩하고 Bearer 토큰(`dashboard-token`, 0600), Host/Origin/CSRF 검사를 요구합니다.
- DNS 프록시는 **차단 결정에만** NXDOMAIN을 반환하고 `hold`는 통과시킵니다.
- **개발 키 주의**: 이 빌드는 라이선스·업데이트 검증에 개발 키를 사용합니다. 릴리스 빌드는 `SECURITAI_LICENSE_PUBKEY`, `SECURITAI_UPDATE_PUBKEY`를 넣어야 하며, 개발 키로 서명한 라이선스/매니페스트는 테스트 전용입니다. `license status`와 `diagnostics`가 경고를 표시합니다.

## 미구현·알려진 한계

- **실행 전 차단**: macOS `com.apple.developer.endpoint-security.client` entitlement + 공증된 system extension + root가 필요합니다. 이 빌드에는 없습니다. 결정은 기록되지만 프로세스는 중단되지 않습니다.
- **자동 격리**: 같은 OS 훅이 필요합니다. 수동 `quarantine add`만 가능합니다.
- **시스템 전역 네트워크 필터**: Network Extension content filter가 필요합니다. DNS 프록시와 HTTP 프록시를 **거쳐가는 트래픽만** 보호합니다.
- **HTTPS**: `--mitm-host`를 준 호스트만 TLS 종단해 검사합니다. CA 자동 설치·신뢰 등록은 하지 않으며, MITM을 쓰지 않는 HTTPS는 검사 범위 밖입니다.
- **TCP/TLS·바이너리 프로토콜**: `tcp run`은 평문 payload만 검사합니다. TLS bytes는 MITM 없이 해독할 수 없고, DB wire format·binary RPC는 별도 parser가 필요합니다. 이런 chunk에서는 AI가 abstain합니다.
- **SMB 범위**: `--smb`를 명시해야 동작합니다. SMB3 암호화/압축 프레임은 `opaque`로 계수만 하고, SMB1은 헤더 수준만 보며, READ/WRITE 파일 본문·SMB 서명·SMB over QUIC는 검사하지 않습니다.
- **네트워크 이상 탐지 모델**: `network_anomaly_detector.joblib`은 `src_ip_code`/`dst_ip_code`/`request_host_code` 정수 인코딩이 없어 입력을 재현할 수 없습니다. 추측값을 넣지 않고 미서빙으로 보고합니다(`model status`).
- **HTTP 미탐**: 바이너리 역직렬화 2건(본문이 NUL 포함 바이너리로 제거됨)과, 쿠키 세션 문맥만으로 공격 라벨된 CSIC 5건이 남아 있습니다. 쿠키는 세션 ID 과적합을 막기 위해 semantic 문서에서 제외합니다.
- **프로세스 관찰**: `ps`/`tasklist` 폴링이라 아주 짧게 사는 프로세스를 놓칠 수 있습니다(자기 자신과 폴링 프로세스는 무시).
- **SQLite 동시성**: 연결은 뮤텍스 하나로 보호합니다. 로컬 단일 에이전트 워크로드를 전제로 합니다.
- **Windows 실행 검증**: CLI는 `x86_64-pc-windows-msvc`로 크로스 check/build했지만 실제 Windows 호스트 실행과 번들 설치는 검증하지 않았습니다. `tasklist`에 부모 PID가 없어 프로세스 트리 문맥이 한 버킷으로 퇴화합니다.
- **GUI**: macOS `.app` 번들은 빌드했지만 실제 창 실행·서명·공증은 검증하지 않았습니다. Windows NSIS/MSI 번들은 Windows 호스트에서 빌드해야 합니다.
- **업데이트 자동 다운로드**: 검증·적용·롤백은 구현했고, 파일을 가져오는 일은 운영자 몫입니다.
- **DB 암호화**: 미구현. 민감 키 치환만 적용합니다.

`securitai status`와 `securitai diagnostics`는 위 미구현 항목을 함께 출력합니다. AI가 실제로 로드되면 해당 항목만 목록에서 제외됩니다.

## 문서

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 모듈 의존성, 파이프라인, 위험도/정책 공식, macOS 권한 조사
- [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) — 이벤트 봉투와 유형별 필수 필드
- [docs/RULES.md](docs/RULES.md) — 규칙 포맷, 연산자, 무결성, 내장 규칙
- [docs/API.md](docs/API.md) — Rust API, CLI, 대시보드 HTTP API, 미구현 항목
- [docs/PHASES.md](docs/PHASES.md) — Phase 0–9 상태표와 남은 작업
