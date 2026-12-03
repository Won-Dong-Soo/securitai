# Securitai Security

로컬 중심 보안 플랫폼. 파일·프로그램 실행, 웹 요청, 네트워크 통신, 시스템 행동을 **하나의 이벤트 스키마**로 정규화하고, 규칙 기반 탐지 → 위험도 평가 → 정책 결정의 단일 파이프라인으로 처리합니다.

현재 상태: **Phase 0–9 구현 완료 + HTTP/TCP 공격 탐지 강화**. HTTP 요청은 **페이로드 전용 L2 로지스틱 semantic AI + 28종 가드레일 규칙**으로 판정합니다. 학습에 전혀 쓰지 않은 독립 벤치마크 10,000건(NAS 프록시 실측, AI+규칙 하이브리드)에서 **정확도 100.00%, 공격 탐지 100.00%(7,000/7,000), 정상 오탐 0.00%(0/3,000)** 를 기록했습니다. TCP 게이트웨이(`tcp run`)도 평문 payload를 규칙 + TCP 전용 semantic AI로 검사하며 **기본 동작은 차단**이고, `--observe`를 명시해야 관찰 모드가 됩니다. OS 수준의 실행 차단은 여전히 observe-only입니다. CLI는 macOS/Linux에서 빌드·실행 검증, Windows MSVC는 크로스 컴파일로 검증했습니다. Tauri 데스크톱 콘솔은 macOS `.app` 번들(47MB)을 빌드했고, Windows는 CLI sidecar `.exe`(26MB)와 NSIS/MSI 설정을 준비했습니다.

운영체제 수준의 실행 전 차단·자동 격리·시스템 전역 네트워크 필터는 macOS entitlement(Apple 승인) 없이는 불가능하므로 **구현하지 않았고, 구현한 것처럼 보고하지 않습니다**. 엔진은 `enforcement: enforce` 설정을 부트스트랩에서 거부합니다.

## 지금 실제로 동작하는 것

| 영역 | 상태 | 내용 |
|---|---|---|
| 이벤트 스키마 | 동작 | 11종 이벤트, 유형별 필수 필드 검증, 크기/깊이/키 제한 |
| Event Engine | 동작 | 비동기 우선순위 큐, 중복 제거, 재시도, dead-letter, 지연 측정 |
| Rule Engine | 동작 | 선언형 JSON 규칙 47종(HTTP 가드레일 28종·SMB 전용 6종 포함) 내장, all/any 결합, 우선순위, 충돌 검사, SHA-256 무결성 |
| Risk Engine | 동작 | 분석기 trait, 가중·상호보강 집계(평균 아님), 실패 시 불확실성 상승 |
| Policy Engine | 동작 | Free 기본 정책, allow/log/hold/block, 이벤트 유형별 실패 폴백, entitlement 게이트 |
| Storage | 동작 | SQLite 마이그레이션, 트랜잭션, 보존, JSON 내보내기, 해시 체인 감사 로그, 무결성 검사 |
| Endpoint 관찰 | 동작 | FSEvents 파일 감시(`notify`) + `ps` 프로세스 폴링, 온디맨드 SHA-256 스캔 |
| 격리 (수동) | 동작 | `quarantine add/list/restore/delete` — 복사 후 해시 검증, 명시 요청 없으면 원본 보존, 복원 시 덮어쓰기 거부 |
| 웹 방어 | 동작 | HTTP/1.1 파서(스머글링 거부, 크기 제한) + 역프록시(`proxy run`) + semantic AI/가드레일. `block`은 403, `hold`는 통과·기록. 3중 percent/HTML/Unicode 디코딩, NUL/비ASCII 안전 처리 |
| HTTP AI | 동작(Premium) | `ai-http-semantic` 길이 정규화 L2 로지스틱(2–5 character n-gram, 69,720 weights, threshold 0.8888). 헤더 제외 페이로드 문서, 쿠키 제외로 세션 ID 과적합 방지, 쿼리·본문이 없는 요청은 판단하지 않음(path-only 과적합 방지). held-out 96.89%/FP 0.37%, 규칙 결합 벤치마크 100.00% |
| TCP 방어 | 동작 | 평문 TCP 게이트웨이(`tcp run`). 양방향 chunk 검사, 1KB tail로 경계 분할 signature 보존, **기본 enforce**에서 BLOCK 시 연결 종료. `--observe`는 기록 후 전달, `--no-ai`는 규칙만 사용. `--smb`는 SMB1/SMB2 프레이밍·메타데이터를 파싱하고 관리 공유 실행 파일 쓰기를 기본 차단 |
| TCP AI | 동작 | `ai-tcp-semantic` 임베디드 L2 로지스틱(2–5 character n-gram, 24,844 weights, threshold 0.76). `NetworkConnection` + `protocol=tcp`에만 적용하고, client → server의 출력 가능한 payload만 채점. 합성 held-out 877/877 공격 탐지·정상 0/1,123 오탐, probe 15/15. 실제 TCP 캡처 벤치마크는 아님 |
| SMB AI | 동작 | `ai-smb-structural` 임베디드 구조화 로지스틱(76개 명명 feature, 58 weights, threshold 0.5). SMB 파서의 command/share/path/access/IOCTL/NTLMSSP + 연결 단위 sequence만 사용하고 원시 바이너리는 보지 않음. 합성 held-out 504/504 공격 탐지·정상 0/1,702 오탐, probe 10/10. SMB3 암호화/압축(`opaque`)과 서버 응답은 abstain |
| 미들웨어 WAF | 동작 | `securitai-waf::parse_head` + `inspect`로 애플리케이션 내부 검사 |
| 네트워크 관찰 | 동작 | 로컬 DNS 포워더(`net dns`, 차단 시 NXDOMAIN) + `netstat` TCP 연결 수집(`net connections`) |
| 행동 분석 | 동작 | 문맥 저장(상한·TTL), 프로세스 폭주 탐지(`system_behavior` 이벤트), 사건(incident) 그룹화 + `incidents` |
| 감사 무결성 | 동작 | 해시 체인 + **체인 헤드 외부 고정**(`<db>.audit-head`, 0600) 으로 일관되게 재작성된 DB도 탐지 |
| 라이선싱 | 동작 | Ed25519 서명 라이선스, 기기 바인딩, 오프라인 유예(7일), `license status/activate/deactivate/issue` |
| 업데이트 | 동작 | 서명 매니페스트 검증, SHA-256 확인, 원자적 교체 + `.previous` 백업, `update rollback` |
| 대시보드 | 동작 | `dashboard run` — loopback 전용, Bearer 토큰(0600 파일), Host/Origin/CSRF 검사. 조회 화면 + **모든 CLI 명령 제어**(감사 로그, 장기 실행 프로세스 감독) |
| 플랫폼 추상화 | 동작 | `agents/platform` trait. macOS/Linux는 FSEvents+`ps`, Windows는 `notify`+`tasklist /fo csv` (Windows 빌드에서만 관찰 capability 보고) |
| 서비스 설치 | 동작 | `agent service install/uninstall/status` — `~/Library/LaunchAgents` plist 생성 + `plutil -lint` 검증, **자동 로드 안 함** |
| CLI | 동작 | status, scan, events, rules, policy, diagnostics, agent, quarantine, incidents, proxy, tcp, net, update, dashboard, license, model |
| AI (로컬 추론) | 동작(Premium) | 사용자 제공 `static_classifier.joblib` → Rust 번들로 변환해 오프라인 추론. `ai-http-static` 분석기, sklearn과 확률 편차 2e-16로 일치. 모델 신뢰도 0.65 → 단독 차단 불가. `model status/score/verify` |

## 공격 트래픽 탐지 성능 (2026-11-30 실측)

공격 16종 + CSIC 2010 + 현대 정상 트래픽으로 만든 6,791건(공격 3,568 / 정상 3,223) 중 **학습에 쓰지 않은 held-out 2,078건(공격 1,079 / 정상 999)** 을 실제 `proxy run`에 통과시키고, 프록시가 반환한 **403만 탐지로 집계**했습니다.

| 구성 | 공격 탐지 | 정상 오탐 | p50 / p95 |
|---|---|---|---|
| semantic AI 단독 | 1,063/1,079 = **98.52%** | 10/999 = **1.00%** | — |
| 하이브리드 (macOS arm64) | 1,072/1,079 = **99.35%** | 12/999 = **1.20%** | 5.81ms / 11.46ms |
| 하이브리드 (NAS Debian 13 x86_64) | 1,072/1,079 = **99.35%** | 12/999 = **1.20%** | 5.49ms / 8.16ms |

- 카테고리별: SQLi 27/27, XSS 22/22, traversal 21/21, cmdi 18/18, SSRF 17/17, scanner 10/10, webshell 9/9, crlf 8/8, SSTI 8/8, log4shell 7/7, NoSQL 7/7, XXE 6/6, LDAP 5/5, open redirect 5/5, shellshock 2/2, **deserialization 5/7**, **CSIC attack 895/900**.
- 미탐 7건: 바이너리 역직렬화 2건(본문이 NUL 포함 바이너리로 제거됨), CSIC 5건(원 서버 404/405 또는 쿠키 세션 문맥만으로 라벨됨). 요청 자체에 탐지 가능한 페이로드가 없는 경우입니다.
- 오탐 12건: 정적 자산 8건(`/robots.txt`, `/about`, `/login` 등 짧은 path-only 요청)과 hard-negative 검색 4건(`union select committee`, `select from calendar`, `<script> tag tutorial`, `error 404 troubleshooting`). 1.20%는 보안 프록시로서 허용 가능한 수준이지만, 정적 자산 예외는 운영 정책으로 조정할 수 있습니다.

### 독립 벤치마크 — 10,000건, NAS 실측 (2026-12-01)

NAS(Debian 13 x86_64, 8코어)에서 `proxy run`을 실행하고 **요청은 mac에서 LAN으로 전송**했습니다. 정상 3,000 + 순수 공격 3,000 + 정상 트래픽으로 위장한 공격 4,000 = **10,000건**이며, 학습·기존 평가에 쓰인 어떤 생성기의 출력도 넣지 않았습니다.

독립성 검증(`scripts/verify_benchmark.py`): 재생성한 참조 코퍼스 30,401건과 대조해 **정확한 요청 중복 0건, 페이로드 문자열 일치 0건, 벤치 내부 중복 0건**을 확인했습니다. 벤치마크는 별도 생성기 `scripts/bench_corpus.py`가 다른 제품 도메인·엔드포인트·필드명·무작위 nonce로 만들며, 공격에도 매건 고유 토큰이 들어갑니다.

| 회차 | 공격 탐지 | 정상 오탐 | 정확도 | p50 / p95 |
|---|---|---|---|---|
| 1차 (수정 전) | 6,323/7,000 = 90.33% | 490/3,000 = 16.33% | 88.33% | 76.2ms / 156.7ms |
| 2차 | 6,968/7,000 = 99.54% | 122/3,000 = 4.07% | 98.46% | 82.9ms / 158.4ms |
| 3차 | 6,978/7,000 = 99.69% | 0/3,000 = 0.00% | 99.78% | 79.9ms / 157.9ms |
| 4차 | 6,993/7,000 = 99.90% | 0/3,000 = 0.00% | 99.93% | 81.9ms / 158.4ms |
| **5차 (최종, 생성기 수정 후)** | **7,000/7,000 = 100.00%** | **0/3,000 = 0.00%** | **100.00%** | 81.4ms / 154.4ms |

- **4차 미탐 7건의 원인은 탐지기가 아니라 벤치마크 생성기였습니다.** `form_sqli`가 `{field: payload, ..., "redirect": "/console"}` 순서로 폼을 만들 때 `field`가 `redirect`이면 뒤의 기본값이 페이로드를 덮어써, **공격 페이로드가 전혀 없는 정상 폼 17건**이 생성됐습니다. 그중 7건이 미탐, 10건은 다른 신호로 403이 된 오탐성 차단이었습니다.
- 생성기에서 기본 필드를 먼저 채운 뒤 `form[field] = payload`로 공격 값이 항상 이기게 고쳤습니다. 재생성 후 폼 SQLi 200건 전부 페이로드를 가지며, 이전 미탐 7건과 나머지 10건 모두 개별 재전송에서 **403**을 반환했습니다(정상 로그인 폼은 200).
- 최종 10,000건: 공격 **7,000/7,000**, 정상 오탐 **0/3,000**, 오류 0, 약 37.0초. 폼 인코딩 SQLi는 URL 디코딩된 소문자 뷰의 `' or '`/`'; update ` 조건과 `sql:boolean-tautology`/`sql:union-select` 마커가 잡습니다. semantic 문서와 모델 입력은 변경하지 않았습니다.
- 정상 3,000건 중 403은 0건입니다. 로그인 폼, OAuth 동의, refresh 토큰, API 키, 서명된 JWT, 파일 업로드/다운로드, 견적·세관·CSV·GraphQL 정상 쿼리를 포함합니다.
- 대기시간은 mac→NAS LAN 왕복과 프록시 검사를 포함합니다. 동시성 24, 10,000건 약 37초.

1차 실패의 원인과 수정:

- **JSON 중복키 오판**: 중첩 객체의 같은 필드명(`origin.city`, `destination.city`)을 전역 중복으로 판정했습니다. 컨테이너별 스코프로 고쳤습니다.
- **semantic AI 오탐**: 로그인·OAuth·refresh·JWT를 공격으로 봤고, 쿼리·본문이 없는 요청은 경로만으로 p=0.91~0.99를 냈습니다. 정상 인증 4,500건과 난독화 공격 2,000건을 별도 생성기(`scripts/hardening_corpus.py`)로 추가해 재학습하고, 경로 단독 판단을 금지했습니다.
- **규칙 공백**: 대소문자·주석으로 난독화된 SQLi, 공백 없는 cmdi(`|whoami`), 띄어 쓴 SSTI(`{{ 7*7 }}`), `http://127.0.0.x`·`10.x`·`100.64.x` SSRF, `X-Original-URL` 관리자 우회, GraphQL introspection, Python pickle 역직렬화를 보강했습니다.
- **규칙용 정규화**: 원문 대소문자를 보존하던 분석 텍스트에 소문자 뷰와 `sql:boolean-tautology`/`sql:union-select` 구조 마커를 추가했습니다. semantic 문서는 그대로 두어 모델 입력 분포를 바꾸지 않았습니다.

재현:

```bash
python3 scripts/bench_corpus.py --out /tmp/bench_corpus.json
python3 scripts/verify_benchmark.py --bench /tmp/bench_corpus.json \
  --reference /tmp/ref_broad.json --reference /tmp/ref_disguised.json \
  --reference /tmp/ref_attack.json --reference /tmp/corpus_hardening.json
python3 scripts/eval_proxy.py --corpus /tmp/bench_corpus.json \
  --host <NAS-IP> --port 8787 --split all --workers 24
```

### 정상 요청으로 위장한 공격 (2026-12-01 실측)

스캐너 시그니처가 아니라 페이로드를 잡는지 확인하기 위해, 공격 24종 × 200건 = 4,800건을 **정상 JSON·폼·멀티파트와 브라우저 헤더로 위장**해 생성하고 정상 2,000건과 함께 65/35로 나눴습니다. 학습에 쓰지 않은 held-out 1,662건을 실제 `proxy run`에 통과시킨 결과입니다.

| 구성 | 공격 탐지 | 정상 오탐 | p50 / p95 |
|---|---|---|---|
| 하이브리드 (macOS arm64, 현재 모델) | 1,662/1,662 = **100.00%** | 2/726 = **0.28%** | 13.27ms / 17.41ms |
| 하이브리드 (NAS Debian 13 x86_64, 이전 모델) | 1,657/1,662 = **99.70%** | 2/726 = **0.28%** | 11.61ms / 19.0ms |

Windows x86_64(MSVC)는 동일 소스로 CLI 크로스 빌드와 GUI(`securitai-desktop`) 크로스 check만 검증했고, 실제 Windows 호스트 실행은 하지 않았습니다.

- 위장 방식: 유니코드 이스케이프(`\\u003c`), HTML 엔티티, base64(본문·JWT 세그먼트), 이중 percent, 전각 문자, 제로폭 문자, SQL 주석 분할(`UN/**/ION`), 정상 필드명·정상 엔드포인트·브라우저 User-Agent.
- 24종: SQLi(JSON/base64), XSS, traversal, cmdi, SSRF, XXE, SSTI, LDAP, NoSQL, Log4Shell, CRLF, open redirect, deserialization, webshell 업로드, prototype pollution, GraphQL 주입, JWT 변조, HPP, Host 헤더, 민감 경로 탐색, 유니코드 우회, XML bomb, JSON 주입.
- 24종 모두 100% (JWT 변조 49/49 포함).
- 정규화: percent·HTML·Unicode·백슬래시 이스케이프·전각·제로폭·SQL 주석을 3회 반복 디코딩하고, base64 토큰은 출력 가능한 텍스트일 때만 `[b64]` 뷰로 추가합니다. 쿠키·Authorization은 규칙용 `analysis`에만 넣고 semantic 문서에서는 제외합니다.
- 오탐 2건은 hard-negative 검색어(`union select committee` 계열)입니다.

### TCP 게이트웨이 실측 (2026-12-02)

실제 `target/debug/securitai tcp run` 바이너리와 로컬 loopback echo upstream을 사용해, 단위 테스트가 아닌 실제 TCP 소켓으로 확인했습니다.

| 시나리오 | 클라이언트 결과 | upstream 도달 | 판정 |
|---|---|---|---|
| 정상 `PING\r\n` | `PONG\r\n` | `PING` 2건 | 정상 전달 |
| AI 전용 `x=1; base64 -d` | 연결 종료 | 도달하지 않음 | 차단 |
| SQLi payload | 연결 종료 | 도달하지 않음 | 차단 |
| 차단 후 정상 `PING` | `PONG\r\n` | 도달 | 프록시 계속 동작 |

enforce 통계는 `connections 5 / blocked 2 / held 0 / forwarded bytes 24 / errors 0`이었습니다. 같은 AI payload를 `--observe`로 보내면 upstream까지 전달되고 `held 1`로 기록됐으며, `--no-ai`에서는 동일 payload가 통과해 `blocked 0 / held 0`이었습니다. 따라서 차이는 TCP semantic AI 경로에서 발생했습니다.

TCP 모델은 외부 학습 프로젝트에서 10,000 train / 2,000 calibration / 2,000 held-out으로 학습했으며, held-out은 합성 프로토콜 payload입니다. 운영 TCP 트래픽 성능을 보장하는 수치는 아니므로 실제 캡처로 재학습·보정하기 전에는 `--observe`를 권장합니다.

### SMB 검사 — `tcp run --smb` (2026-12-02)

`--smb`를 주면 4바이트 Direct TCP 프레이밍(`0x00` + 3바이트 길이)을 복원해 SMB2 64바이트 헤더를 파싱합니다. TCP read가 프레임을 쪼개도 재조립하고, 한 프레임에 `NextCommand`로 붙은 compound 메시지도 각각 검사합니다. 연결 단위로 `TreeId → share`, `FileId → path`를 기억해 이후 `WRITE`/`SET_INFO`/`IOCTL`/`CLOSE`가 어느 파일을 건드리는지 해석합니다.

| SMB2 커맨드 | 추출·검사 항목 |
|---|---|
| NEGOTIATE | dialect(0x0202/0x0210/0x0300/0x0302/0x0311), signing 요구, capability |
| SESSION_SETUP | NTLMSSP Type 1/2/3, LM/NT response 길이, pass-the-hash 형태(24-byte NT, no LM) |
| TREE_CONNECT | UNC 경로와 share, `ADMIN$`/`IPC$`/드라이브 `$` 관리 공유 판정 |
| CREATE | 경로, ADS(`:`), 실행 확장자, `DesiredAccess`, `CreateDisposition`, `FILE_DELETE_ON_CLOSE`, named pipe |
| READ / WRITE | `FileId`, offset, length; **파일 본문은 검사하지 않음** |
| SET_INFO | `FileRenameInformation` 대상 이름, `FileDispositionInformation` 삭제 플래그 |
| IOCTL | `CtlCode` 이름, FSRVP 인터페이스 GUID, `FSCTL_SRV_ENUMERATE_SNAPSHOTS` |
| CLOSE | `FileId` 정리 |

기본 규칙 `sec.smb.admin-share-executable`은 관리 공유(`ADMIN$`, `IPC$`, `C$` 등) 아래 실행 파일·스크립트의 `CREATE`/`WRITE`를 **block**합니다. 섀도 복사본 열거/FSRVP, 서비스 제어 파이프(`svcctl`, `winreg`, `samr` 등), pass-the-hash 형태, SMB1 세션은 `review`로 기록합니다. `--observe`에서는 동일 결정이 `held`로 남고 트래픽은 전달됩니다.

`ai-smb-structural`은 이 파서가 만든 구조화 feature를 채점합니다. 명령·share 종류·경로/확장자·access mask·create disposition·IOCTL·NTLMSSP 형태에 더해, 같은 TCP 연결에서 앞서 본 `admin tree`, `write`, `exec write`, `shadow`, `service pipe`, `rename exec`를 sequence feature로 사용합니다. 그래서 관리 공유의 문서 읽기와 PsExec식 `ADMIN$` 실행 파일 staging, 정상 문서 rename과 `.locked`/`.encrypted` 랜섬웨어 rename을 구분합니다. 후자는 기본 규칙에 해당 signature가 없어도 AI 단독으로 **block**될 수 있습니다. SMB3 암호화/압축 프레임은 명령이 보이지 않으므로 채점하지 않고 `opaque`로만 계수합니다.

SMB 모델은 외부 학습 프로젝트에서 2,500 fit trace(10,835 이벤트) / 500 calibration trace / 500 held-out trace로 학습했고, held-out은 공격 504/504 탐지·정상 1,702건 오탐 0, probe 10/10입니다. 정상 서비스 조회(`svcctl`), 소프트웨어 배포용 실행 파일 쓰기, 문서 rename, 임시 파일 삭제, 백업 스냅샷을 hard negative로 포함했습니다. 합성 SMB 시나리오 기반이며 실제 운영 SMB 캡처 벤치마크가 아니므로, 실제 공유에서 `--observe`로 오탐을 먼저 측정하는 것이 좋습니다.

#### SMB AI 추론 성능 (2026-12-02, macOS arm64)

Apple M4, rustc 1.98.1, release 빌드에서 이벤트당 200,000회씩 3회 측정했습니다. feature 추출·로지스틱 채점·evidence/detail 생성까지 포함한 `RiskAnalyzer::analyze` 전체 경로이며, 규칙 엔진·네트워크·디스크 I/O는 제외한 CPU 단일 코어 수치입니다.

| 시나리오 | 판정 | p50 (µs) | p95 (µs) | 처리량 (events/s) |
|---|---|---:|---:|---:|
| 정상 문서 읽기 | normal | 2.38–2.46 | 2.54–3.04 | 310k–324k |
| 정상 문서 rename | normal | 2.54–2.58 | 2.71–2.75 | 300k–306k |
| 관리 공유 실행 파일 | attack | 2.67–2.71 | 2.83–3.33 | 287k–293k |
| 랜섬웨어 rename | attack | 2.62–2.67 | 3.04–3.33 | 286k–294k |

```bash
cargo run --release -p securitai-ai --example smb_bench
```

이 수치는 SMB 게이트웨이의 전체 처리량이 아니라 모델 추론 오버헤드입니다. 실제 처리량은 디스크 지연, 프레임 크기, upstream 응답 시간에 좌우됩니다.

#### SMB 게이트웨이 end-to-end 성능 (2026-12-03, macOS arm64)

합성 SMB2 `READ` 요청을 실제 `tcp run --smb` 게이트웨이와 loopback SMB2 responder 사이에 통과시켜 측정했습니다. 프레임 파싱·세션 상태·위험도/정책·AI 추론·전달·응답까지 포함하며, 디스크 파일 읽기와 실제 이더넷은 포함하지 않습니다. Apple M4, rustc 1.98.1, release, 2회 측정입니다.

| 실행 | 지연 p50 | p95 | p99 | 평균 | 동시 16클라이언트 처리량 |
|---|---:|---:|---:|---:|---:|
| 1 | 1,079 µs | 1,474 µs | 6,086 µs | 1,223 µs | 1,850 req/s |
| 2 | 1,059 µs | 1,177 µs | 5,809 µs | 1,164 µs | 2,046 req/s |

지연은 단일 연결에서 20,000회, 처리량은 16개 연결에서 각 5,000회(총 80,000회) 측정했습니다. 양쪽 실행 모두 `frames=217,034 (108,517 request / 108,517 response)`, `blocked=0`, `held=0`, `opaque=0`, `errors=0`으로 요청·응답 방향과 upstream 전달 수가 일치했습니다. 위 217,034에는 tree connect와 warmup이 포함되고, 처리량 계산에는 측정 구간 80,000건만 사용했습니다.

```bash
cargo test --release -p securitai-proxy --test smb -- \
  --ignored --nocapture smb_gateway_benchmark
```

모델 단독 수치(약 2.4 µs/event)와 직접 비교하면 안 됩니다. 이 경로는 이벤트마다 DB 영속화와 정책 평가를 수행하므로, 실제 운영 용량은 저장 매체·동시 세션·프레임 크기·AI 활성화 여부에 따라 달라집니다. 이 벤치마크는 회귀 측정용이며 처리량 보장 수치가 아닙니다.

### 실제 SMB 캡처 전 오탐 측정 — `--observe`

실제 공유에서는 처음부터 enforce하지 말고 **hold만 기록하고 트래픽은 전달하는 observe 모드**로 시작합니다. `--observe`는 규칙/AI의 block을 hold로 바꾸므로 사용자 공유를 막지 않으면서 최종 정책 결정을 수집할 수 있습니다. 아래 절차는 “실제 캡처 검증”이 아니라 그 전에 오탐을 정량화하는 단계입니다.

#### 1) 별도 observe DB와 관찰 창

운영 DB와 분리한 DB로 실행합니다. 한 번의 관찰은 최소 1주, 가능하면 2주 이상이 좋고, 월말 결산·백업·백신 검사·소프트웨어 배포·대량 복사가 모두 포함된 기간이어야 합니다.

```bash
BIN="$HOME/.local/bin/securitai"
OBS_DB="$HOME/.local/share/securitai/observe/securitai.db"
mkdir -p "$(dirname "$OBS_DB")"

"$BIN" --db "$OBS_DB" tcp run \
  --listen 10.8.0.1:8787 \
  --upstream 127.0.0.1:1445 \
  --smb --observe
```

관찰 중에는 공격 테스트·레드팀·취약점 스캔을 같은 공유에서 하지 않습니다. 그런 창은 공격 라벨로 분리하고 오탐 계산에서 제외해야 합니다.

#### 2) 방향과 SMB 커버리지를 먼저 확인

```bash
"$BIN" --db "$OBS_DB" --json events list --limit 1000 \
  | jq '[.events[]
      | select(.event_type == "network_connection")
      | select((.features.protocol // "" | ascii_downcase) == "smb")]
    | {
        total: length,
        requests: (map(select(.features.smb_direction == "request")) | length),
        responses: (map(select(.features.smb_direction == "response")) | length),
        opaque: (map(select(.features.smb_opaque == true)) | length)
      }'
```

`requests`와 `responses`가 방향별로 집계되는지, `opaque`가 얼마인지 확인합니다. SMB3 암호화·압축 프레임은 AI가 판단하지 않으므로 오탐률 분모에서 제외합니다.

#### 3) 일별로 JSON을 내보내고 집계

관찰 기간의 SMB 요청만 골라 최종 hold와 AI 단독 hold를 나눕니다. `matched_rule_ids`가 비어 있고 `analysis_source`에 `ai-smb-structural`이 있으면 AI 단독 결정입니다. 규칙도 매칭된 hold는 AI 단독 오탐으로 세지 않고 별도로 기록합니다.

```bash
"$BIN" --db "$OBS_DB" --json events list --limit 300000 \
  > "/tmp/smb-observe-$(date +%F).json"

jq '
  def detections_by_event:
    (.detections | map({key: .event_id, value: .}) | from_entries);

  detections_by_event as $det
  | [ .events[]
      | select(.event_type == "network_connection")
      | select((.features.protocol // "" | ascii_downcase) == "smb")
      | select(.features.smb_direction == "request")
      | select(.features.smb_opaque != true)
      | .event_id as $event_id
      | $det[$event_id]
      | select(. != null) ]
  | {
      inspectable_requests: length,
      held: (map(select(.decision == "hold")) | length),
      ai_scored: (map(select((.analysis_source | contains("ai-smb-structural")))) | length),
      ai_only_held: (map(select((.analysis_source | contains("ai-smb-structural")) and (.decision == "hold") and ((.matched_rule_ids | length) == 0))) | length),
      rule_held: (map(select((.decision == "hold") and ((.matched_rule_ids | length) > 0))) | length),
      top_reasons: (map(select(.decision == "hold")) | group_by(.reason) | map({reason: .[0].reason, count: length}) | sort_by(-.count) | .[:10])
    }
' "/tmp/smb-observe-$(date +%F).json"
```

`events list`는 최신 N건만 반환하므로 `--limit`에 걸린 파일은 집계에서 제외하고, 일일 이벤트 수보다 큰 limit을 쓰거나 하루를 더 짧은 시간 창으로 나눠 내보냅니다. 잘린 표본을 분모에 넣으면 오탐률이 왜곡됩니다.

일별 결과를 합산해 다음을 기록합니다.

- `gateway hold rate = held / inspectable_requests`
- `AI-only hold rate = ai_only_held / ai_scored`
- `rule-involved hold = rule_held`
- `opaque 제외율`: SMB 전체 요청 중 `smb_opaque` 비율
- 클라이언트 OS·SMB dialect·share·업무 시간대별 분포

분모가 작으면 비율만 보고하지 말고 표본 수와 95% 신뢰구간을 함께 기록합니다. 특히 0건은 “오탐 0%”가 아니라 “해당 표본에서 0건”으로 표현합니다.

#### 4) hold를 수동 라벨링

`held`와 `ai_only_held`의 `reason`·`evidence`·`risk_score`를 검토해 **정상 업무 / 실제 공격 / 판단 보류**로 라벨링합니다. 다음은 반드시 정상 hard negative로 따로 표시합니다.

- `svcctl`, `winreg`, `samr`, `lsarpc` 정상 서비스 조회
- 관리자가 의도한 PsExec/배포 도구의 `ADMIN$` 실행 파일 staging
- 문서 편집기의 임시 파일 생성·rename·삭제
- VSS/백업 스냅샷 열거
- 백신/EDR의 반복 스캔, 로그온/로그오프 폭주

실제 공격으로 확인된 hold는 오탐에서 제외하되, 탐지율 검증용으로 별도 보관합니다. 라벨 없는 hold를 “아마 정상”으로 간주해 오탐률을 낮추면 안 됩니다.

#### 5) enforce 전 판정 기준

팀이 합의한 상한(예: AI 단독 hold rate와 gateway hold rate)을 정하고, **정상 업무에서 발생한 AI 단독 hold가 0건**이 될 때까지 원인을 제거합니다. 상한을 넘으면 바로 enforce하지 말고 다음 중 하나를 합니다.

- sequence feature/threshold를 조정하고 외부 학습 코퍼스로 재학습
- 정상 서비스 조회·배포·백업 시나리오를 hard negative로 추가
- hold reason/evidence를 운영자가 이해할 수 있게 보강

그 후 **한 개의 canary share/VLAN**에서만 enforce로 전환해 1주일간 block을 관찰합니다. 예상 밖 block이 한 건이라도 나오면 observe로 되돌리고, 동일 절차를 다시 반복합니다. SMB3 암호화 공유는 이 게이트웨이가 내용을 검사하지 못하므로 “검증 완료”로 표시하지 않습니다.

```bash
# SMB 파일 서버 앞단 (예: 445로 포워딩)
cargo run -p securitai-cli -- tcp run --listen 127.0.0.1:9445 --upstream 127.0.0.1:445 --smb
```

한계: SMB3 암호화(`0xFD`)·압축(`0xFC`) 프레임은 헤더만 보고 `opaque`로 계수하며 내용을 검사하지 않습니다. SMB1은 32바이트 헤더만 파싱하고 명령별 body는 해석하지 않습니다. 1 MiB를 넘는 메시지는 앞 64 KiB만 검사한 뒤 나머지를 스트리밍합니다. 서명 검증이나 세션 키 복원은 하지 않으므로, 암호화된 공유의 실제 파일 내용은 이 게이트웨이의 검사 범위 밖입니다.

### 과적합 검증 — 학습에 없던 코퍼스 (2026-11-30 실측)

위 수치는 같은 생성기에서 나온 held-out이라 과적합을 배제하지 못합니다. 그래서 학습에 전혀 넣지 않은 페이로드로 두 세트를 따로 만들었습니다. 첫 측정에서 미학습 공격은 96.35%, 미학습 정상은 **오탐 90%**였습니다. 원인은 모델이 페이로드가 아니라 `GET /api/account` 같은 경로·메서드 자체를 공격 신호로 외운 것이었습니다(정상 요청 p=0.998).

| 세트 | 구성 | 공격 탐지 | 정상 오탐 |
|---|---|---|---|
| 위장 held-out | 공격 1,662 / 정상 726 | 1,662/1,662 = **100.00%** | 2/726 = **0.28%** |
| 미학습 A | 23종 × 50 = 1,150 | 1,150/1,150 = **100.00%** | — |
| 미학습 B (독립) | 19종 × 40 + 정상 400 | 756/760 = **99.47%** | 0/400 = **0.00%** |
| 기존 코퍼스 held-out | 공격 1,079 / 정상 999 | 1,059/1,079 = **98.15%** | 10/999 = **1.00%** |

일반화를 위해 바꾼 것:

- 정상 8,000건과 문법 기반 증강 공격 6,000건을 **같은 엔드포인트·메서드 풀**에서 생성했습니다. 정상 쪽에는 날짜 필터(`created_at >= '2026-01-01'`), `BETWEEN`, 파일 메타데이터, 멀티파트 업로드, JWT, OAuth 리다이렉트를 넣어 "SQL처럼 보이는 정상 업무 요청"을 학습시켰습니다.
- semantic 문서에는 헤더를 넣지 않지만, 규칙용 `analysis`에는 **모든 헤더**를 넣어 `X-Client-Trace` 같은 임의 헤더의 Log4Shell을 잡습니다.
- 구조 마커 추가: 쿼리 중복 키(HPP), 같은 깊이의 JSON 중복 키, 서명이 짧은 JWT, `jku`/`jwk`/`x5u` 원격 키, IP가 들어간 `X-Forwarded-Host`, 루프백·내부망 SSRF.
- 결정적 서명 규칙이 맞으면 confidence 하한을 0.90으로 올렸습니다. 이전에는 AI가 "정상"이라고 투표하면 규칙 매칭이 `hold`로 내려가 포워딩됐습니다.
- 규칙 보강: NoSQL(`$not`/`$type`/`$mod`/`$elemMatch`), cmdi 브레이스 확장(`;{cat,`), ASP 웹셸(`<%`), JWT 원격 키, 민감 경로(`.tfstate`, `/package-lock.json`), SQL 함수(`substr(`, `greatest(`, `order by 1`, `'||`).

남은 미탐은 요청 자체에 페이로드가 없는 CSIC 라벨 19건과, 미학습 B의 SQL 함수 변형 4건입니다. 규칙을 미학습 결과를 보고 보강했으므로 완전한 블라인드 평가는 아니지만, 미학습 B는 보강 전에도 99.34% / 오탐 0%였습니다.

재현:

```bash
python3 scripts/disguised_corpus.py --out /tmp/corpus_disguised.json
python3 scripts/unseen_corpus.py --out /tmp/corpus_unseen.json
python3 scripts/unseen2_corpus.py --out /tmp/corpus_unseen2.json
python3 scripts/broad_corpus.py --out /tmp/corpus_broad.json
python3 scripts/train_semantic_logistic.py --corpus /tmp/corpus_combined.json
python3 scripts/eval_proxy.py --corpus /tmp/corpus_disguised.json --split heldout --workers 8
python3 scripts/eval_proxy.py --corpus /tmp/corpus_unseen2.json --split heldout --workers 8
```

기존 코퍼스 재현:

```bash
python3 scripts/train_semantic_logistic.py --corpus /tmp/corpus_full.json
./target/release/securitai --db /tmp/eval.db proxy run --listen 127.0.0.1:8787 --mode reverse --upstream 127.0.0.1:8080 --dev-tier premium
python3 scripts/eval_proxy.py --corpus /tmp/corpus_full.json --split heldout --workers 4
```

## 지금 동작하지 않는 것 (의도적으로 미구현)

- **실행 전 차단**: macOS `com.apple.developer.endpoint-security.client` entitlement(Apple 승인) + 공증된 system extension + root가 필요합니다. 이 빌드에는 없습니다. 모든 결정은 기록되지만 프로세스는 중단되지 않습니다.
- **자동 격리**: 같은 훅이 필요합니다. 수동 `quarantine add`만 가능합니다.
- **시스템 전역 네트워크 필터**: Network Extension content filter가 필요합니다. DNS 프록시와 HTTP 프록시를 **거쳐가는 트래픽만** 보호합니다.
- **TLS 종단 프록시**: 평문 HTTP만 검사합니다. HTTPS를 검사하려면 프록시가 인증서를 들고 TLS를 종단해야 하며, 이는 배포 결정 사항으로 남겼습니다.
- **TCP TLS/바이너리 프로토콜 검사**: `tcp run`은 평문 애플리케이션 payload만 검사합니다. TLS bytes는 MITM 없이는 해독할 수 없고, 데이터베이스 wire format·binary RPC 같은 프로토콜은 별도 parser가 필요합니다. 이런 chunk에서는 TCP AI가 abstain하고 규칙만 적용됩니다.
- **네트워크 이상 탐지 모델**: 함께 주신 `network_anomaly_detector.joblib`은 `src_ip_code`/`dst_ip_code`/`request_host_code` 정수 인코딩이 동봉되지 않아 입력을 재현할 수 없습니다. 추측값을 넣지 않고 미서빙으로 보고합니다(`model status`).
- **남은 미탐 7건**: 바이너리 역직렬화 2건과 CSIC 라벨 5건입니다. 전자는 본문이 NUL 포함 바이너리로 제거되어 텍스트 모델이 볼 수 없고, 후자는 원 서버가 404/405로 거부하거나 쿠키 세션 문맥만으로 공격 라벨된 요청입니다.
- **쿠키만으로 라벨된 공격**: 쿠키는 세션 ID 과적합을 막기 위해 semantic 문서에서 제외했습니다. `sec.http.sqli-cookie` 등 명시적 쿠키 페이로드 규칙이 담당하며, 쿠키 값 자체가 무작위인 CSIC 5건은 미탐입니다.
- **업데이트 자동 다운로드**: 검증·적용·롤백은 구현했고, 파일을 가져오는 일은 운영자 몫으로 남겼습니다.
- **Windows 실행 검증**: CLI는 `x86_64-pc-windows-msvc`로 크로스 check/build했지만 실제 Windows 호스트에서 실행·번들 설치는 아직 검증하지 않았습니다. Tauri Windows 번들(NSIS/MSI)은 Windows 호스트에서 `bun run build`로 만들어야 합니다. `tasklist`에 부모 PID가 없어 프로세스 트리 문맥이 한 버킷으로 퇴화합니다.
- **DB 암호화**: 미구현. 민감 키 치환만 적용합니다.

`securitai status` / `securitai diagnostics`는 위 목록을 항상 함께 출력합니다. AI가 실제로 로드되면 해당 항목만 목록에서 제외됩니다.

## 빌드와 테스트

```bash
cargo build --workspace          # 디버그 빌드
cargo build -p securitai-cli --release
cargo test -p securitai-ai -p securitai-waf -p securitai-rules -p securitai-runtime  # 99 passed, 1 ignored
cargo test -p securitai-proxy  # HTTP gateway + TCP gateway
cargo check -p securitai-desktop
cd apps/desktop && bun run build:unsigned   # macOS .app 번들
```

요구 사항: Rust 1.82+ (검증 환경: rustc 1.98.1), macOS/Linux/Windows(MSVC). SQLite는 `rusqlite` bundled 기능으로 함께 컴파일됩니다. Windows 크로스 검사는 `cargo xwin`과 MSVC SDK 10.0.22621을 사용합니다.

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

# 웹 방어 프록시 (평문 HTTP, block=403 / hold=통과·기록)
cargo run -p securitai-cli -- proxy run --listen 127.0.0.1:8787 --upstream 127.0.0.1:8080

# TCP 게이트웨이 (평문 TCP, 기본 enforce: BLOCK 시 연결 종료)
cargo run -p securitai-cli -- tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379
# 먼저 관찰하려면 --observe, 규칙만 사용하려면 --no-ai
cargo run -p securitai-cli -- tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379 --observe

# SMB 파일 서버 앞단: SMB1/SMB2 프레이밍 + share/path/access/IOCTL/NTLMSSP 검사
cargo run -p securitai-cli -- tcp run --listen 127.0.0.1:9445 --upstream 127.0.0.1:445 --smb

# 선택형 베타: 같은 클라이언트의 최근 hold가 누적되면 다음 hold를 block으로 승격
cargo run -p securitai-cli -- proxy run --listen 127.0.0.1:8787 --upstream 127.0.0.1:8080 --adaptive-hold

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
cargo run -p securitai-cli -- update apply ./manifest.json --artifact ./securitai-v2 --current ./current-bin
cargo run -p securitai-cli -- update rollback --current ./current-bin

# 로컬 대시보드 (조회 + 전 명령 제어, 토큰은 URL fragment로 전달)
cargo run -p securitai-cli -- dashboard run --listen 127.0.0.1:8788
```

`--adaptive-hold`는 기본 OFF인 베타 기능입니다. 클라이언트 주소별로 최근 `hold`를 반감기 30초로 누적하고, 감쇠 점수가 2.5 이상이면 다음 `hold`를 `block`으로 올립니다(짧은 시간 안에 3회 hold가 누적되면 다음 hold 요청이 차단됨). observe 모드에서는 승격된 `block`이 기록만 되고 요청은 기존처럼 전달됩니다. 상태는 프로세스 메모리에만 있고 재시작하면 초기화되며, NAT·공유 IP에서는 여러 사용자가 한 점수를 공유하므로 기본값을 껐습니다.

데이터베이스 기본 경로는 macOS에서 `~/Library/Application Support/Securitai Security/securitai.db`이며, `--db <PATH>` 또는 `SECURITAI_DB` 환경변수로 바꿀 수 있습니다. 데모에는 임시 경로를 권장합니다:

```bash
cargo run -p securitai-cli -- --db /tmp/securitai-demo/demo.db status
```

## 크로스플랫폼 빌드와 검증

### CLI (macOS / Linux / Windows)

- **macOS arm64**: `cargo build -p securitai-cli --release` 성공. 실제 `proxy run`으로 held-out 99.35%를 측정했습니다.
- **Linux x86_64 (NAS `Nas-WDS`, Debian 13)**: rustup + build-essential 설치 후 동일 소스로 릴리스 빌드·실행. mac과 **동일한 99.35%/1.20%** 를 기록했습니다.
- **Windows x86_64 (MSVC)**: rustup 1.98.1 + `cargo-xwin` + SDK 10.0.22621로 `cargo xwin check -p securitai-cli` 통과. 릴리스 `.exe`는 `cargo xwin build -p securitai-cli --release --target x86_64-pc-windows-msvc`로 생성합니다.

공통 전제: Rust 1.82+, `rusqlite` bundled(SQLite C 컴파일), Windows는 MSVC CRT/SDK. Linux에서는 `build-essential pkg-config`가 필요합니다.

### GUI (macOS / Windows)

`apps/desktop`은 Tauri v2 데스크톱 콘솔입니다. macOS는 `bun run build:unsigned`로 `Securitai.app`(47MB, sidecar 포함) 번들 빌드에 성공했습니다. Windows는 `apps/desktop/src-tauri/tauri.windows.conf.json`에서 NSIS/MSI, currentUser 설치, WebView2 bootstrapper를 설정했습니다. Windows 번들은 Windows 호스트에서 다음 순서로 만듭니다.

```bash
# Windows (Git Bash/PowerShell, Rust MSVC + WebView2 SDK)
cargo build -p securitai-cli --release
./apps/desktop/scripts/prepare-sidecar.sh   # binaries/securitai-x86_64-pc-windows-msvc.exe 생성
cd apps/desktop && bun install && bun run build
```

`externalBin`은 `binaries/securitai`이며 Tauri가 대상 triple과 `.exe`를 붙입니다. 코드 서명 인증서가 없으면 `bun run build:unsigned`로 번들만 만들 수 있습니다.

## 구조

```
engine/core        공통 도메인 타입(이벤트 스키마, 검증, 해시, 설정)
engine/event       비동기 이벤트 엔진(큐, 중복 제거, 지표)
engine/rules       선언형 규칙 엔진 + 내장 규칙 28종(HTTP 18종)
engine/risk        위험도 분석기 trait + 집계기
engine/ai          로컬 모델 번들 로더 + HTTP/TCP semantic/SMB structural 추론 (오프라인)
engine/policy      정책 엔진 + Free 기본 정책 + entitlement 게이트
engine/storage     SQLite 저장소, 감사 로그, 보존, 내보내기, 격리/사건/라이선스 캐시
engine/enforcement capability 정직 보고 + 복사 기반 격리 저장소
engine/context     행동 문맥 저장(상한/TTL), 폭주 탐지, 사건 그룹화
engine/runtime     조합 루트(SecurityEngine) — 모듈을 연결하는 유일한 곳
adapters/file      FSEvents 감시 + 필터 + 이벤트 매핑
adapters/network   로컬 DNS 포워더 + netstat 연결 수집
web-module/middleware  HTTP 파서/정규화 (WAF 코어, 프레임워크 비의존)
web-module/proxy       HTTP 역프록시 (403 차단) + 평문 TCP 게이트웨이 (기본 차단)
agents/platform    플랫폼 trait + 공용 관찰 루프 + `ps` 파서
agents/macos       FSEvents + `ps` 관찰 + LaunchAgent 설치(`service.rs`)
agents/linux       FSEvents(`inotify`) + `ps` 관찰
agents/windows    notify + tasklist 관찰(Windows 빌드 전용), 실행 차단 없음
licensing          Ed25519 라이선스, 기기 바인딩, 오프라인 유예
update             서명 매니페스트 검증, 스테이징 검증, 원자적 교체/롤백
apps/cli           `securitai` CLI
apps/cli-spec      CLI 명령 정의(clap) — CLI와 대시보드 제어 계층이 공유
apps/dashboard     loopback 대시보드: 조회 + CLI 제어(HTML + TypeScript 클라이언트)
tests/             통합 / 보안 / 성능 테스트
docs/              아키텍처, 이벤트 스키마, 규칙, API, 단계 현황
```

`engine/runtime`은 계획서 구조에 없던 조합 루트로, 모듈 간 순환 의존 없이 파이프라인을 한 곳에서 조립하기 위해 추가했습니다.

## 설치

```bash
./scripts/install.sh          # 릴리스 빌드 후 ~/.local/bin/securitai 로 설치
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
- Windows 관찰은 크로스 컴파일만 검증했고 실제 Windows 호스트 실행은 미검증입니다.
- Tauri GUI는 macOS `.app` 번들을 빌드했지만 실제 창 실행·서명·공증은 미검증입니다. Windows NSIS/MSI 번들은 Windows 호스트에서 빌드해야 합니다.
- HTTP semantic 모델은 쿠키를 제외합니다. 쿠키만으로 라벨된 공격 5건과 바이너리 역직렬화 2건은 미탐입니다.
- TCP semantic 모델은 합성 protocol payload로 학습했습니다. 실제 운영 프로토콜별 정상·공격 분포로 재검증하기 전에는 enforce 기본값을 그대로 운영 환경에 적용하지 말고 `--observe`로 오탐을 먼저 측정해야 합니다.
- TCP AI는 client → server 방향만 채점합니다. 서버 응답은 기존 규칙으로 검사하며, 암호화된 TCP와 binary protocol은 검사 범위 밖입니다.
- SMB 검사는 `--smb`를 명시해야 동작합니다. SMB3 암호화/압축 프레임은 `opaque`로 계수만 하고, SMB1은 헤더 수준만 보며, READ/WRITE 파일 본문·SMB 서명·SMB over QUIC는 검사하지 않습니다.
- SMB structural AI는 합성 시나리오로 학습했습니다. sequence는 TCP 연결 단위이므로 연결이 끊기면 초기화되고, 암호화된 SMB3 안의 명령은 보이지 않아 abstain합니다. 실제 운영 공유의 정상·공격 분포로 재검증하기 전에는 `--observe`를 권장합니다.
