# 규칙 레퍼런스

규칙은 **데이터**입니다. 규칙 엔진은 파일을 열거나, 프로세스를 실행하거나, 네트워크에 접근하지 않습니다. 규칙이 할 수 있는 일은 이벤트 필드와 리터럴 값을 비교하는 것뿐입니다.

## 1. 규칙 문서

```json
[
  {
    "id": "local.block.ransom-note",
    "name": "Ransomware note extension",
    "version": 1,
    "description": "파일 생성 경로가 .ransom 으로 끝남",
    "enabled": true,
    "priority": 90,
    "event_types": ["file_created", "file_modified"],
    "match_mode": "all",
    "conditions": [
      { "field": "features.path", "op": "ends_with", "value": ".ransom" }
    ],
    "risk_score": 96,
    "severity": "critical",
    "action": "block",
    "metadata": { "source": "local", "license": "Proprietary" },
    "integrity": "…64자 SHA-256…"
  }
]
```

문서는 배열이거나 `{ "rules": [ … ] }` 형태입니다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `id` | 필수 | 1–128바이트, `[A-Za-z0-9._:-]`, 문서 내 유일 |
| `name` | 필수 | 1–200바이트 |
| `version` | 1 | 1 이상. 같은 `id`를 다시 설치하면 교체됩니다 |
| `enabled` | true | |
| `priority` | 0 | 높을수록 먼저 평가·정렬됩니다 |
| `event_types` | 필수 | 1개 이상, 중복 불가 |
| `match_mode` | `all` | `all` = 모든 조건, `any` = 하나 이상. `any`는 조건 1개 이상 필요 |
| `conditions` | `[]` | 최대 80개. 비어 있으면 해당 유형의 모든 이벤트와 매칭(포괄 규칙) |
| `risk_score` | 필수 | 0–100. **정책 임계값과 정합해야 합니다**(기본 정책: block은 80 초과) |
| `severity` | `medium` | `info` `low` `medium` `high` `critical` |
| `action` | `review` | `allow` `monitor` `review` `block` |
| `metadata` | `{source:"local", license:"unspecified"}` | 출처/라이선스. 비어 있을 수 없음 |
| `integrity` | 없음 | 64자 SHA-256 hex. 없으면 설치 시 엔진이 서명합니다 |

## 2. 시퀀스 규칙 (여러 이벤트)

단일 이벤트 평가로는 "압축 해제 → 스크립트 실행" 같은 순서를 표현할 수 없습니다. `sequence`가 있는 규칙은 `conditions`를 갖지 않고, 같은 상관 키에서 정해진 순서로 단계가 일치할 때만 발화합니다.

```json
{
  "id": "local.seq.archive-then-script",
  "name": "Archive written before a script runs",
  "version": 1,
  "enabled": true,
  "priority": 60,
  "event_types": ["file_created"],
  "match_mode": "all",
  "conditions": [],
  "sequence": {
    "within_ms": 60000,
    "steps": [
      { "field": "features.path", "op": "ends_with", "value": ".zip" },
      { "field": "features.path", "op": "ends_with", "value": ".sh" }
    ]
  },
  "risk_score": 95,
  "severity": "high",
  "action": "block",
  "metadata": { "source": "local", "license": "Proprietary" }
}
```

규칙:

- 단계 수는 **2..=8**, `within_ms`는 **1..=3,600,000**입니다.
- `conditions`는 비어 있어야 합니다(단일 이벤트 조건과 시퀀스를 섞지 않음).
- 상관 키는 `context_id`이며, 없으면 `subject.process_id`입니다. 둘 다 없는 이벤트는 시퀀스를 진행시키지 않습니다(무관한 이벤트를 억지로 묶지 않음).
- 기대 단계와 다른 이벤트는 진행을 지우지 않고 그대로 둡니다. 같은 이벤트로 1단계부터 다시 시작할 수는 있습니다.
- 완성된 시퀀스는 한 번만 보고하며 진행 상태를 제거합니다. 진행 상태는 최대 2,048개, 윈도우를 넘긴 항목은 다음 관찰에서 버려집니다.
- 매치의 `matched_conditions`/`total_conditions`는 단계 수이고, `traces`는 각 단계가 일치한 근거입니다.
- 진행 상태는 **런타임 프로세스 메모리**에 있습니다. `agent run`/`dashboard run`처럼 계속 도는 프로세스는 이벤트 사이에 상태를 유지하지만, `events ingest`를 이벤트마다 따로 실행하면 매번 새 엔진이라 시퀀스가 이어지지 않습니다. 여러 이벤트를 하나의 파일(JSON 배열)로 넣으면 한 프로세스에서 순서대로 평가됩니다.

## 3. 필드 경로

`event_type`, `source`, `priority`, `context_id`, `subject.*`, `features.*`, `features.<객체>.<키>` 만 허용됩니다. 그 외 루트(`featuresx.path`, `__proto__` 등)는 로드 시 거부됩니다. `__`로 시작하는 세그먼트는 예약 접두사로 거부합니다.

## 4. 연산자

| op | 값 타입 | 동작 |
|---|---|---|
| `equals` / `not_equals` | 임의 | 문자열은 기본 대소문자 무시, 숫자는 수치 비교 |
| `contains` | 문자열 | 부분 문자열. 실제 값이 배열이면 원소 포함, 객체면 키 포함 |
| `starts_with` / `ends_with` | 문자열 | 접두/접미 |
| `in` | 배열 | 배열 원소 중 하나와 같음 |
| `greater_than` `greater_or_equal` `less_than` `less_or_equal` | 숫자 | 숫자 또는 숫자 문자열 |
| `exists` / `missing` | 없음(null) | 값 존재/부재(빈 문자열·빈 배열은 없음으로 간주) |

- `case_sensitive: true`를 지정하면 문자열 비교가 대소문자를 구분합니다.
- 타입이 맞지 않으면 매칭되지 않습니다(오류 아님). 판단 근거는 `Trace`에 남습니다.

## 5. 무결성과 출처

- `Rule::compute_integrity()`는 규칙 본문(integrity 제외)의 결정적 JSON에 대한 SHA-256입니다.
- 문서에 `integrity`가 있으면 로드 시 검증하고, 불일치하면 로드가 실패합니다.
- 설치 시 digest가 없으면 엔진이 계산해 DB에 저장합니다. DB의 모든 규칙 행은 자체 검증 가능합니다.
- `metadata.source`와 `metadata.license`는 감사·조사 목적의 기록입니다. 라이선스 문구를 검증하지는 않습니다.

## 6. 내장 규칙 (51종: 비-HTTP 14 + HTTP 31 + SMB 6)

`engine/rules/assets/default-rules.json`에는 **51개 규칙과 669개 조건**이 들어 있습니다. 모든 규칙은 `enabled: true`로 로드되며, `securitai rules conflicts`가 같은 우선순위의 상반된 동작을 보고합니다.

| 그룹 | 수 | ID |
|---|---:|---|
| 실행/파일/네트워크/행동 | 10 | `sec.test.known-bad-sha256`, `sec.exec.tmp-directory`, `sec.exec.osascript-shell`, `sec.file.double-extension`, `sec.file.launch-agent-persistence`, `sec.file.ssh-key-material`, `sec.file.protected-user-data`, `sec.net.suspicious-dns`, `sec.net.suspicious-port`, `sec.behavior.process-spawn-burst` |
| 불변 조건(익스플로잇 단계) | 4 | `sec.inv.exec-user-writable`, `sec.inv.shell-download-pipe`, `sec.inv.encoded-script`, `sec.inv.system-persistence` |
| HTTP 주입 | 19 | `sec.http.sqli`, `sec.http.sqli-disguised`, `sec.http.response.sqli`, `sec.http.sqli-cookie`, `sec.http.xss`, `sec.http.command-injection`, `sec.http.command-injection-disguised`, `sec.http.command-injection-obfuscated`, `sec.http.path-traversal`, `sec.http.ssrf`, `sec.http.xxe`, `sec.http.ssti`, `sec.http.ldap-injection`, `sec.http.nosql-injection`, `sec.http.crlf-injection`, `sec.http.log4shell`, `sec.http.shellshock`, `sec.http.deserialization`, `sec.http.webshell` |
| HTTP 경로/세션/API | 12 | `sec.http.scanner`, `sec.http.sensitive-path`, `sec.http.open-redirect`, `sec.http.jwt-alg-none`, `sec.http.jwt-kid-traversal`, `sec.http.prototype-pollution`, `sec.http.jwt-forged-claims`, `sec.http.json-duplicate-key`, `sec.http.hpp-duplicate-query`, `sec.http.forwarded-host-address`, `sec.http.forwarded-url-admin`, `sec.http.graphql-abuse` |
| SMB | 6 | `sec.smb.admin-share-executable`, `sec.smb.shadow-copy-enumeration`, `sec.smb.fsrvp-shadow-copy`, `sec.smb.pass-the-hash`, `sec.smb.service-pipe`, `sec.smb.smb1-legacy` |

- **BLOCK**: SQLi/XSS/CMDi/traversal/SSRF/XXE/SSTI/LDAP/NoSQL/CRLF, Log4Shell, Shellshock, 역직렬화, webshell, 이중 확장자, EICAR 테스트 해시, 관리 공유 실행 파일 등.
- **REVIEW**: 임시 디렉터리 실행, `osascript -e`, LaunchAgent 지속성, SSH 키 접근, 보호된 사용자 데이터, 의심 DNS/포트, 프로세스 폭주, SMB 섀도 복사본·서비스 파이프·pass-the-hash·SMB1.
- **MONITOR**: `sec.exec.osascript-shell`처럼 기본 정책이 차단까지 가지 않는 낮은 위험 신호.

HTTP 규칙 31종은 `http_request`/`api_request`와 일부 `network_connection` 이벤트에 적용되며, `sec.http.response.sqli`는 `http_response`에만 적용됩니다. 응답 본문의 정상적인 SQL 문서나 localhost 링크를 공격으로 오판하지 않도록, 요청/응답 방향과 정규화된 페이로드를 구분합니다. JSON 본문과 인증 제출은 semantic 모델에서 제외하고 결정적 규칙이 담당합니다. 쿠키는 세션 ID 과적합을 막기 위해 semantic 문서에서 제외하며, 쿠키 페이로드는 `sec.http.sqli-cookie` 같은 명시적 규칙이 검사합니다.

`sec.inv.*` 규칙 4종은 이름 있는 취약점이 아니라 익스플로이트 체인의 단계(사용자 쓰기 가능 경로 실행, 다운로드→셸 파이프, 인코딩/은닉 인터프리터, 시스템 지속성 경로)를 겨냥합니다. 모두 `review`이며 정책이 `hold`로 판정합니다.

`features.analysis`는 요청의 원문(인코딩된 `url` 쿼리 포함)과 디코딩된 본문을 모두 담습니다. 호출자가 디코딩된 `query` 필드만 제공해도 원본 `url`의 쿼리는 `[raw-query]` 구역에 보존되므로 `%20union%20select` 같은 인코딩 시그니처가 사라지지 않습니다.

규칙 라이브러리는 `engine/rules/assets/default-rules.json`에 있고 바이너리에 포함됩니다. 첫 부트스트랩 시 DB에 설치되며, 이후에는 DB가 기준입니다. 기존 DB에는 없는 내장 규칙을 새로 추가하고, 이미 있는 규칙은 운영자의 활성/비활성 선택을 유지한 채 버전이 높을 때만 교체합니다.

## 7. 충돌 검사

`securitai rules conflicts`는 같은 우선순위에서 이벤트 유형이 겹치고 요구 동작이 상반되는 규칙 쌍을 보고합니다(`allow` ↔ `block`, `monitor` ↔ `block`). 조건이 실제로 동시에 성립하는지는 보지 않는 정적 검사이므로, 사람이 검토해야 할 후보 목록으로 취급하세요.

## 8. 테스트 도구

```bash
cargo run -p securitai-cli -- --db /tmp/demo.db rules test examples/events/malicious-sqli.json
cargo run -p securitai-cli -- --db /tmp/demo.db rules conflicts
cargo run -p securitai-cli -- --db /tmp/demo.db rules list
```

출력은 검사한 규칙 수, 매칭된 규칙, 각 조건의 판단 근거(`field=value op literal -> match`)입니다.
