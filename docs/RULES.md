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
| `conditions` | `[]` | 최대 32개. 비어 있으면 해당 유형의 모든 이벤트와 매칭(포괄 규칙) |
| `risk_score` | 필수 | 0–100. **정책 임계값과 정합해야 합니다**(기본 정책: block은 80 초과) |
| `severity` | `medium` | `info` `low` `medium` `high` `critical` |
| `action` | `review` | `allow` `monitor` `review` `block` |
| `metadata` | `{source:"local", license:"unspecified"}` | 출처/라이선스. 비어 있을 수 없음 |
| `integrity` | 없음 | 64자 SHA-256 hex. 없으면 설치 시 엔진이 서명합니다 |

## 2. 필드 경로

`event_type`, `source`, `priority`, `context_id`, `subject.*`, `features.*`, `features.<객체>.<키>` 만 허용됩니다. 그 외 루트(`featuresx.path`, `__proto__` 등)는 로드 시 거부됩니다. `__`로 시작하는 세그먼트는 예약 접두사로 거부합니다.

## 3. 연산자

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

## 4. 무결성과 출처

- `Rule::compute_integrity()`는 규칙 본문(integrity 제외)의 결정적 JSON에 대한 SHA-256입니다.
- 문서에 `integrity`가 있으면 로드 시 검증하고, 불일치하면 로드가 실패합니다.
- 설치 시 digest가 없으면 엔진이 계산해 DB에 저장합니다. DB의 모든 규칙 행은 자체 검증 가능합니다.
- `metadata.source`와 `metadata.license`는 감사·조사 목적의 기록입니다. 라이선스 문구를 검증하지는 않습니다.

## 5. 내장 규칙 (28종: 비-HTTP 10 + HTTP 18)

| ID | 대상 | 위험도 | 동작 |
|---|---|---|---|
| `sec.test.known-bad-sha256` | 실행/파일 | 95 | block — EICAR 테스트 해시(실제 악성 피드 아님) |
| `sec.exec.tmp-directory` | 실행 | 65 | review — `/tmp`, `/private/tmp`, `/var/folders` 실행 |
| `sec.exec.osascript-shell` | 실행 | 48 | monitor — `osascript -e` |
| `sec.file.double-extension` | 파일 | 82 | block — `.pdf.sh`, `.jpg.sh`, `.txt.command` 등 |
| `sec.file.launch-agent-persistence` | 파일 | 55 | review — `/Library/LaunchAgents/*.plist` |
| `sec.file.ssh-key-material` | 파일 | 72 | review — `/.ssh/id_*`, `authorized_keys` |
| `sec.file.protected-user-data` | 파일 | 74 | review — Messages/Safari/Keychains/Mail |
| `sec.http.sqli` | HTTP/API | 84 | block — `union select`, `' or '1'='1`, `sleep(` 등 |
| `sec.http.xss` | HTTP/API | 82 | block — `<script`, `javascript:`, `onerror=`, `<svg onload` |
| `sec.http.command-injection` | HTTP/API | 82 | block — `;curl `, `|sh`, `$(`, `` `id` ``, `/bin/bash -c` |
| `sec.http.sensitive-path` | HTTP/API | 58 | review — `/.env`, `/wp-admin`, `/etc/passwd`, `/.git/` |
| `sec.net.suspicious-dns` | DNS | 60 | review — `.onion`, `.top`, `.click`, 60자 이상 쿼리 |
| `sec.net.suspicious-port` | 연결 | 68 | review — 1337/4444/6667/31337 + established |
| `sec.behavior.process-spawn-burst` | 행동 | 62 | review — `process_spawn_burst` ≥ 20 |

HTTP 가드레일 18종은 `scripts/expand_guardrails.py`가 `engine/rules/assets/default-rules.json`에 생성합니다. SQLi/XSS/CMDi/path traversal/SSRF/XXE/SSTI/LDAP/NoSQL/CRLF·null-byte/log4shell/shellshock/deserialization/webshell/scanner/sensitive-path/open-redirect를 포함하며 총 374 conditions입니다. 모든 HTTP 규칙은 요청 이벤트(`http_request`/`api_request`)에만 적용되고, 응답 본문의 정상적인 SQL 문서·localhost 링크를 공격으로 오판하지 않습니다.

규칙 라이브러리는 `engine/rules/assets/default-rules.json`에 있고 바이너리에 포함됩니다. 첫 부트스트랩 시 DB에 설치되며, 이후에는 DB가 기준입니다.

## 6. 충돌 검사

`securitai rules conflicts`는 같은 우선순위에서 이벤트 유형이 겹치고 요구 동작이 상반되는 규칙 쌍을 보고합니다(`allow` ↔ `block`, `monitor` ↔ `block`). 조건이 실제로 동시에 성립하는지는 보지 않는 정적 검사이므로, 사람이 검토해야 할 후보 목록으로 취급하세요.

## 7. 테스트 도구

```bash
cargo run -p securitai-cli -- --db /tmp/demo.db rules test examples/events/malicious-sqli.json
```

출력은 검사한 규칙 수, 매칭된 규칙, 각 조건의 판단 근거(`field=value op literal -> match`)입니다.
