# 이벤트 스키마 (v1)

모든 보안 이벤트는 하나의 봉투(envelope)로 정규화됩니다. 봉투는 `engine/core/src/event.rs`가 단일 정의이며, CLI와 저장소는 같은 타입을 사용합니다.

## 1. 봉투

```json
{
  "event_id": "3f0d1c1e-1b6f-4d1a-9b8c-0b9f1c2d3e4f",
  "timestamp": 1794943080000,
  "source": "web",
  "event_type": "http_request",
  "subject": {
    "process_id": 4711,
    "parent_process_id": 1,
    "user": "example",
    "executable": "/usr/bin/curl"
  },
  "features": {
    "method": "GET",
    "url": "https://example.test/search",
    "path": "/search",
    "query": "id=1 union select password from users"
  },
  "context_id": "proc-tree:4711",
  "priority": "high",
  "schema_version": 1
}
```

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `event_id` | UUID 문자열 | ✔ | 이벤트 고유 ID |
| `timestamp` | 정수 (Unix ms) | ✔ | 0보다 커야 하고 현재보다 5분 이상 미래일 수 없음 |
| `source` | `endpoint` `web` `network` `behavior` `system` | ✔ | 생산 컴포넌트 |
| `event_type` | 아래 11종 | ✔ | 탐지 규칙의 1차 인덱스 |
| `subject` | 객체 | – | 없으면 `{}` |
| `features` | 객체 | – | 유형별 정규 키. 열린 집합이지만 크기 제한 있음 |
| `context_id` | 문자열 | – | 최대 128바이트, `[A-Za-z0-9-_.:]` |
| `priority` | `low` `normal` `high` `critical` | – | 기본 `normal`. 큐 처리 순서에 사용 |
| `schema_version` | 정수 | – | 기본 1. 다른 값은 거부 |

## 2. 이벤트 유형과 필수 features

| `event_type` | 필수 | 비고 |
|---|---|---|
| `file_created` `file_modified` `file_deleted` | `features.path` (절대 경로) | 최대 4096바이트, NUL 금지 |
| `process_execution` `process_created` | `features.path` 또는 `subject.executable` | 둘 다 없으면 거부 |
| `process_exited` | `subject.process_id` | |
| `http_request` `api_request` | `features.method`, `features.url` | 메서드는 GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS/TRACE/CONNECT, URL은 `http(s)://` 절대 URL, 최대 8192바이트 |
| `network_connection` | `features.remote_address` 또는 `features.remote_host` | |
| `dns_query` | `features.query` | 최대 253바이트 |
| `system_behavior` | `features.behavior` | 최대 128바이트 |

`source: system`인 HTTP 이벤트는 거부됩니다(웹 이벤트는 `web` 소스에서만).

## 3. 검증 한계 (악성/오작동 입력 방어)

| 항목 | 한계 |
|---|---|
| feature 키 개수 | 64 |
| feature 키 길이 | 128바이트, `[A-Za-z0-9_.-]` |
| 문자열 값 길이 | 8192바이트 |
| 중첩 깊이 | 4 |
| 배열 항목 / 객체 키 | 256 |
| features 총 직렬화 크기 | 32 KiB |
| 제어 문자 | 값에 NUL 거부 |
| `subject.parent_process_id` | `process_id`와 같으면 거부(0 제외) |

검증은 **모든 문제를 수집**해 한 번에 보고합니다(`EventValidationError.issues`).

## 4. 정규 feature 키

규칙 작성자가 기대할 수 있는 키입니다. 어댑터는 이 이름을 사용해야 하며, 새 키는 문서에 추가한 뒤 사용합니다.

- 파일/프로세스: `path`, `sha256`, `size`, `extension`, `mode`, `arguments`, `signature`
- 웹: `method`, `url`, `path`, `query`, `body`, `headers`, `status`, `remote_address`
- 네트워크: `remote_address`, `remote_host`, `remote_port`, `local_port`, `state`, `protocol`
- DNS: `query`, `query_len`, `query_type`, `response_code`
- 행동: `behavior`, `count`, `window_ms`, `related_event_ids`

게이트웨이 전용 키(`semantic`, `transaction_id`, `protocol`, `body_length`, `smb_direction`, `smb_command`, `smb_opaque`, `smb_share`, `smb_path`, `smb_access`)는 `features`의 열린 집합으로 전달되며 core 검증이 필수로 요구하지 않습니다. `semantic`은 쿼리·폼·본문 페이로드의 디코딩/base64 뷰이며, 경로·헤더·쿠키는 포함하지 않습니다.

민감 키(`authorization`, `cookie`, `password`, `token`, `secret`, `api_key`, `private_key`, `session_id`, `card_number`, `cvv`, `ssn` 등)는 **저장 직전** `[redacted]`로 치환됩니다. 규칙 분석은 원본 값으로 수행됩니다.

## 5. 직렬화 규칙

- `event_id`는 하이픈이 있는 소문자 UUID 문자열입니다. Swift/C/TypeScript 어댑터가 별도 인코더 없이 만들 수 있게 하기 위함입니다.
- `subject`의 `null` 필드는 직렬화에서 생략됩니다.
- `features`는 항상 객체입니다(빈 객체 허용).
- 알 수 없는 필드는 serde 기본 동작에 따라 무시됩니다. 대신 `schema_version`으로 호환성을 관리합니다.
