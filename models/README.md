# 로컬 모델

## HTTP semantic 모델 (`ai-http-semantic`)

`models/ai-http-semantic/model.json`은 **`http-logistic-3.0`** 페이로드 전용 L2 로지스틱 모델입니다. 2026-11-30에 학습했고, 2–5 character n-gram **53,737 weights**, bias 0.01423839, threshold 0.9422, positive risk 100/confidence 0.90입니다. AI-only block 임계값은 **0.999814**이며, 정상 2,482건에서 오탐 0으로 보정했습니다(스코어 불가 518건 제외).

모델은 `features.semantic`만 읽습니다. 이 문서는 쿼리·폼·본문 페이로드와 디코딩/base64 뷰로 구성되며, **method·path·헤더·쿠키는 포함하지 않습니다**. JSON 본문과 인증 제출도 제외합니다. 구조화 JSON에서는 n-gram 모델이 페이로드가 아니라 직렬화·스키마(압축 `{"key":"value"}`, `"password"` 필드)를 학습해 정상 JSON POST를 막았기 때문입니다. 이 입력들은 결정론적 규칙이 전체 요청을 검사하고 모델은 판단하지 않습니다(abstain). 쿼리·본문이 없는 path-only 요청도 모델은 판단하지 않으며, 민감 경로·스캐너는 규칙이 담당합니다.

`metrics.json` 기준:

| 구분 | 공격 | 정상 오탐 |
|---|---:|---:|
| calibration (threshold 0.9422) | 99.81% recall | 0.00% |
| held-out | **1,660/1,665 = 99.70%** | **0/3,178 = 0.00%** |
| AI-only block 보정 (0.999814) | — | **0/2,482** (518 스코어 불가 제외) |

학습 분할은 fit 13,478 / calibration 3,254 / held-out 4,843입니다. 이 수치는 자체 생성한 페이로드 코퍼스 기준이며, 실제 고객 트래픽 성능을 보장하지 않습니다. 규칙과 결합한 별도 10,000건 프록시 평가는 루트 `README.md`에 정리했습니다.

## TCP / SMB 모델

| 모델 | 버전 | 특징 | threshold | held-out |
|---|---|---|---:|---|
| `ai-tcp-semantic` | `tcp-logistic-20261206` | 2–5 character n-gram, 24,844 weights, client → server 평문 payload | 0.76 | 공격 **877/877**, 정상 오탐 **0/1,123**, probe 15/15 |
| `ai-smb-structural` | `smb-structural-20261207` | 76개 구조화 feature, 58 weights, SMB parser 출력만 사용 | 0.5 | 공격 **504/504**, 정상 오탐 **0/1,702**, probe 10/10 |

TCP는 합성 protocol-aware payload 코퍼스, SMB는 합성 structured trace 코퍼스로 학습했습니다. 실제 운영 TCP/SMB 캡처 벤치마크가 아니므로, 실제 환경에서는 `--observe`로 오탐을 먼저 측정해야 합니다.

## NEXUS A–F

`models/nexus/nexus_bundle.json`은 ONNX Runtime 1.16+, opset 17, float32 번들입니다. A–F 제품군 8개 실행 모델이 들어 있습니다.

- A: EMBER 정적 feature, 바이너리.
- B: CSE-CIC-IDS2018 16-flow window, sequence → attack logit.
- C: CICIDS2017/UNSW-NB15 flow classifier 두 종류(배포 도메인에 따라 선택).
- D: HDFS 32 log-template token, 2-class logits.
- E: block↔datanode graph, node-level anomaly logits (transductive).
- F: HTTP 16-request GRU(CAPEC), 최신 timestep은 response-blind로 request-time 추론과 일치.

`securitai nexus status`는 로드·적용 범위·한계를, `securitai nexus verify`는 해시와 각 실행 모델의 1회 추론 지연을 보고합니다. `models/nexus/metrics/`에는 외부 데이터셋별 평가가 있지만, 이 저장소의 실제 이벤트 파이프라인 성능을 보장하는 수치는 아닙니다.

## 파일과 서빙 경로

| 파일 | 크기 | 내용 | 상태 |
|---|---|---|---|
| `ai-http-semantic/model.json` | 53,737 weights | 현재 HTTP semantic 모델 | **서빙** (`include_str!`) |
| `ai-tcp-semantic/model.json` | 24,844 weights | TCP semantic 모델 | **서빙** (`include_str!`) |
| `ai-smb-structural/model.json` | 58 weights | SMB structural 모델 | **서빙** (`include_str!`) |
| `nexus/nexus_bundle.json` | 8 모델 | NEXUS A–F ONNX 번들 | **서빙** (`nexus status/verify`) |
| `export/` | 14-class static | 레거시 `nexus-baseline-1.0` 번들 | **레거시** (`model verify`; 현재 HTTP semantic 경로와 별개) |
| `static_classifier.joblib` | 4.4 GB | 14-class ColumnTransformer + OvR LR | **소스만** — 런타임에서 읽지 않음, `.gitignore` |
| `network_anomaly_detector.joblib` | 1.7 MB | IsolationForest 150트리, 9 feature | **미서빙** |
| `behavior_feature_extractor.joblib` | 1.4 KB | SlidingWindow feature extractor 정의만 | **미서빙** |

```
HTTP 요청 ─► features.semantic ─► ai-http-semantic (embedded)
TCP payload ─► ai-tcp-semantic (embedded)
SMB parser ─► ai-smb-structural (embedded)
NEXUS ─► nexus_bundle.json (ONNX Runtime, status/verify)
레거시 static ─► models/export (model verify only)
```

## 왜 일부는 서빙하지 않는가

- **network anomaly detector**: 입력 9개 중 `src_ip_code`/`dst_ip_code`/`request_host_code`는 학습 시점의 정수 인코딩입니다. 그 매핑이 모델과 함께 배포되지 않아 동일한 입력을 재현할 수 없습니다. 0으로 채우면 그럴듯하지만 **틀린 점수**가 나오므로 서빙하지 않고 `model status`에 이유를 표시합니다.
- **behavior extractor**: 학습된 파라미터가 없는 특징 추출기 정의이며, 이를 소비하는 모델이 함께 오지 않았습니다.
- **extra_trees**: 같은 joblib 안에 있으나 184k 원-핫을 쓰는 트리 앙상블이라 번들이 커지고, 기준선으로는 LR 경로만으로 충분해 내보내지 않았습니다.

## 검증된 것 / 검증되지 않은 것

검증됨:

- `securitai model verify`: 레거시 static 번들의 sklearn 1.9.1 기준 5행 재생, 확률 최대 편차 2.2e-16, 첫 행 희소 벡터 최대 편차 4.4e-16, 블롭 SHA-256 검증.
- `securitai nexus verify`: NEXUS 번들 해시와 각 실행 모델의 1회 추론.
- `cargo test -p securitai-ai`: 커밋된 28KB HTTP 픽스처(4행)가 매 실행마다 sklearn 기준 출력과 일치하고, 변조 블롭을 거부합니다.

검증되지 않음:

- **실제 트래픽 분포에서의 성능**: 위 held-out은 자체 생성 코퍼스입니다.
- **legacy static_classifier의 정확도/오탐률**: 원 학습 데이터 라벨이 없어 측정하지 않았습니다.
- **NEXUS A–F의 이 파이프라인 통합 성능**: 외부 데이터셋별 평가는 있지만, 현재 이벤트 소스로 재평가하지 않았습니다.

## 알려진 한계

1. **JSON 본문·인증 제출 제외**: semantic 모델은 쿼리·폼 페이로드만 봅니다. JSON 주입·자격 증명 제출은 결정론적 규칙이 담당합니다.
2. **쿠키 제외**: 세션 ID 과적합을 막기 위해 semantic 문서에서 쿠키를 뺍니다. 쿠키 값 자체가 공격인 CSIC 5건은 미탐으로 남습니다.
3. **바이너리 역직렬화**: 본문이 NUL 포함 바이너리로 제거되어 텍스트 모델이 볼 수 없습니다. 2건이 미탐입니다.
4. **path-only abstain**: 쿼리·본문이 없는 요청은 모델이 판단하지 않습니다. 민감 경로·스캐너는 규칙이 담당합니다.
5. **합성 코퍼스**: TCP/SMB held-out은 합성 protocol/trace 기반입니다. 운영 프로토콜 분포로 재검증하기 전에는 `--observe`를 권장합니다.
6. **레거시 static 모델**: `timestamp` 원-핫 184,107개와 단일 IP 카테고리 때문에 새 요청에서는 대부분 unknown이 됩니다. 운영용이 아니며 `models/export`는 패리티 확인용입니다.
7. **모델 무결성**: 번들 블롭은 SHA-256으로 검증하지만 매니페스트 자체는 서명되지 않았습니다. 쓰기 권한을 가진 공격자가 매니페스트와 블롭을 함께 바꾸면 통과합니다. 신뢰 경계는 모델 디렉터리의 파일 권한입니다.

## 다시 만들기 / 확인

```bash
# 현재 모델 상태와 NEXUS 번들 확인
securitai model status
securitai nexus status
securitai nexus verify

# 레거시 static 번들 패리티
securitai model verify

# HTTP 픽스처 및 프로덕션 번들 패리티 테스트
cargo test -p securitai-ai
cargo test -p securitai-ai --lib -- --ignored

# 레거시 static 번들 재생성 (sklearn 1.9.1)
python3 -m venv .venv-models
.venv-models/bin/pip install "scikit-learn==1.9.1" pandas
.venv-models/bin/python scripts/export_models.py
```
