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

## 제로데이 단계 모델 (`ai-zeroday`)

`models/ai-zeroday/model.json`은 **`zeroday-hybrid-20261222`** 6단계 하이브리드 앙상블입니다(schema 2, 1.6 MiB, 바이너리에 내장). 학습은 `~/securitai-aitraining/securitai/train_zeroday.py`에서 하며, 런타임은 `engine/ai/src/zeroday.rs`의 `ZeroDayAnalyzer`입니다.

- 출력 단계: `normal`, `reachability`, `trigger`, `execution`, `persistence`, `impact`.
- **Sparse branch**: 16,000 character 2–5-gram feature에 대한 멀티클래스 로지스틱 회귀(비영 가중치 89,831개). 페이로드 문법과 변형을 학습합니다.
- **Dense branch**: 167개 구조화 특징(이벤트 종류, 파일 이중 확장자·디렉터리·확장자, 포트·주소 분류, DNS 라벨 길이·개수, 행위 빈도, HTTP 메서드·마커·길이 등)을 표준화한 뒤 ReLU MLP(167→128→64→6, 파라미터 30,150개)로 분류합니다.
- **앙상블**: 두 branch의 클래스 확률을 가중 기하평균(0.75 sparse, 0.25 dense)으로 결합합니다. 탐지는 앙상블을 사용하고, 단계 라벨은 HTTP면 sparse, 그 외는 dense branch를 사용합니다.
- HTTP 입력은 경로와 쿼리를 분리하고 퍼센트 디코딩(`+`는 쿼리에서 공백)해 학습·서빙을 같게 맞춥니다. 학습 분할 구성은 고정한 채 정상 HTTP 쿼리 요청 1,800건을 학습에만 추가했습니다.
- **신뢰도 상한 0.55**: 모델 단독 양성은 `hold`까지만 가능하고 `block`(80 초과)에는 도달하지 못합니다. 보정 임계값 **0.9141515** 미만이면 기권(risk 0, confidence 0)합니다. 보정 분할 FPR 목표 0.15%(allowed_fp 3)로 임계값을 정했습니다.
- 데이터: CAPEC HTTP canonical 317,734건 중 학습·보정·테스트 샘플 + 합성 안전 행위 이벤트. CAPEC 두 계열(HTTP Request Smuggling, Input Data Manipulation)과 합성 변형 4종은 학습에서 제외한 미지 계열 테스트입니다.

| 평가 (test 7,322건, 고정 벤치마크) | 결과 |
|---|---:|
| 정상 2,250건 | 오탐 3건, FPR **0.13%** (이전 선형 모델 1건, 0.04%) |
| 학습에 본 합성 공격 2,300건 | 재현율 **100%**, 검출 시 단계 정확도 87.52% |
| 미지 합성 계열 800건 | 재현율 **100%** (이중 확장자 100%, DNS 100%, 역방향 포트 100%, 지속성 100%) |
| 미지 CAPEC HTTP 계열 772건 | 재현율 **83.55%**, 검출 시 단계 정확도 66.82% |
| HTTP 학습+미지 합계 1,972건 | 재현율 **83.62%**, 검출 시 단계 정확도 85.75% |

한계: 합성 행위 라벨과 CAPEC 데이터로 학습한 통계 모델이며 실제 트래픽 성능을 보장하지 않습니다. 미지 합성 계열은 학습과 구조화 특징을 공유하므로 100% 수치를 실제 제로데이 일반화로 해석하면 안 됩니다. 이 모델은 4B LLM이 아니라 바이너리에 내장 가능한 약 12만 파라미터(1.6 MiB) 하이브리드 모델입니다. 4B LLM은 요청마다 동기 판정하는 현재 프록시 구조에 수 GB 메모리와 초 단위 지연을 추가하므로 채택하지 않았고, transformers/MLX도 필요하지 않습니다.

별도의 **로컬 소스 컨텍스트 접지 분석기(`source-context`)**는 학습된 가중치 파일이 아니라 실행 시 지정한 로컬 앱 소스에서 라우트·위험 sink를 읽어 요청과 대조하는 규칙 기반 분석기입니다. reliability 상한 0.50으로 `hold` 전용이며 이 모델(`ai-zeroday`)과 독립적으로 동작합니다.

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
| `ai-zeroday/model.json` | 16,000 sparse n-grams + 167 structured features + MLP(128/64) | 제로데이 6단계 하이브리드 판별 모델 | **서빙** (`include_str!`, hold-only, 1.6 MiB) |
| `ai-tcp-semantic/model.json` | 24,844 weights | TCP semantic 모델 | **서빙** (`include_str!`) |
| `ai-smb-structural/model.json` | 58 weights | SMB structural 모델 | **서빙** (`include_str!`) |
| `nexus/nexus_bundle.json` | 8 모델 | NEXUS A–F ONNX 번들 | **서빙** (`nexus status/verify`) |
| `export/` | 14-class static | 레거시 `nexus-baseline-1.0` 번들 | **레거시** (`model verify`; 현재 HTTP semantic 경로와 별개) |
| `static_classifier.joblib` | 4.4 GB | 14-class ColumnTransformer + OvR LR | **소스만** — 런타임에서 읽지 않음, `.gitignore` |
| `network_anomaly_detector.joblib` | 1.7 MB | IsolationForest 150트리, 9 feature | **미서빙** |
| `behavior_feature_extractor.joblib` | 1.4 KB | SlidingWindow feature extractor 정의만 | **미서빙** |

```
HTTP 요청 ─► features.semantic ─► ai-http-semantic (embedded)
모든 주요 이벤트 ─► 구조화 문서 ─► ai-zeroday (embedded, 6단계, hold-only)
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
