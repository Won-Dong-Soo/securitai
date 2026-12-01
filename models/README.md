# 로컬 모델 (임시 baseline)

이 디렉터리의 joblib 파일은 사용자가 제공한 **임시 baseline** 모델입니다. Seruritai는 이 파일을 직접 읽지 않습니다. `scripts/export_models.py`가 한 번 변환해 `models/export/`에 순수 Rust가 읽는 번들을 만들고, 추론은 `engine/ai`가 오프라인으로 수행합니다.

## 파일

| 파일 | 크기 | 내용 | 상태 |
|---|---|---|---|
| `static_classifier.joblib` | 4.4 GB | `models.logistic_regression` = ColumnTransformer(TF-IDF 20k + 수치 10 + 원-핫 184,130) → OvR LogisticRegression 14클래스, `models.extra_trees`도 동봉 | **서빙** (LR 경로) |
| `network_anomaly_detector.joblib` | 1.7 MB | `IsolationForest` 150트리, 9개 특징 (`src_ip_code`/`dst_ip_code`/`request_host_code` 포함) | **미서빙** |
| `behavior_feature_extractor.joblib` | 1.4 KB | `__main__.SlidingWindowFeatureExtractor`(window 10, step 1) + 메타데이터만 | **미서빙** |

`models/*.joblib`와 `models/export/`는 `.gitignore`에 있습니다(대용량 아티팩트는 저장소에 넣지 않습니다). `models/nexus/`는 예외로, 프록시용 HTTP sequence ONNX 하나와 해시 매니페스트를 포함합니다.

## 저장소에 포함된 HTTP 모델

`models/nexus/`에는 training bundle의 HTTP 전용 `F_http_sequence.onnx`만 포함됩니다 (66,529 bytes). 매니페스트의 SHA-256은 `0614c322b48685740cc4345c80e71a5bd4461eb1a19359740edbd93819c67b15`이며, source bundle의 동일 파일과 일치합니다. `NOTICE.md`는 선언된 CAPEC HTTP corpus provenance 및 CAPEC 이용 약관을 기록합니다. 원본 데이터, 4.4 GB joblib, 기타 학습 중간 파일은 포함하지 않습니다.

Premium entitlement에서는 proxy가 이 저장소 기본 번들을 자동으로 찾아 로드합니다. Free entitlement는 모델을 로드하지 않습니다. 다른 번들을 지정하려면 `SECURITAI_NEXUS_BUNDLE` 또는 `--nexus-bundle DIR`을 사용합니다. 이 모델은 legacy `ai-http-static` classifier와 별개입니다. `securitai model status`는 두 모델 경로를 각각 표시하고, `securitai nexus status`/`verify`는 NEXUS 번들 자체를 검사합니다.

### 왜 일부는 서빙하지 않는가

- **network anomaly detector**: 입력 9개 중 `src_ip_code`/`dst_ip_code`/`request_host_code`는 학습 시점의 정수 인코딩입니다. 그 매핑이 모델과 함께 배포되지 않아 동일한 입력을 재현할 수 없습니다. 0으로 채워 넣으면 그럴듯하지만 **틀린 점수**가 나오므로 서빙하지 않고 `model status`에 이유를 표시합니다.
- **behavior extractor**: 학습된 파라미터가 없는 특징 추출기 정의이며, 이를 소비하는 모델이 함께 오지 않았습니다.
- **extra_trees**: 같은 joblib 안에 있으나 184k 원-핫을 쓰는 트리 앙상블이라 번들이 커지고, 기준선으로는 LR 경로만으로 충분해 내보내지 않았습니다.

## 서빙 경로

```
static_classifier.joblib
  └─ scripts/export_models.py  (sklearn 1.9.1, 1회 실행)
       └─ models/export/
            manifest.json     모델 버전, 클래스/라벨, 블록 폭, 블롭 SHA-256
            vocab.txt         20,000개 (1·2-gram) 어휘, 인덱스 순서
            idf.f64           IDF 20,000개
            coef.f64          14 × 204,140 계수 (little-endian f64)
            intercept.f64     14개 절편
            categories.json   원-핫 카테고리 (timestamp 184,107 포함)
            parity.json       sklearn 기준 출력 5행
```

`engine/ai`는 다음을 sklearn과 동일하게 재현합니다.

- 토크나이저 `(?u)\b\w\w+\b`, 소문자화, 1·2-gram, `sublinear_tf`, L2 정규화
- 중앙값 대체 + 결측 지시자 + `StandardScaler(with_mean=False)` (표준편차로만 나눔)
- `most_frequent` 대체 + `OneHotEncoder(handle_unknown="ignore")`
- OvR 로지스틱 회귀의 클래스별 시그모이드 확률과 정규화 차이: multilabel(서빙 모델)은 원값, single-label multiclass는 sklearn처럼 행 합으로 나눔(`classifier.probability_normalization`)
- 위험도 = `100 × (1 − P(normal))`, 신뢰도 = 최대 클래스 확률

## 검증된 것 / 검증되지 않은 것

검증됨 (`seruritai model verify`, sklearn 1.9.1 기준 5행 재생 + 커밋된 소형 픽스처 4행이 `cargo test`마다 재생):

- 예측 5/5 일치
- 확률 최대 편차 `2.2e-16` (허용 1e-6)
- 첫 행 활성 특징 인덱스 동일, 값 최대 편차 `4.4e-16` (허용 1e-9)
- 번들 블롭 SHA-256 검증, 폭 합(20,000 + 10 + 184,130 = 204,140) 일치

검증되지 않음:

- **정확도/오탐률**: 이 환경에는 학습 데이터(CSIC 2010)도 라벨도 없어 측정하지 않았습니다. 숫자를 만들어 보고하지 않습니다.
- 실제 트래픽 분포에서의 성능. 아래 한계 때문에 낮을 것으로 **예상**되지만 측정값은 없습니다.

## 알려진 한계 (모델 자체의 문제)

1. **timestamp 원-핫 누수**: `timestamp`가 184,107개 카테고리로 원-핫화되어 있습니다. 학습 로그의 시각을 거의 그대로 외운 것이며, 새 요청의 시각은 어떤 카테고리와도 일치하지 않아 전부 0이 됩니다(우리 이벤트는 항상 그렇습니다).
2. **단일 IP**: `src_ip`/`dst_ip` 카테고리가 각각 1개(`172.26.0.1`, `172.26.0.4`)뿐이라 실제 배포 환경의 IP는 전부 unknown 처리됩니다.
3. **프로토콜/메서드 폭이 좁음**: HTTP/1.0·1.1, 17개 메서드만 학습되었습니다.
4. **텍스트 결합 함수 미포함**: 학습 스크립트의 `_join_text_columns`가 함수 참조로만 저장되어 원본이 없습니다. 재현 구현은 구분자를 공백으로 두며, 토큰 경계가 단어문자가 아니므로 토큰열은 구분자와 무관합니다(패리티로 확인).
5. **임시 모델**: `model_version`은 `nexus-baseline-1.0`, 학습 시각은 2026-11-17입니다. 운영용이 아닙니다.

## 테스트 픽스처

`engine/ai/tests/fixtures/http-bundle`(28KB)은 `scripts/make_test_fixture.py`가 만든 **작은 sklearn 파이프라인**입니다. 구조는 프로덕션과 같고(TF-IDF + median/indicator + most_frequent/one-hot + OvR), 합성 16행으로 학습해 4행의 기준 확률을 함께 커밋합니다. 그래서 4.4GB joblib나 파이썬 없이도 `cargo test`가 매번 실제 sklearn 출력과 비교합니다.

- 픽스처는 `src_ip`/포트/타임스탬프를 고정해 모델이 그 값이 아니라 텍스트를 학습하게 했습니다(포트를 다르게 두면 포트 임계값만 배우는 것을 확인).
- 이 픽스처가 **확률 정규화 차이**(single-label multiclass vs multilabel)를 처음 잡아냈고, 그에 맞춰 로더를 고쳤습니다.
- 프로덕션 번들 패리티는 `cargo test -p securitai-ai --lib -- --ignored` 또는 `seruritai model verify`로 명시 실행합니다(번들이 git-ignore이므로 기본 테스트에서는 제외).

## 안전장치

- legacy `ai-http-static` 분석은 **Premium 라이선스 + `SECURITAI_MODELS_DIR`(또는 `--models`)** 둘 다 있어야 엔진에 로드됩니다. 별도 `F_http_sequence` NEXUS 모델은 저장소에 포함되며 Premium proxy에서 자동 탐색됩니다.
- 모델 신뢰도 0.65 → 모델 단독 최대 기여 65점. 정책의 block 임계값(80)에 도달할 수 없어 **AI만으로 차단되지 않습니다**(hold까지).
- HTTP 요청 이벤트에만 적용되고, 파일/프로세스/DNS 이벤트에는 0점·신뢰도 0을 반환합니다.
- 번들 블롭이 변조되면 로드가 거부됩니다(`engine.model` 감사 항목에 `skipped`/실패 사유 기록). 단, 매니페스트 자체는 **서명되지 않았습니다**. SHA-256은 손상·부분 변조를 잡지만, 쓰기 권한을 가진 공격자가 매니페스트와 블롭을 함께 바꾸면 통과합니다. 신뢰 경계는 모델 디렉터리의 파일 권한입니다.

## 다시 만들기

```bash
python3 -m venv .venv-models
.venv-models/bin/pip install "scikit-learn==1.9.1" pandas
.venv-models/bin/python scripts/export_models.py

seruritai model status
seruritai model verify
seruritai model score /tmp/event.json
SECURITAI_MODELS_DIR=models/export seruritai status
```
