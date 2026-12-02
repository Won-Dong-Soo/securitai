# NEXUS A~F 학습 및 내보내기

- 시각: 2026-11-28T06:48:18+00:00
- 번들: `artifacts/nexus/nexus_bundle.json`

| 모델 | 과제 | test ROC-AUC | test PR-AUC | test F1@0.5 | ONNX 검증 |
|---|---|---|---|---|---|
| A_static_ember | binary PE malware detection | 0.9214 | 0.9235 | 0.8385 | OK |
| B_temporal_cse2018 | sequence-level attack detection over timestamped flows | 1.0000 | 1.0000 | 0.9999 | OK |
| C_flow_cicids2017 | binary network intrusion detection | 1.0000 | 1.0000 | 0.9989 | OK |
| C_flow_unsw_nb15 | binary network intrusion detection | 0.9906 | 0.9955 | 0.9633 | OK |
| D_semantic_hdfs | block-level HDFS anomaly classification from log templates | 0.7611 | 0.5796 | 0.6802 | OK |
| E_graph_hdfs | block anomaly detection from block-datanode graph structure | 0.7062 | 0.4175 | 0.4726 | OK |
| E_graph_optc | subject-level maliciousness from OpTC provenance graph | 0.7905 | 0.2195 | 0.1607 | OK |

## 데이터
- **A_static_ember** ← EMBER 2018 (ember_dataset_2018_2.tar.bz2)
  - 4 jsonl members streamed, max 12000 rows each, 6573 unlabelled (-1) rows dropped
  - 97-dim reduction of EMBER's 2,381-dim vector
- **B_temporal_cse2018** ← CSE-CIC-IDS2018 ML CSVs (3 days)
  - first 120,000 rows per file (files are time ordered), then merged by timestamp
- **C_flow_cicids2017** ← CIC-IDS-2017 (8 daily CSVs, 4 used)
  - up to 40,000 rows per day, sampled with seed 42
- **C_flow_unsw_nb15** ← UNSW-NB15 official training split
  - 120,000 rows sampled
- **D_semantic_hdfs** ← LogHub HDFS_v1 (HDFS.log + preprocessed/anomaly_label.csv)
  - 300,000 log lines streamed, 300,000 kept, 33 templates
- **E_graph_hdfs** ← LogHub HDFS_v1 (HDFS.log + preprocessed/anomaly_label.csv)
  - 300,000 log lines streamed, 300,000 kept, 33 templates
  - transductive: graph structure is shared across splits, only node labels are masked
- **E_graph_optc** ← Corrected DARPA OpTC (Inria, doi:10.57745/UXCWOC) 2019-09-25 sysclient0051
  - labels: host ground-truth malicious actors (103 for sc3/sysclient0051)
  - 5-fold stratified CV over subject nodes; single split has only a handful of positives
  - transductive: graph structure shared across splits, only subject labels masked
  - 363,391 CDM events parsed from 142 MB

## 내보내기 형식
- 모든 모델을 ONNX(opset 17, float32, dynamic batch)로 변환하고 onnxruntime으로 재추론해
  원본 모델과 출력 차이를 확인했습니다(`max_abs_diff`는 각 metrics JSON).
- `nexus_bundle.json`에 모델별 입력 이름·형태·전처리(평균/표준편차)·레이블 순서를 기록했습니다.
- E는 노드 수/엣지 수가 가변이며 `x`, `dst`, `weight` 세 입력을 받습니다.

## DARPA TC (OpTC)
- Google Drive 폴더는 파일 단위가 아니라 폴더 전체가 'Quota exceeded' 페이지(2040 B)를
  반환해 원본 스트리밍이 불가능했습니다(`artifacts/nexus/darpa_stream.json`).
- 대신 Inria의 수정·라벨링 버전(doi:10.57745/UXCWOC)을 HTTP Range로 인덱싱해
  65 GB tar에서 sysclient0051(2019-09-25) 141.9 MB만 스트리밍했습니다.
- E2(`E_graph_optc`)는 이 호스트의 09:00~15:00 이벤트 36만 건으로 만든 프로버넌스
  그래프(노드 47,061 / 엣지 726,782)에서 actor 노드를 분류합니다.
- B의 라벨은 '윈도우 내 공격 존재'라 구간 단위 과제에 가깝습니다.

## F_http_sequence (HTTP-native)
- 학습 코퍼스: `data_capec_multilabel.csv` (CAPEC HTTP 요청 로그, 317,734행 표본)
- 구조: 16요청 × 16특징 GRU, 마지막 타임스텝은 status/response bytes를 0으로 둔
  response-blind 학습(게이트웨이가 응답을 보기 전에 결정하는 조건과 동일)
- test: ROC-AUC 0.9664, PR-AUC 0.9968, precision 0.9975, recall 0.8216, F1 0.9010
- 기존 hour 특징은 코퍼스 수집 시간대를 학습해 같은 스캔이 17:00 UTC p=0.958,
  03:00 UTC p=0.681로 흔들렸다. hour를 제거하고 세션 경과 시간·요청 순번·세션별 dt로
  교체해 시각 의존성을 없앴다. 운영 임계값은 validation에서 target FPR 7%로 선택한
  0.9260이며 test FPR 2.29%, recall 82.47%다.
- 그래프: `models/F_http_sequence.onnx` (opset 17, float32, batch dynamic)
- 게이트웨이 역할: request 방향, ContextCapped(Review 상한), weight 0.6
- 기존 `B_temporal_cse2018`은 HTTP OOD이므로 RecordOnly로 내려 결정에 기여하지 않음