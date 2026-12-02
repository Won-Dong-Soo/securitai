# F_http_sequence

HTTP-native temporal model exposed to the gateway.

- source checkpoint: `/Users/wondongsoo/securitai-aitraining/artifacts/models/B_temporal_gru.pt`
- graph: `models/F_http_sequence.onnx` (opset 17, float32, batch dynamic)
- sha256: `0614c322b48685740cc4345c80e71a5bd4461eb1a19359740edbd93819c67b15`
- window: 16 requests x 16 features
- newest timestep: status and response bytes zeroed at training and inference
- test ROC-AUC: 0.9663811499703617
- test PR-AUC: 0.9968389512805427
- validation threshold (Youden): 0.9282466769218445
- operating threshold: 0.925974 (validation target FPR 7.0%, validation FPR 6.52%)
- test at operating threshold: FPR 2.29%, recall 82.47%

Features: path_log_len, path_n_ampersand, path_has_query, path_n_percent, path_has_dotdot, path_has_split, path_has_sql, path_has_shell, status_class, resp_bytes_log, body_log_len, method_code, ua_family_code, dt_log, session_elapsed_log, session_position_log
