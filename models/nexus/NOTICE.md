# NEXUS model provenance and notices

This directory contains the eight ONNX inference exports listed in
`manifest.json` (also mirrored as `nexus_bundle.json` for compatibility). The
model files total 2,411,470 bytes. Their SHA-256
digests are recorded in the manifest and checked before inference. No training
datasets, `.pt` checkpoints, `.joblib` files, or intermediate feature arrays
are included.

| Model | Declared training source |
|---|---|
| `A_static_ember` | EMBER 2018 |
| `B_temporal_cse2018` | CSE-CIC-IDS2018 |
| `C_flow_cicids2017` | CIC-IDS-2017 |
| `C_flow_unsw_nb15` | UNSW-NB15 |
| `D_semantic_hdfs` | LogHub HDFS_v1 |
| `E_graph_hdfs` | LogHub HDFS_v1 |
| `E_graph_optc` | Corrected DARPA OpTC release (Inria DOI 10.57745/UXCWOC) |
| `F_http_sequence` | HTTP corpus identified by the training manifest as CAPEC-derived |

Source and attribution references:

- [EMBER source and license](https://github.com/elastic/ember): its repository
  states that the dataset files are MIT-licensed; that does not make these
  model weights Elastic-authored.
- [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html),
  [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), and
  [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset):
  the training project's download report does not establish a model-weight
  redistribution license for these sources.
- [LogHub](https://github.com/logpai/loghub): its notice permits research or
  academic use and requests citation and repository attribution. No LogHub
  dataset files are included here.
- [DARPA OpTC](https://github.com/FiveDirections/OpTC-data): the data release
  states that it is public domain.
- The [MITRE CAPEC terms](https://capec.mitre.org/about/termsofuse.html)
  cover CAPEC itself. The training project's canonical manifest identifies the
  source provider for its CAPEC-derived HTTP corpus as unknown, so those terms
  do not independently establish that corpus's redistribution rights.

The training project did not provide a separate license for the model weights.
This notice records declared provenance and source references; it is not a
license grant, endorsement, or claim that third-party dataset terms authorize
commercial redistribution of derived weights. Verify applicable rights before
redistributing this bundle.
