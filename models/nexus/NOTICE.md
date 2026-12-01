# Model provenance and source notice

Securitai includes only `F_http_sequence.onnx` from the local training bundle.
Its SHA-256 is
`0614c322b48685740cc4345c80e71a5bd4461eb1a19359740edbd93819c67b15`
(66,529 bytes). The source bundle identifies its training source as the CAPEC
HTTP corpus (`data_capec_multilabel.csv`) and describes the final timestep as
response-blind. No dataset, joblib, or other training artifact is included.

The training directory had no README, license, or notice file. The CAPEC
website's [Terms of Use](https://capec.mitre.org/about/termsofuse.html) grant
a non-exclusive, royalty-free license for research, development, and
commercial use, with the following attribution and license:

> Copyright © 2007–2026 The MITRE Corporation.
>
> The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
> royalty-free license to use Common Attack Pattern Enumeration and
> Classification (CAPEC™) for research, development, and commercial purposes.
> Any copy you make for such purposes is authorized provided that you reproduce
> MITRE’s copyright designation and this license in any such copy.

The CAPEC dataset itself is not shipped. This notice records the model's
declared provenance and the source-corpus terms; it is not a claim that the
weights are MITRE-authored or endorsed.
