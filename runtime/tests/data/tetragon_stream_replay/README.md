# 2026-12-04 W1 Tetragon stream replay

The compact fixture keeps the field operator exec, the overlapping request's
two Gateway rows, and the relevant CRI identity and clock samples. Private
process arguments and unrelated records are omitted. The named-policy row
in this compact fixture is synthetic. The test adds a labeled synthetic exit
and host, same-namespace non-engine, and other-namespace lifecycle controls.

For full field replay set `BYUL_TETRAGON_FIELD` to the field evidence
`20261204_blocka_c0679aa0_evidence/17-4` directory and set
`BYUL_TETRA_REPLAY_BIN` to the verified Tetra 1.7.1 binary. This path uses the
entire W1 exporter capture, the original identity and clock index, the
Gateway journal, and the audit JSONL and slots archive. The Kubernetes test
transport passes the generated Tetra arguments to the actual offline
`tetra getevents` stdin filter. With compact fixtures and no Tetra binary,
the transport models subscription results for the regular test suite.
