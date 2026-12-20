# False-Positive & Accuracy Regression Suite

SharkSleuth's claim is **evidence discipline**, not "zero false positives". This
page lists the adversarial and negative-control cases that are checked in and
what behavior each one asserts. All captures are synthetic and deterministic
(`tests/capture_factory.py`); no customer data is used.

Run the suite:

```bash
pytest -q tests/test_integration.py tests/test_hardening.py tests/test_practitioner_fixes.py
```

## Negative controls (must NOT produce a false finding)

| Case | Expected behavior | Test |
|---|---|---|
| DNS retry after 1.0 s, response 15 ms after retry | Not reported as slow DNS | `test_hardening.py::test_network_accuracy_edge_cases...` |
| TLS `close_notify` / `user_canceled` alerts | Excluded from non-benign alerts | `test_hardening.py`, `test_integration.py` |
| RSTs belonging to short SYN-only probe flows | Folded out of the general RST finding | `test_hardening.py` |
| Slow HTTP with zero-window/retransmissions | TTFB vs total time separated; causality not overclaimed | `test_integration.py` |
| Zero-window + retransmission in wrong direction | Not claimed as "receiver backpressure" | `test_hardening.py` |
| TLS decryption with unrelated cleartext HTTP | Not counted as decrypted TLS | `test_hardening.py` |
| Keylog mismatch | `not_decryptable`, exit 1, 0 plaintext frames | `test_hardening.py` |
| Unmappable filter request (BGP, SMB) | Fail closed with examples, never a broader filter | `test_practitioner_fixes.py` |
| Verifier echoed pass JSON + contradicting prose | Fail closed (unresolved, findings withheld) | `test_practitioner_fixes.py` |
| Duplicate schema-matching Verifier objects | Fail closed | `test_hardening.py` |
| Lead refinement citing a broad query ID | Deterministic citations preserved; valid finding stays verified | `test_hardening.py` |

## Positive controls (must be detected exactly once, with exact frames)

| Case | Expected behavior | Test |
|---|---|---|
| Slow DNS straddling a chunk boundary | Detected once, original frame cited | `test_hardening.py` boundary tests |
| Slow HTTP straddling a boundary | Detected once; stream-scoped verify skip disclosed | `test_hardening.py` |
| DHCP NAK straddling a boundary | Detected once with offered/requested IP | `test_hardening.py` |
| Dense SYN scan at chunk size 200k | SYN fan-out retained with scaled row cap | `test_hardening.py` / manual 320k run |
| ARP duplicate-IP conflict | Both MACs and claim frames cited | `test_integration.py` |
| One-sided TCP capture (3+ frames, no reverse) | `Asymmetric TCP capture` finding + coverage `partial` + TCP caveat | `test_practitioner_fixes.py` |
| TCP capture gap (`Previous segment not captured`) | Coverage row + explanation + limitation | `test_practitioner_fixes.py` |
| Zero-window lifecycle | Reopening frame and duration reported (frame 21 → 37, 0.936 s on slow_http) | `test_practitioner_fixes.py` |
| DHCP / DNS / TLS / security examples | Expected findings and frames | `test_integration.py` |
| 20k enterprise capture parallel merge | Original frames, class merge, exact census, no stream leakage | `test_large_parallel.py` |
| VoIP SIP 503 + RTP gap + one-way RTP | SIP failure flagged, 2 missing RTP seq counted on correct SSRC, single-direction RTP flagged with caveat, non-VoIP capture gets `not_applicable` | `test_practitioner_fixes.py::test_voip_sip_failure_and_rtp_gap_and_one_way` |

## Known limitations of this suite

- Synthetic captures exercise known classes; they do not estimate real-world
  precision/recall. A public labeled corpus and external audit are future work.
- The suite checks deterministic findings and fail-closed paths. LLM prose quality
  is evaluated separately in `docs/REAL_LLM_EVAL.md`.
- Capture-asymmetry detection uses TCP conversation direction counts; a small
  number of legitimately one-sided flows (half-open/attack traffic) is expected
  and disclosed as a limitation on the finding.
