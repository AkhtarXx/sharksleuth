## Summary

<!-- What changed and why? Link related issues. -->

## Checklist

- [ ] Runtime dependencies remain zero (stdlib only) or a strong justification is included
- [ ] New detectors/findings are frame-cited, evidence-validated, and covered by synthetic fixture tests
- [ ] `pytest -q` passes locally (or targeted tests + reason)
- [ ] `python scripts/check_repo_hygiene.py` passes
- [ ] No real captures, keylogs, API keys, customer names, or personal paths are included
- [ ] Docs/CHANGELOG updated for user-visible behavior
- [ ] No overclaiming language ("root cause", "court-admissible", "tamper-proof", "5 GB in minutes")
