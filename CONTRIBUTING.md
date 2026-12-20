# Contributing to SharkSleuth

Thanks for helping improve SharkSleuth. The project is stdlib-only at runtime and
uses Wireshark's CLI tools as the decoder.

## Development setup

1. Install Wireshark 5.0.1 or 4.6.11+ (or set `SHARKSLEUTH_TSHARK` to `tshark`).
2. Python 3.11+:

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1    Linux/macOS: . .venv/bin/activate
python -m pip install -e ".[dev]"
sharksleuth doctor
pytest -q
```

The full suite takes several minutes because it runs real TShark processes on
synthetic captures. Fast targeted runs:

```bash
pytest -q tests/test_unit.py tests/test_agent.py
pytest -q tests/test_practitioner_fixes.py
```

## Guidelines

- Keep runtime dependencies at **zero** (Python stdlib only).
- Never add raw shell/argv or raw packet-byte passthrough to the agent/MCP tool
  surface.
- Every finding must remain frame-cited and evidence-validated; new detectors
  need synthetic fixture builders (in `tests/capture_factory.py`, or a clearly
  named helper in the test module for protocol-specific captures such as VoIP)
  plus expected frames/fields.
- Do not overclaim: no "root cause", "court-admissible", "tamper-proof", "5 GB in
  minutes", or "SOC platform" claims. Qualify scope and limitations.
- Do not commit real captures, keylogs, API keys, customer names, or personal
  paths. Use `tests/fixtures/` and synthetic data.
- Update `CHANGELOG.md` and relevant docs for user-visible changes.
- Run `python -m compileall -q src/sharksleuth` and the test suite before opening
  a PR.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities.

## Code of conduct

Be respectful, technical, and evidence-driven. Harassment or personal attacks
are not tolerated.
