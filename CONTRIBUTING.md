# Contributing to SolGuard

Thank you for improving SolGuard. Contributions are welcome through pull requests.

## Before opening a pull request

1. Search open issues and pull requests to avoid duplicate work.
2. Keep changes focused and explain the problem and user impact.
3. Add or update tests for detection behavior.
4. Run:

   ```bash
   python -m unittest discover -s tests -v
   ```

5. Avoid committing credentials, private keys, scanned project copies, API keys, or generated reports.

## Pull-request checklist

- The change is described clearly.
- Tests cover the behavior change.
- Heuristic limitations and false-positive risks are documented.
- No unrelated files or formatting changes are included.
- Security-sensitive changes include threat/compatibility notes.

Maintainers may request changes or ask for additional evidence. Constructive discussion and reproducible examples are welcome.

## Security reports

Follow [SECURITY.md](SECURITY.md). Do not publish unpatched vulnerabilities in public issues or pull requests.
