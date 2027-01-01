# SolGuard CLI

SolGuard is a cross-platform terminal tool for heuristic Solidity smart-contract security review. It is designed for bug-bounty triage and audit preparation on Windows and Kali Linux.

> SolGuard assists review. It does not prove security, replace Solidity testing, or replace a human audit.

## Features

- Recursive `.sol` file scanning
- Function-level call-flow and state-write analysis
- Modifier and reentrancy-guard awareness
- Signature, oracle, ERC20, initializer, and upgradeability checks
- Critical/high/medium/low/informational rules
- Terminal, JSON, CSV, and SARIF reports
- Severity filtering and CI-friendly `--fail-on`
- Configurable path exclusions
- Optional API-key storage for future provider integrations
- Public GitHub repository scanning with a supplied repository URL
- Local browser terminal with memory, recaps, skills, and API-key setup
- Optional Slither/Mythril integration

- API key via secure prompt or environment variable
- No third-party Python dependencies
- Windows and Linux/Kali support

## Screenshots

### Web terminal

<img src="docs/solguard-web.png" alt="SolGuard web terminal" width="960">

### Terminal-only mode (PowerShell)

<img src="docs/solguard-terminal.png" alt="SolGuard terminal-only mode" width="880">

## Installation

SolGuard requires Python 3.10 or newer.

You need Git and Python 3.10+ installed and available on `PATH`.

Verify both before installing:

```bash
git --version
python --version
```

On Windows, use `py --version` if `python --version` is unavailable.

### Windows PowerShell

```powershell
git clone https://github.com/GeishaPutri/Smart-Contract-Tools.git
cd Smart-Contract-Tools
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\solguard.exe --help
```

PowerShell activation is optional. The commands above invoke the virtual-environment executables directly.

### Kali Linux

```bash
git clone https://github.com/GeishaPutri/Smart-Contract-Tools.git
cd Smart-Contract-Tools
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
solguard --help
```

If PowerShell blocks activation, use:

```powershell
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\solguard.exe --help
```

## Quick start

```bash
solguard scan ./contracts
solguard scan ./contracts --severity medium
solguard scan ./contracts --format sarif --output solguard.sarif
solguard scan ./contracts --format json --output solguard.json
solguard scan ./contracts --fail-on high
solguard rules
```

Start the local browser terminal:

```bash
solguard web
# Open http://127.0.0.1:8765
```

The browser UI is served over HTTP from `http://127.0.0.1:8765` (loopback only). Open that URL in a browser instead of opening the HTML file directly. The web terminal accepts only the allowlisted SolGuard commands; it does not execute arbitrary shell commands. Memory and custom skills are stored in `~/.solguard/memory.db`. The API-key form stores the selected provider key locally and is optional for static scanning.

Run installed external analyzers together with built-in checks:

```bash
solguard scan ./contracts --with-tools
solguard scan-github https://github.com/owner/repository --with-tools
```

Scan a public GitHub repository directly:

```bash
solguard scan-github https://github.com/owner/repository
solguard scan-github https://github.com/owner/repository --format sarif --output solguard.sarif
```

`scan-github` requires Git and performs a shallow, read-only clone to a temporary directory. Only HTTPS GitHub repository URLs are accepted; credentials and arbitrary Git transports are rejected.

On Windows, use `solguard.exe` or the activated `solguard` command.

## Optional API key

An API key is not required for static scanning.

```bash
solguard config set-api-key openai
solguard config status --provider openai
```

Pass `--key` only in trusted automation environments. Prefer the secure prompt.

Environment variable form:

```bash
export SOLGUARD_OPENAI_API_KEY="<key>"
```

PowerShell:

```powershell
$env:SOLGUARD_OPENAI_API_KEY="<key>"
```

Configuration is stored as JSON in `~/.solguard/config.json`; Unix file permissions are restricted to the owner. The file contains plaintext credentials, so protect the home directory and do not commit or share it. The API key is currently metadata for optional/future integrations and is not sent to any service by SolGuard.

## Reports

JSON and CSV are intended for scripting. SARIF integrates with code-scanning and CI systems. Terminal output is intended for interactive review.

Example CI failure:

```bash
solguard scan contracts --fail-on high
```

Exit codes:

- `0`: scan completed, threshold not reached
- `1`: file or read errors occurred
- `2`: `--fail-on` threshold reached or invalid invocation

## Built-in checks

- Reentrancy indicators
- State writes after external calls
- External calls in loops
- Unbounded loop candidates
- Unprotected Ether withdrawal indicators
- Assembly call/delegatecall usage
- Missing explicit function visibility
- Unchecked arithmetic blocks
- Unprotected initializer patterns
- Mutable proxy implementation and upgrade entry points
- Delegatecall to mutable storage targets
- Public sensitive setters without obvious access control
- `tx.origin` authentication
- Unchecked low-level calls
- Arbitrary `delegatecall`
- `selfdestruct` exposure
- Predictable block randomness
- ERC20 approval-race patterns
- Missing obvious zero-address checks
- Floating Solidity pragmas

## Recommended audit workflow

1. Pin and compile the exact compiler version.
2. Run unit and fuzz tests.
3. Run `solguard scan` and save JSON/SARIF output.
4. Confirm every finding against source and call flow.
5. Check storage layout and upgradeability.
6. Review privileged roles and external integrations manually.
7. Re-run after remediation.

## Limitations

Heuristic regex analysis cannot understand every Solidity construct, control flow, or inherited implementation. It may produce false positives and miss vulnerabilities. It is not a replacement for Slither, Mythril, Echidna, Foundry tests, or expert manual review.

## Development

```bash
python -m unittest discover -s tests -v
```

## License

MIT
