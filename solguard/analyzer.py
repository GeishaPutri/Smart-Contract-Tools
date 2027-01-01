"""Heuristic static analysis for Solidity source files."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import re
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    file: str
    line: int
    excerpt: str
    description: str
    remediation: str


RULES = [
    ("SG-001", "Reentrancy risk", "high", "medium",
     "State changes may occur after an external call.",
     "Apply checks-effects-interactions or a reentrancy guard."),
    ("SG-002", "tx.origin authentication", "high", "high",
     "tx.origin is spoofable through a malicious intermediary contract.",
     "Authenticate with msg.sender and establish explicit access control."),
    ("SG-003", "Unchecked low-level call", "medium", "high",
     "The return value of call/delegatecall/staticcall is ignored.",
     "Check the returned success value and handle failure explicitly."),
    ("SG-004", "Arbitrary delegatecall", "critical", "medium",
     "delegatecall targets a user-controlled address.",
     "Never delegatecall to an untrusted address and restrict target selection."),
    ("SG-005", "Unprotected selfdestruct", "critical", "medium",
     "A selfdestruct call may be reachable by an insufficiently restricted caller.",
     "Remove selfdestruct if possible; otherwise enforce strict access control."),
    ("SG-006", "Weak block randomness", "medium", "high",
     "Block attributes are predictable and unsuitable for randomness.",
     "Use a verifiable randomness service or commit-reveal scheme."),
    ("SG-007", "Unsafe ERC20 approval race", "medium", "medium",
     "Changing a non-zero allowance directly can enable a race.",
     "Use safe increase/decrease allowance patterns or require users to reset to zero."),
    ("SG-008", "Missing zero-address validation", "low", "low",
     "An address parameter is assigned without an obvious zero-address check.",
     "Validate external address inputs against address(0)."),
    ("SG-009", "Floating Solidity pragma", "informational", "high",
     "The pragma permits compiler versions other than the tested version.",
     "Pin a tested compiler version and keep it consistent across the project."),
    ("SG-010", "External call inside a loop", "high", "medium",
     "An external call inside a loop can amplify reentrancy or denial-of-service risk.",
     "Avoid external calls in loops or use pull-payment and explicit gas/call limits."),
    ("SG-011", "Unprotected Ether withdrawal", "critical", "medium",
     "A withdrawal function may allow Ether to leave the contract without an obvious access check.",
     "Require an explicit role check and use checks-effects-interactions or a pull-payment pattern."),
    ("SG-012", "State write after external call", "critical", "high",
     "A state variable is written after an external call in the same function.",
     "Move state writes before external calls and use a reentrancy guard."),
    ("SG-013", "Unbounded loop", "medium", "medium",
     "A loop has no obvious fixed bound and may exceed the block gas limit.",
     "Use bounded iteration, pagination, or an explicit maximum iteration count."),
    ("SG-014", "Missing explicit visibility", "low", "high",
     "A contract function has no explicit visibility modifier.",
     "Declare explicit public, external, internal, or private visibility."),
    ("SG-015", "Assembly call or delegatecall", "high", "medium",
     "Low-level assembly calls bypass normal Solidity safety and readability.",
     "Prefer Solidity call APIs and verify assembly behavior, return values, and memory handling."),
    ("SG-016", "Unchecked arithmetic block", "high", "medium",
     "Unchecked arithmetic may wrap without reverting.",
     "Use checked arithmetic unless overflow/underflow behavior is explicitly tested and safe."),
    ("SG-017", "Unprotected initializer", "critical", "medium",
     "An initializer-like function has no obvious one-time guard or access control.",
     "Use initializer-only modifiers and protect upgradeable initialization."),
    ("SG-018", "Proxy implementation not immutable", "high", "medium",
     "A proxy implementation address may be changed without an obvious restricted setter.",
     "Restrict upgrades to a role or multisig and validate the new implementation."),
    ("SG-019", "Delegatecall to storage-controlled target", "critical", "high",
     "delegatecall targets a mutable contract state variable.",
     "Use immutable, allowlisted implementation addresses and strict upgrade controls."),
    ("SG-020", "Public sensitive setter", "high", "medium",
     "A sensitive state setter is externally callable without an obvious role restriction.",
     "Apply least-privilege access control and protect privileged state changes."),
    ("SG-021", "Reentrancy guard absent", "critical", "high",
     "An externally reachable function performs an external call before a state write without an obvious reentrancy guard.",
     "Use checks-effects-interactions and a proven reentrancy guard."),
    ("SG-022", "Low-level call result ignored", "high", "high",
     "A low-level call result is ignored, so failure may be silently accepted.",
     "Capture (bool success, bytes memory data), require success, and handle returndata."),
    ("SG-023", "Signature replay or missing nonce", "high", "medium",
     "Signature validation has no obvious nonce or chain/domain separation.",
     "Use EIP-712 typed data, a nonce, and the expected chain/domain separator."),
    ("SG-024", "EIP-712 domain separation missing", "medium", "medium",
     "Signature verification is present without an obvious domain separator.",
     "Use EIP-712 typed hashes with a chainId, contract address, and verifying contract."),
    ("SG-025", "Oracle price used without freshness check", "high", "medium",
     "A third-party oracle result is consumed without an obvious timestamp freshness check.",
     "Validate positive answers, heartbeat/freshness, sequencer status, and oracle configuration."),
    ("SG-026", "Unsafe token transfer assumption", "medium", "medium",
     "A raw ERC20 transfer/transferFrom result is ignored.",
     "Use SafeERC20 for non-standard-compliant token integrations."),
    ("SG-027", "Upgrade storage layout collision risk", "high", "medium",
     "Upgrade-compatible storage declarations or base inheritance may be reordered.",
     "Use namespaced/ERC-7201 storage and preserve existing storage layout."),
    ("SG-028", "Missing zero-address input validation", "medium", "high",
     "An externally supplied address is assigned or used without an obvious zero-address guard.",
     "Validate address inputs against address(0) before use."),
    ("SG-029", "Malleable signature recovery", "high", "medium",
     "ecrecover usage lacks an obvious high-S or v-value malleability check.",
     "Validate v in {27,28} and reject high-S signatures, or use a vetted signature library."),
    ("SG-030", "DoS through unbounded external iteration", "high", "high",
     "A loop iterates over caller-controlled collection length and performs external work.",
     "Use bounded pagination, pull patterns, or explicit per-call limits."),
    ("SG-031", "Cross-function reentrancy", "critical", "high",
     "An external call is followed by a call into another function that writes state.",
     "Apply checks-effects-interactions and a reentrancy guard across the full call graph."),
    ("SG-032", "Role administration without two-step handoff", "high", "medium",
     "A privileged role is assigned directly and may become permanently inaccessible.",
     "Use two-step role transfer with an explicit acceptance step."),
    ("SG-033", "Unprotected receive/fallback Ether path", "high", "medium",
     "A payable receive or fallback path accepts Ether without an obvious accounting or access check.",
     "Define intentional Ether acceptance behavior and update accounting safely."),
    ("SG-034", "Balance-based accounting after external call", "high", "high",
     "Contract balance is used for accounting after an external call.",
     "Track internal liabilities explicitly and use pull-payment accounting."),
    ("SG-035", "Fee-on-transfer token assumption", "medium", "medium",
     "Token balance changes are assumed to equal the requested transfer amount.",
     "Measure balances before and after transfers or use a vetted token adapter."),
    ("SG-036", "Permit execution without replay protection", "high", "medium",
     "Permit or permit-style signature execution has no obvious nonce/deadline context.",
     "Use a nonce, deadline, EIP-712 domain, and single-use permit tracking."),
    ("SG-037", "Assembly call success ignored", "high", "high",
     "An assembly call result is discarded or not explicitly checked.",
     "Capture and require the assembly call success value."),
    ("SG-038", "Delegatecall during construction", "critical", "high",
     "Delegatecall executes in construction context and may write to an unexpected implementation state.",
     "Avoid delegatecall in constructors and initialize explicitly."),
    ("SG-039", "Tx gas price used as logic", "medium", "high",
     "tx.gasprice is used as application logic and can be manipulated by transaction producers.",
     "Remove transaction-price assumptions or use a protocol-defined fee oracle."),
    ("SG-040", "Timestamp used for exact deadline", "medium", "medium",
     "Block timestamp is used for exact deadline or ordering decisions.",
     "Allow a tested timestamp tolerance or use block/commit-reveal semantics."),
    ("SG-041", "Value sent in loop", "critical", "high",
     "Ether is forwarded in a loop and can fail, reenter, or create denial-of-service behavior.",
     "Use pull payments and bounded, per-user claim paths."),
    ("SG-042", "ERC721 callback safety gap", "high", "medium",
     "Safe ERC721 mint/transfer is used without an obvious onERC721Received callback guard.",
     "Implement and test receiver callback handling and reentrancy protections."),
    ("SG-043", "ERC4626 balance-based asset accounting", "critical", "high",
     "Vault assets are inferred directly from raw token balance rather than accounting for liabilities.",
     "Use explicit share accounting and protect against donation and first-depositor inflation."),
    ("SG-044", "Swap lacks slippage or deadline", "high", "high",
     "A swap call has no obvious minimum-output or deadline guard.",
     "Require an explicit minimum amount and deadline based on user intent."),
    ("SG-045", "Hardcoded privileged address", "medium", "medium",
     "A privileged address is embedded directly in contract source.",
     "Use deployment configuration, governance, or immutable roles with a documented process."),
    ("SG-046", "Recipient identity assumption", "medium", "medium",
     "Ether or token transfers target a user-controlled address without recipient validation.",
     "Validate recipient intent and, where required, reject contract or zero-address recipients."),
    ("SG-047", "Ignored address.send result", "high", "high",
     "address.send is used as an Ether transfer without an obvious success check.",
     "Use a pull-payment pattern or capture and handle the returned success value."),
    ("SG-048", "Predictable CREATE2 salt", "medium", "medium",
     "CREATE2 uses caller-controlled or predictable salt material.",
     "Use unpredictable or domain-separated salt values and document collision behavior."),
    ("SG-049", "Unsafe assembly memory handling", "high", "medium",
     "Assembly memory is written without an obvious free-memory-pointer safeguard.",
     "Use Solidity memory APIs or carefully preserve and restore the free-memory pointer."),
    ("SG-050", "Payable function lacks value validation", "medium", "medium",
     "A payable entry point accepts value without an obvious minimum or exact-value check.",
     "Validate msg.value against expected protocol amounts and reject unexpected value."),
    ("SG-051", "Arbitrary external call target", "critical", "high",
     "A low-level call target is derived from caller-controlled or mutable address data.",
     "Allowlist targets or reject unexpected contracts and callers."),
    ("SG-052", "Dynamic abi.encodePacked collision", "high", "medium",
     "Dynamic values are concatenated without length separation.",
     "Use abi.encode or length-prefix dynamic values before hashing."),
    ("SG-053", "Cross-chain signature replay", "critical", "high",
     "A signature or permit workflow has no obvious chain/domain binding.",
     "Bind signatures to chainId, verifying contract, and an EIP-712 domain."),
    ("SG-054", "Flash-loan callback initiator unchecked", "critical", "high",
     "A flash-loan callback does not check the lender or initiator.",
     "Authenticate the lender and initiator and validate the expected loan state."),
    ("SG-055", "Token decimal assumption", "medium", "medium",
     "Protocol arithmetic assumes 18 decimals or fixed token precision.",
     "Query decimals and normalize token units with explicit overflow checks."),
    ("SG-056", "Function selector collision risk", "high", "medium",
     "Custom selector construction or fallback dispatch may collide.",
     "Use Solidity ABI-generated selectors and explicit allowlisted dispatch."),
    ("SG-057", "Public upgrade initializer", "critical", "high",
     "An upgrade initializer is externally callable without one-time or role protection.",
     "Use an initializer/reinitializer modifier and explicit role control."),
    ("SG-058", "Hardcoded storage slot", "high", "medium",
     "Upgradeable storage uses a hardcoded assembly slot.",
     "Use ERC-7201 namespaced storage or audited slot constants."),
    ("SG-059", "Public fallback delegatecall", "critical", "high",
     "Fallback or receive dispatch delegates to a mutable or caller-controlled target.",
     "Restrict fallback dispatch and validate implementation/selector behavior."),
    ("SG-060", "Selfdestruct in upgradeable logic", "critical", "high",
     "Upgradeable logic contains selfdestruct, which can destroy shared implementation state.",
     "Remove selfdestruct from upgradeable logic and migrate with governance controls."),
    ("SG-061", "ERC777 callback reentrancy", "critical", "high",
     "ERC777 token hooks can reenter before state updates are complete.",
     "Apply reentrancy guards and checks-effects-interactions around ERC777 transfers."),
    ("SG-062", "ERC1155 callback safety gap", "high", "medium",
     "Safe ERC1155 transfers may invoke receiver callbacks without an obvious guard.",
     "Implement receiver validation and reentrancy protections for callback execution."),
    ("SG-063", "L2 sequencer freshness missing", "high", "high",
     "L2 oracle data may be consumed without checking sequencer uptime or grace period.",
     "Check sequencer uptime, startedAt, and a suitable grace period before consuming prices."),
    ("SG-064", "Unbounded call gas", "high", "medium",
     "A low-level call forwards all available gas.",
     "Cap forwarded gas for untrusted targets or use pull-payment patterns."),
    ("SG-065", "Gas-dependent application logic", "medium", "medium",
     "gasleft or gas consumption is used for application behavior.",
     "Remove gas-dependent decisions or use explicitly bounded protocol semantics."),
    ("SG-066", "Unbounded calldata/data iteration", "high", "high",
     "Caller-controlled data is iterated without an explicit maximum.",
     "Enforce batch-size limits and paginate or reject oversized inputs."),
    ("SG-067", "Public mint entry point", "critical", "high",
     "A public or external mint function lacks an obvious role restriction.",
     "Restrict minting to a role, allowlist, or verified protocol flow."),
    ("SG-068", "Unchecked external returndata", "high", "medium",
     "External call returndata is copied or decoded without explicit size/return validation.",
     "Validate returndata size and decode/handle failure explicitly."),
    ("SG-069", "Credential-like secret in source", "critical", "high",
     "A private key, mnemonic, or secret-like assignment appears in Solidity source.",
     "Remove secrets from source and rotate any exposed credential."),
    ("SG-070", "Sensitive configuration in source", "medium", "medium",
     "A sensitive API URL, endpoint, or configuration value is embedded in contract source.",
     "Keep deployment configuration outside contracts or use documented, governed settings."),
    ("SG-071", "Unlimited token allowance", "medium", "medium",
     "An unbounded ERC20 allowance is granted to a protocol or spender.",
     "Use scoped allowances and revoke or replace them after use."),
    ("SG-072", "Exact block deadline", "medium", "medium",
     "Block number or timestamp is compared as an exact deadline.",
     "Use protocol-defined tolerances and validate the correct network clock."),
    ("SG-073", "Unsafe abi.decode", "high", "medium",
     "External returndata or calldata is decoded without explicit length validation.",
     "Validate ABI data length and handle decode failures explicitly."),
    ("SG-074", "Delegatecall inside loop", "critical", "high",
     "Delegatecall executes repeatedly with loop state and external control.",
     "Avoid delegatecall in loops and use bounded, allowlisted execution."),
    ("SG-075", "Ignored staticcall result", "high", "high",
     "A staticcall result is ignored or not validated.",
     "Capture success and returndata, then require success and validate length."),
    ("SG-076", "Public implementation setter", "critical", "high",
     "An implementation or proxy target setter is externally callable without obvious role control.",
     "Restrict upgrades to governance or multisig and validate target code."),
    ("SG-077", "Initializer ownership takeover", "critical", "high",
     "An initializer assigns privileged ownership directly from caller-controlled input.",
     "Use role-verified initialization and prevent repeated or front-run initialization."),
    ("SG-078", "Contract balance used as invariant", "high", "medium",
     "Raw contract balance is compared or used as protocol invariant.",
     "Use explicit liabilities and accounting state instead of raw balance."),
    ("SG-079", "Raw selector dispatch", "high", "medium",
     "Fallback dispatch uses raw function selectors without allowlisting.",
     "Allowlist selectors and validate calldata length and target behavior."),
    ("SG-080", "EIP-712 nonce absent", "high", "medium",
     "Typed-data signatures are used without an obvious nonce or replay cancellation.",
     "Use per-signer nonces, deadlines, domain separation, and replay invalidation."),
]


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _clean_source(source: str) -> str:
    result = list(source)
    index = 0
    state = "code"
    quote = ""
    while index < len(source):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                result[index] = result[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if char == "/" and next_char == "*":
                result[index] = result[index + 1] = " "
                index += 2
                state = "block_comment"
                continue
            if char in {'"', "'"}:
                quote = char
                result[index] = " "
                index += 1
                state = "string"
                continue
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                result[index] = " "
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                result[index] = result[index + 1] = " "
                index += 2
                state = "code"
                continue
            if char != "\n":
                result[index] = " "
        elif state == "string":
            if char == "\\":
                result[index] = " "
                if index + 1 < len(source):
                    result[index + 1] = " "
                    index += 2
                    continue
            elif char == quote:
                result[index] = " "
                state = "code"
            else:
                if char != "\n":
                    result[index] = " "
        index += 1
    return "".join(result)


def _excerpt(source: str, line_number: int) -> str:
    lines = source.splitlines()
    if 0 < line_number <= len(lines):
        return lines[line_number - 1].strip()[:180]
    return ""


def _function_ranges(text: str) -> list[tuple[int, int, str]]:
    ranges: list[tuple[int, int, str]] = []
    function_pattern = re.compile(
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)"
        r"(?:\s*(?:public|external|internal|private|view|pure|payable|virtual|override|"
        r"returns\s*\([^)]*\)|modifier\s*\([^)]*\)|[A-Za-z_$][\w$]*))*"
    )
    for match in function_pattern.finditer(text):
        opening = text.find("{", match.end())
        if opening == -1:
            continue
        depth = 0
        closing = opening
        for index in range(opening, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    closing = index + 1
                    break
        ranges.append((match.start(), closing, match.group(1)))
    return ranges


@dataclass(frozen=True)
class FunctionInfo:
    name: str
    parameters: str
    header: str
    body: str
    start: int
    end: int
    visibility: str
    modifiers: tuple[str, ...]


def _functions(text: str) -> list[FunctionInfo]:
    functions: list[FunctionInfo] = []
    pattern = re.compile(
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\((?P<parameters>[^)]*)\)"
        r"(?P<header>[^{;]*)\{",
        re.I,
    )
    for match in pattern.finditer(text):
        depth = 1
        end = match.end()
        while end < len(text) and depth:
            if text[end] == "{":
                depth += 1
            elif text[end] == "}":
                depth -= 1
            end += 1
        header = match.group("header")
        visibility = next(
            (value for value in ("external", "public", "internal", "private") if re.search(rf"\b{value}\b", header)),
            "internal",
        )
        modifiers = tuple(re.findall(r"\b(only[A-Za-z0-9_]*|nonReentrant|initializer|reinitializer|auth|authorized)\b", header))
        functions.append(FunctionInfo(
            match.group(1),
            match.group("parameters"),
            header,
            text[match.end():end - 1],
            match.start(),
            end,
            visibility,
            modifiers,
        ))
    return functions


def _has_guard(function: FunctionInfo) -> bool:
    return bool(function.modifiers) and any(
        re.search(r"(nonReentrant|reentrancyGuard|lock|mutex)", modifier, re.I)
        for modifier in function.modifiers
    )


def _state_write_matches(text: str) -> list[re.Match[str]]:
    return list(re.finditer(
        r"\b[A-Za-z_$][\w$]*(?:\s*\[[^\]]+\])?\s*(?:\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|/=)",
        text,
    ))


def _external_call_matches(text: str) -> list[re.Match[str]]:
    return list(re.finditer(
        r"(?:\.[A-Za-z_$][\w$]*\s*)?(?:call|delegatecall|send|transfer)"
        r"\s*(?:\{[^{}]*\})?\s*\(",
        text,
    ))
def analyze_source(source: str, display_path: str) -> list[Finding]:
    findings: list[Finding] = []
    clean = _clean_source(source)
    source_lines = source.splitlines()

    def add(rule_id: str, offset: int) -> None:
        rule = next(r for r in RULES if r[0] == rule_id)
        line_number = _line(clean, offset)
        findings.append(Finding(
            rule[0], rule[1], rule[2], rule[3], display_path, line_number,
            _excerpt(source_lines and "\n".join(source_lines) or "", line_number),
            rule[4], rule[5],
        ))

    for match in re.finditer(r"\b(call|delegatecall|staticcall)\s*(?:\{[^{}]*\})?\s*\(", clean):
        context = clean[max(0, match.start() - 180):match.end() + 180]
        if not re.search(r"\b(bool\s+\w+\s*=\s*)?(address\([^)]*\)\.|[A-Za-z_]\w*\.)?(call|delegatecall|staticcall)\s*(?:\{[^{}]*\})?\s*\(", context):
            continue
        after = clean[match.end():match.end() + 140]
        if not re.search(r"(require|if)\s*\(|=\s*(true|false)|\.require", after):
            add("SG-003", match.start())

    for match in re.finditer(r"\btx\.origin\b", clean):
        add("SG-002", match.start())

    for match in re.finditer(r"\bdelegatecall\s*\(", clean):
        before = clean[max(0, match.start() - 160):match.start()]
        if re.search(r"\b(target|implementation|to|addr|address)\b", before, re.I):
            add("SG-004", match.start())

    for match in re.finditer(r"\b(selfdestruct|suicide)\s*\(", clean):
        add("SG-005", match.start())

    for match in re.finditer(r"\b(block\.timestamp|now|blockhash\s*\(|block\.difficulty|block\.prevrandao)\b", clean):
        add("SG-006", match.start())

    for match in re.finditer(r"\.(approve|safeApprove)\s*\([^)]*,\s*[^)]*\)", clean):
        add("SG-007", match.start())

    for match in re.finditer(r"\b(address\s+\w+\s*=\s*\w+|address\s+(?:public|private|internal)\s+\w+\s*=\s*\w+)", clean):
        add("SG-008", match.start())

    for match in re.finditer(r"\bpragma\s+solidity\s+\^", clean):
        add("SG-009", match.start())

    function_infos = _functions(clean)
    for function in function_infos:
        calls = _external_call_matches(function.body)
        writes = _state_write_matches(function.body)
        externally_reachable = function.visibility in {"external", "public"}
        guarded = _has_guard(function)

        for call in calls:
            later_writes = [write for write in writes if write.start() > call.end()]
            if later_writes and externally_reachable and not guarded:
                add("SG-021", function.start + call.start())
                break

        for call in calls:
            call_text = call.group(0)
            if not re.search(r"\b(call|delegatecall)\b", call_text):
                continue
            tail = function.body[call.end():call.end() + 180]
            if not re.search(r"(bool\s+success|success\s*=|require\s*\(\s*success|if\s*\(\s*!?\s*success)", tail):
                add("SG-022", function.start + call.start())
                break

        loop = re.search(r"\bfor\s*\([^)]*\b(\w+)\b\s*<\s*([A-Za-z_$][\w$]*)\.length", function.body)
        if loop:
            loop_end = function.body.find("{", loop.end())
            loop_body = function.body[loop_end:loop_end + 800]
            if _external_call_matches(loop_body):
                add("SG-030", function.start + loop.start())

        if externally_reachable and re.search(r"\b(address)\b", function.header):
            parameter_names = re.findall(r"\baddress(?:\s+(?:payable|memory|calldata))?\s+([A-Za-z_$][\w$]*)", function.header)
            for parameter in parameter_names:
                if not re.search(rf"\b{re.escape(parameter)}\s*(?:==|!=)\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*(?:==|!=)\s*{re.escape(parameter)}", function.body):
                    add("SG-028", function.start)
                    break

        signature_validation = re.search(r"\b(ecrecover|ECDSA\.recover|SignatureChecker\.isValidSignatureNow)\s*\(", function.body)
        if signature_validation:
            if not re.search(r"\bnonce\b|deadline|chainId|domainSeparator|DOMAIN_SEPARATOR", function.body, re.I):
                add("SG-023", function.start + signature_validation.start())
            if not re.search(r"\b(chainId|domainSeparator|DOMAIN_SEPARATOR|nameHash|versionHash)\b", function.body):
                add("SG-024", function.start + signature_validation.start())

        oracle_call = re.search(r"(latestRoundData|latestAnswer|latestTimestamp)\s*\(", function.body)
        if oracle_call and not re.search(r"\b(updatedAt|answeredInRound|heartbeat|timeout|timestamp|fresh)\b", function.body, re.I):
            add("SG-025", function.start + oracle_call.start())

        raw_erc20 = re.search(r"\.(transfer|transferFrom)\s*\(", function.body)
        if raw_erc20 and not re.search(r"\bSafeERC20\b|safeTransfer|safeTransferFrom", function.body):
            add("SG-026", function.start + raw_erc20.start())

        if re.search(r"\becrecover\s*\(", function.body) and not re.search(r"\b(v\s*(?:==|>=|<=)\s*(27|28)|s\s*<=|S_MAX|high-S)\b", function.body, re.I):
            add("SG-029", function.start)

    for match in re.finditer(r"\bcontract\s+[A-Za-z_$][\w$]*\s+(?:is\s+[^{]+)", clean):
        contract_header = match.group(0)
        if re.search(r"\b(upgradeable|UUPS|Proxy|TransparentUpgradeableProxy)\b", contract_header, re.I):
            if not re.search(r"\b(__gap|erc7201|namespaced)\b", clean, re.I):
                add("SG-027", match.start())

    for match in re.finditer(r"\.(call|delegatecall|send|transfer)\s*(?:\{[^{}]*\})?\s*\(", clean):
        context = clean[max(0, match.start() - 500):match.end() + 500]
        if re.search(r"\bfor\s*\(|\bwhile\s*\(", context):
            add("SG-010", match.start())

    for match in re.finditer(r"\bfor\s*\([^)]*\)|\bwhile\s*\([^)]*\)", clean):
        loop_body = clean[match.end():match.end() + 600]
        if re.search(r"\b(address\([^)]*\)|msg\.sender|payable\([^)]*\))?\s*\.\s*(call|delegatecall|send|transfer)\s*(?:\{[^{}]*\})?\s*\(", loop_body):
            add("SG-010", match.start())

    for match in re.finditer(r"\bfor\s*\(|\bwhile\s*\(", clean):
        body = clean[match.end():match.end() + 500]
        if not re.search(r"\b(length|size|count|limit|max)\b", match.group(0), re.I):
            add("SG-013", match.start())

    for match in re.finditer(r"\bfunction\s+[A-Za-z_$][\w$]*\s*\([^)]*\)\s+(?![^{]*\b(public|external|internal|private)\b)[^{]+", clean):
        add("SG-014", match.start())

    for match in re.finditer(r"\bassembly\b", clean):
        following = clean[match.end():match.end() + 500]
        if re.search(r"\b(call|delegatecall)\s*\(", following):
            add("SG-015", match.start())

    for match in re.finditer(r"\bunchecked\s*\{", clean):
        add("SG-016", match.start())

    for match in re.finditer(r"\b(initialize|init|upgrade)\s*\([^)]*\)", clean, re.I):
        function_start = clean.rfind("function", 0, match.start())
        function_end = clean.find("{", match.start())
        header = clean[function_start: function_end] if function_start != -1 and function_end != -1 else ""
        if not re.search(r"\b(initializer|onlyOwner|onlyRole|reinitializer)\s*\(", header, re.I):
            add("SG-017", match.start())

    for match in re.finditer(
        r"\baddress\s+(?:(public|private|internal)\s+)?(implementation|_implementation)\b(?!\s+immutable)",
        clean,
    ):
        declaration = clean[match.start():match.end() + 40]
        if "immutable" not in declaration:
            add("SG-018", match.start())

    for match in re.finditer(r"\b(upgradeTo|upgradeToAndCall|_setImplementation)\s*\(", clean):
        add("SG-018", match.start())

    for match in re.finditer(r"\bdelegatecall\s*\(\s*", clean):
        tail = clean[match.end():match.end() + 100]
        target = re.match(r"([A-Za-z_$][\w$]*)", tail)
        if target and re.search(rf"\b(address|I[A-Za-z0-9_]*)\s+(?:public|private|internal|external)?\s*{re.escape(target.group(1))}\b", clean):
            add("SG-019", match.start())

    sensitive = re.compile(
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s+"
        r"(?:external|public)\b[^{}]*"
        r"\{",
        re.I,
    )
    for match in sensitive.finditer(clean):
        name = match.group(1)
        if re.search(r"(set|update|change|upgrade|pause|unpause|mint|burn|withdraw)", name, re.I):
            header = clean[max(0, match.start() - 120):match.end()]
            if not re.search(r"\b(onlyOwner|onlyRole|requiresAuth|accessControl|auth)\b", header, re.I):
                add("SG-020", match.start())

    for start, end, name in _function_ranges(clean):
        body = clean[start:end]
        call_matches = list(re.finditer(
            r"\.(call|delegatecall|send|transfer)\s*(?:\{[^{}]*\})?\s*\(",
            body,
        ))
        state_writes = list(re.finditer(
            r"\b([A-Za-z_$][\w$]*(?:\s*\[[^\]]+\])?)\s*(?:\[|\.)?[^\n;]*\s*(?:=|\+=|-=|\*=|/=)\s*",
            body,
        ))
        for call in call_matches:
            following = body[call.end():]
            if re.search(r"\b[A-Za-z_$][\w$]*\s*(?:\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|/=)", following):
                add("SG-012", start + call.start())
                if re.search(r"\b(balance|balances|withdrawn|claimed|credit|debt)\b", following, re.I):
                    add("SG-001", start + call.start())
            if re.search(r"\b(transfer|withdraw|withdrawEther|claim)\b", name, re.I):
                if not re.search(r"\b(onlyOwner|onlyRole|authorized|require\s*\(\s*msg\.sender)", body, re.I):
                    add("SG-011", start + call.start())

        if call_matches and state_writes:
            for call in call_matches:
                state_after = next((w for w in state_writes if w.start() > call.end()), None)
                if state_after:
                    add("SG-012", start + call.start())
                    break

    function_names = {function.name for function in function_infos}
    function_by_name = {function.name: function for function in function_infos}
    for function in function_infos:
        calls = _external_call_matches(function.body)
        for call in calls:
            later = function.body[call.end():]
            if not later:
                continue
            target_calls = re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", later)
            for target_call in target_calls:
                target = function_by_name.get(target_call.group(1))
                if not target or target.name in {function.name, "require", "assert", "revert"}:
                    continue
                if _state_write_matches(target.body) and not _has_guard(function) and not _has_guard(target):
                    add("SG-031", function.start + call.start())
                    break

        role_change = re.search(r"\b(grantRole|revokeRole|setRole|transferOwnership|changeAdmin)\s*\(", function.body)
        if role_change and not re.search(r"\b(pending|accept|nominate|claim)\w*\b", function.body, re.I):
            add("SG-032", function.start + role_change.start())

        for call in calls:
            balance_check = re.search(r"\b(address\s*\(\s*this\s*\)\.balance|balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))", function.body[call.end():])
            if balance_check:
                add("SG-034", function.start + call.start())
                break

        raw_erc20 = re.search(r"\.(transfer|transferFrom)\s*\(", function.body)
        if raw_erc20 and re.search(r"\b(IERC20|token)\b", function.header + function.body) and not re.search(r"\bbalanceOf\s*\(", function.body):
            add("SG-035", function.start + raw_erc20.start())

        permit = re.search(r"\bpermit\s*\(", function.body)
        if permit and not re.search(r"\b(nonce|deadline|domainSeparator|DOMAIN_SEPARATOR)\b", function.body):
            add("SG-036", function.start + permit.start())

        assembly_call = re.search(r"\bassembly\b", function.body)
        if assembly_call:
            assembly = function.body[assembly_call.start():assembly_call.start() + 800]
            if re.search(r"\b(call|delegatecall)\s*\(", assembly) and not re.search(r"\b(let\s+\w+\s*:=\s*(call|delegatecall)|success\s*:=)", assembly):
                add("SG-037", function.start + assembly_call.start())

        if re.search(r"\bconstructor\b", function.header) and re.search(r"\bdelegatecall\s*\(", function.body):
            add("SG-038", function.start)

        if re.search(r"\btx\.gasprice\b", function.body):
            add("SG-039", function.start)

        timestamp_deadline = re.search(r"\b(block\.timestamp|now)\b[^;]{0,80}\b(deadline|expiry|expires|until)\b", function.body, re.I)
        if timestamp_deadline:
            add("SG-040", function.start + timestamp_deadline.start())

        loop = re.search(r"\b(for|while)\s*\(", function.body)
        if loop:
            loop_body = function.body[loop.end():loop.end() + 800]
            if re.search(r"\bmsg\.value\b", loop_body) or re.search(r"\.(call|transfer|send)\s*\{[^{}]*value\s*:", loop_body):
                add("SG-041", function.start + loop.start())

        safe_erc721 = re.search(r"\b(safeMint|safeTransferFrom|_safeMint)\s*\(", function.body)
        if safe_erc721 and not re.search(r"\bonERC721Received\s*\(", clean):
            add("SG-042", function.start + safe_erc721.start())

        if re.search(r"\b(totalAssets|convertToAssets|previewRedeem)\b", function.name + function.header + function.body) and re.search(r"\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", function.body):
            add("SG-043", function.start)

        swap = re.search(r"\b(swap|exactInput|exactOutput|swapExact)\w*\s*\(", function.body)
        if swap and not re.search(r"\b(amountOutMin|minAmountOut|deadline|slippage)\b", function.body, re.I):
            add("SG-044", function.start + swap.start())

        privileged_hardcode = re.search(r"\b(owner|admin|treasury|router|oracle)\b[^;]{0,80}\b0x[a-fA-F0-9]{40}\b", function.header + function.body)
        if privileged_hardcode:
            add("SG-045", function.start + privileged_hardcode.start())

        recipient = re.search(r"\b(address(?:\s+payable)?\s+\w+|address\s+\w+)\b", function.header)
        if recipient and re.search(r"\b(call|send|transfer)\s*\(", function.body):
            recipient_name = re.search(r"\baddress(?:\s+payable)?\s+([A-Za-z_$][\w$]*)", function.header)
            if recipient_name and not re.search(rf"\b{re.escape(recipient_name.group(1))}\s*(?:==|!=)\s*address\s*\(\s*0\s*\)", function.body):
                add("SG-046", function.start)

        send_call = re.search(r"\.send\s*\(", function.body)
        if send_call:
            tail = function.body[send_call.end():send_call.end() + 120]
            if not re.search(r"\b(require|assert)\s*\(|=\s*(bool|success)", tail):
                add("SG-047", function.start + send_call.start())

        create2 = re.search(r"\bcreate2\s*\(", function.body)
        if create2:
            context = function.body[create2.start():create2.start() + 240]
            if re.search(r"\b(msg\.sender|tx\.origin|block\.timestamp|now)\b", context) and not re.search(r"\bkeccak256\s*\(", context):
                add("SG-048", function.start + create2.start())

        assembly = re.search(r"\bassembly\b", function.body)
        if assembly:
            assembly_body = function.body[assembly.start():assembly.start() + 800]
            if re.search(r"\bmstore\s*\(|mstore8\s*\(", assembly_body) and not re.search(r"\b(msize|freeMemoryPointer|memorySafe)\b", assembly_body):
                add("SG-049", function.start + assembly.start())

        if "payable" in function.header and not re.search(r"\bmsg\.value\s*(?:==|>=|<=|>|<)", function.body):
            add("SG-050", function.start)

        if re.search(r"\b(tokensReceived|tokenReceived)\b", function.name) and not _has_guard(function):
            add("SG-061", function.start)

        if re.search(r"\b(safeBatchTransferFrom|safeTransferFrom|_safeBatchTransfer)\s*\(", function.body) and not re.search(r"\bonERC1155Received\b", clean):
            add("SG-062", function.start)

        if re.search(r"\b(latestRoundData|latestAnswer)\s*\(", function.body) and re.search(r"\b(L2|sequencer|Arbitrum|Optimism)\b", function.header + function.body, re.I):
            if not re.search(r"\b(sequencer|uptime|startedAt|gracePeriod)\b", function.body, re.I):
                add("SG-063", function.start)

        call_with_options = re.search(r"\.(call|delegatecall)\s*\{([^{}]*)\}", function.body)
        if call_with_options and not re.search(r"\bgas\s*:", call_with_options.group(2), re.I):
            add("SG-064", function.start + call_with_options.start())

        if re.search(r"\bgasleft\s*\(", function.body):
            add("SG-065", function.start)

        if re.search(r"\b(for|while)\s*\(", function.body):
            loop_header = re.search(r"\b(for|while)\s*\([^)]*\)", function.body)
            if loop_header and re.search(r"\b(calldata|memory)\s+[A-Za-z_$][\w$]*\s*\[\]", function.parameters):
                add("SG-066", function.start + loop_header.start())

        if re.search(r"\b(mint|mintTo)\w*\b", function.name) and function.visibility in {"external", "public"}:
            if not re.search(r"\b(onlyOwner|onlyRole|authorized|auth|minter)\b", function.header, re.I):
                add("SG-067", function.start)

        if re.search(r"\b(returndatacopy|returndatasize)\s*\(", function.body) and not re.search(r"\b(require|assert)\s*\([^)]*(returndata|size)", function.body, re.I):
            add("SG-068", function.start)

    secret = re.search(
        r"\b(private[_ -]?key|mnemonic|seed[_ -]?phrase|api[_ -]?key|secret[_ -]?key)\s*[:=]\s*[\"'][^\"']+[\"']",
        source,
        re.I,
    )
    if secret:
        add("SG-069", secret.start())

    sensitive_endpoint = re.search(
        r"\b(apiUrl|endpoint|rpcUrl|serviceUrl)\s*[:=]\s*[\"']https?://[^\"']+[\"']",
        clean,
        re.I,
    )
    if sensitive_endpoint:
        add("SG-070", sensitive_endpoint.start())

    for function in function_infos:
        unlimited_allowance = re.search(r"\.(approve|safeApprove)\s*\([^;]{0,120}\b(type\s*\(\s*uint(?:256)?\s*\)\.max|maxUint256)\b", function.body)
        if unlimited_allowance:
            add("SG-071", function.start + unlimited_allowance.start())

        exact_deadline = re.search(r"\b(block\.number|block\.timestamp|now)\b\s*(==|!=)\s*[A-Za-z_$][\w$]*", function.body)
        if exact_deadline:
            add("SG-072", function.start + exact_deadline.start())

        decode = re.search(r"\babi\.decode\s*\(", function.body)
        if decode:
            tail = function.body[decode.start():decode.start() + 160]
            if not re.search(r"\b(length|offset|returndata|calldata)\b", tail, re.I):
                add("SG-073", function.start + decode.start())

        loop = re.search(r"\b(for|while)\s*\(", function.body)
        if loop:
            loop_body = function.body[loop.end():loop.end() + 800]
            if re.search(r"\bdelegatecall\s*\(", loop_body):
                add("SG-074", function.start + loop.start())

        static_call = re.search(r"\bstaticcall\s*\(", function.body)
        if static_call:
            tail = function.body[static_call.end():static_call.end() + 160]
            if not re.search(r"\b(bool\s+success|require\s*\(\s*success|if\s*\(\s*!?\s*success)", tail):
                add("SG-075", function.start + static_call.start())

        implementation_setter = re.search(r"\b(setImplementation|upgradeTo|upgradeToAndCall|updateImplementation)\b", function.name)
        if implementation_setter and function.visibility in {"external", "public"}:
            if not re.search(r"\b(onlyOwner|onlyRole|governance|timelock|authorized)\b", function.header, re.I):
                add("SG-076", function.start + implementation_setter.start())

        initialize = re.search(r"\binitialize\w*\b", function.name)
        if initialize and re.search(r"\b(owner|admin)\s*=\s*(msg\.sender|[A-Za-z_$][\w$]*)", function.body):
            if not re.search(r"\b(initializer|reinitializer|onlyOwner|onlyRole)\b", function.header, re.I):
                add("SG-077", function.start)

        if re.search(r"\baddress\s*\(\s*this\s*\)\.balance\b", function.body) and re.search(r"\b(==|!=)\b", function.body):
            add("SG-078", function.start)

        if re.search(r"\bfallback\b", function.name) or re.search(r"\breceive\b", function.name):
            if re.search(r"\b(msg\.data\s*\[\s*[0-4]\s*\]|bytes4\s*\(\s*msg\.data|selector)\b", function.body):
                add("SG-079", function.start)

        if re.search(r"\b(?:_?hashTypedDataV4|typedDataHash|DOMAIN_SEPARATOR)\b|TypedDataV4", function.name + function.body) and not re.search(r"\bnonce\b", function.body, re.I):
            add("SG-080", function.start)

    for match in re.finditer(r"\b(receive|fallback)\s*\([^)]*\)\s*external\s+payable", clean):
        body_start = clean.find("{", match.end())
        body = clean[body_start:body_start + 300]
        if not re.search(r"\b(require|assert|msg\.sender|balanceOf)\b", body):
            add("SG-033", match.start())

    for function in function_infos:
        calls = _external_call_matches(function.body)
        for call in calls:
            prefix = function.body[max(0, call.start() - 80):call.start()]
            target = re.search(r"\b(address\s*\(\s*)?([A-Za-z_$][\w$]*)\s*\)?\s*\.\s*(call|delegatecall)", prefix)
            if target:
                target_name = target.group(2)
                if re.search(rf"\b(address(?:\s+payable)?|contract)\s+{re.escape(target_name)}\b", function.header) or target_name in {"target", "implementation", "to", "recipient"}:
                    add("SG-051", function.start + call.start())

        packed = re.findall(r"\babi\.encodePacked\s*\(([^)]*)\)", function.body)
        for arguments in packed:
            dynamic_types = re.findall(
                r"\b(address|string|bytes|uint\d*\[\]|address\[\]|bytes\d*\[\])\b",
                function.parameters + arguments,
            )
            if len(dynamic_types) >= 2:
                add("SG-052", function.start)

        signature = re.search(r"\b(ecrecover|ECDSA\.recover|SignatureChecker\.isValidSignatureNow)\s*\(", function.body)
        if signature and not re.search(r"\b(chainId|chainid|block\.chainid|DOMAIN_SEPARATOR)\b", function.body):
            add("SG-053", function.start + signature.start())

        flash_callback = re.search(r"\b(onFlashLoan|executeOperation|receiveFlashLoan)\b", function.name)
        if flash_callback and not re.search(r"\b(lender|initiator|pool|caller)\b", function.header + function.body, re.I):
            add("SG-054", function.start + flash_callback.start())

        if re.search(r"\b(transfer|swap|deposit|withdraw|mint|burn)\b", function.name, re.I) and re.search(r"\b(10\s*\*\*\s*18|1e18|18\s+decimals)\b", function.body):
            add("SG-055", function.start)

        selector = re.search(r"\bbytes4\s*\(\s*keccak256\s*\(|\bselector\s*\(", function.body)
        if selector:
            add("SG-056", function.start + selector.start())

        if re.search(r"\binitialize\w*\b", function.name) and function.visibility in {"external", "public"}:
            if not re.search(r"\b(initializer|reinitializer|onlyOwner|onlyRole)\b", function.header, re.I):
                add("SG-057", function.start)

        if re.search(r"\b(sstore|sload)\s*\(", function.body) and re.search(r"\b0x[a-fA-F0-9]{1,64}\b", function.body):
            add("SG-058", function.start)

        if re.search(r"\b(fallback|receive)\b", function.name):
            if re.search(r"\bdelegatecall\s*\(", function.body):
                add("SG-059", function.start)

    if re.search(r"\b(upgradeable|UUPS|Proxy)\b", clean, re.I) and re.search(r"\b(selfdestruct|suicide)\s*\(", clean):
        add("SG-060", clean.find("selfdestruct"))

    unique: dict[tuple[str, str, int, str], Finding] = {}
    for finding in findings:
        unique[(finding.rule_id, finding.file, finding.line, finding.excerpt)] = finding
    return sorted(unique.values(), key=lambda item: (item.file, item.line, item.rule_id))


def analyze_paths(paths: Iterable[Path], exclude: Iterable[str] = ()) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    excluded = tuple(exclude)
    seen: set[Path] = set()

    for path in paths:
        if path.is_symlink():
            errors.append(f"{path}: symbolic-link scan roots are not allowed")
            continue
        candidates = [path]
        if path.is_dir():
            candidates = sorted(path.rglob("*.sol"))
        root = path.resolve() if path.is_dir() else path.parent.resolve()
        for candidate in candidates:
            try:
                if candidate.is_symlink():
                    errors.append(f"{candidate}: symbolic-link files are not allowed")
                    continue
                resolved = candidate.resolve()
                try:
                    resolved.relative_to(root)
                except ValueError:
                    errors.append(f"{candidate}: resolved outside the scan root")
                    continue
                if resolved in seen:
                    continue
                seen.add(resolved)
                if any(part in excluded or pattern in str(candidate) for part in candidate.parts for pattern in excluded):
                    continue
                source = candidate.read_text(encoding="utf-8")
                findings.extend(analyze_source(source, str(candidate)))
            except (OSError, UnicodeError) as exc:
                errors.append(f"{candidate}: {exc}")
    return findings, errors


def finding_to_dict(finding: Finding) -> dict:
    return asdict(finding)
