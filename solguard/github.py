"""Safe public GitHub repository acquisition for scans."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse


def validate_github_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        raise ValueError("Repository URL must use https://github.com/owner/repository")
    if parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment:
        raise ValueError("Repository URL must not contain credentials, a port, query, or fragment")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 2:
        raise ValueError("Repository URL must identify exactly one owner and repository")
    if any(part in {".", ".."} or not part for part in parts):
        raise ValueError("Repository URL contains an invalid path")
    repository = parts[1]
    if repository.endswith(".git"):
        repository = repository[:-4]
    if not repository:
        raise ValueError("Repository name cannot be empty")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", parts[0]):
        raise ValueError("Repository owner contains invalid characters")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", repository):
        raise ValueError("Repository name contains invalid characters")
    return f"https://github.com/{parts[0]}/{repository}.git"


def clone_github_repository(url: str, destination: Path) -> Path:
    normalized = validate_github_url(url)
    repository = destination / "repository"
    environment = os.environ.copy()
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    command = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.autocrlf=false",
        "clone",
        "--depth", "1",
        "--single-branch",
        "--no-tags",
        normalized,
        str(repository),
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            env=environment,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Git is required for scan-github; install Git and retry") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Git clone timed out after 120 seconds") from exc
    if result.returncode != 0:
        detail = result.stderr.strip().splitlines()
        message = detail[-1] if detail else "unknown Git error"
        raise RuntimeError(f"Could not clone repository: {message}")
    return repository
