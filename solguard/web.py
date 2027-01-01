"""Local browser UI and memory-aware terminal for SolGuard."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import json
from pathlib import Path
import secrets
import shlex
import sqlite3
from urllib.parse import urlparse

from .cli import main as cli_main
from .config import get_api_key, set_api_key
from .analyzer import analyze_source
from .report import POTENTIAL_GAPS


def solguard_dir() -> Path:
    path = Path.home() / ".solguard"
    path.mkdir(parents=True, exist_ok=True)
    return path


def memory_db() -> Path:
    return solguard_dir() / "memory.db"


def initialize_database() -> None:
    with sqlite3.connect(memory_db()) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS memories (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS skills (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, content TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
        )


def add_memory(kind: str, content: str) -> int:
    initialize_database()
    with sqlite3.connect(memory_db()) as connection:
        cursor = connection.execute(
            "INSERT INTO memories(kind, content) VALUES (?, ?)",
            (kind, content[:10000]),
        )
        return int(cursor.lastrowid)


def list_memories(limit: int = 50) -> list[dict]:
    initialize_database()
    with sqlite3.connect(memory_db()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, kind, content, created_at FROM memories ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        ).fetchall()
        return [dict(row) for row in rows]


def add_skill(name: str, content: str) -> int:
    initialize_database()
    with sqlite3.connect(memory_db()) as connection:
        cursor = connection.execute(
            "INSERT INTO skills(name, content) VALUES (?, ?) "
            "ON CONFLICT(name) DO UPDATE SET content=excluded.content",
            (name[:100], content[:20000]),
        )
        return int(cursor.lastrowid)


def add_report(name: str, kind: str, payload: object) -> int:
    initialize_database()
    with sqlite3.connect(memory_db()) as connection:
        cursor = connection.execute(
            "INSERT INTO reports(name, kind, payload) VALUES (?, ?, ?)",
            (name[:200], kind[:50], json.dumps(payload, ensure_ascii=False)),
        )
        return int(cursor.lastrowid)


def list_reports(limit: int = 20) -> list[dict]:
    initialize_database()
    with sqlite3.connect(memory_db()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name, kind, payload, created_at FROM reports ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()
        return [dict(row) for row in rows]


def list_skills() -> list[dict]:
    initialize_database()
    built_in = [
        {"name": "reentrancy-review", "content": "Trace external calls, state writes, callbacks, and reentrancy guards."},
        {"name": "access-control-review", "content": "Review privileged roles, initialization, upgrade, pause, mint, and withdrawal paths."},
        {"name": "economic-review", "content": "Review oracle freshness, token assumptions, rounding, fees, slippage, and attacker incentives."},
        {"name": "upgrade-review", "content": "Check storage layout, initializers, delegatecall targets, and implementation restrictions."},
    ]
    with sqlite3.connect(memory_db()) as connection:
        connection.row_factory = sqlite3.Row
        custom = [dict(row) for row in connection.execute(
            "SELECT id, name, content, created_at FROM skills ORDER BY name"
        ).fetchall()]
    return built_in + custom


def recap() -> dict:
    memories = list_memories(20)
    counts: dict[str, int] = {}
    for item in memories:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    latest = memories[:5]
    return {
        "memoryCount": sum(counts.values()),
        "kindCounts": counts,
        "latest": latest,
        "summary": "Recent activity includes " + ", ".join(
            f"{kind} ({count})" for kind, count in counts.items()
        ) if counts else "No SolGuard activity has been saved yet.",
    }


def run_command(command: str) -> tuple[int, str]:
    try:
        arguments = shlex.split(command)
    except ValueError as exc:
        return 2, f"Command error: {exc}"
    if not arguments:
        return 0, ""
    allowed = {"help", "scan", "scan-github", "rules", "config", "web"}
    if arguments[0] not in allowed:
        return 2, "Unsupported command. Allowed: help, scan, scan-github, rules, config."
    if arguments[0] == "web":
        return 2, "The web server cannot start itself from a web-terminal command."
    if arguments[0] in {"scan", "scan-github"} and any(
        argument in {"-o", "--output"} for argument in arguments[1:]
    ):
        return 2, "Web scans cannot write arbitrary report paths. Use terminal mode for --output."
    if arguments[0] == "config" and len(arguments) > 1 and arguments[1] == "set-api-key":
        return 2, "Use the API-key form in the web interface."
    output = StringIO()
    error = StringIO()
    try:
        with redirect_stdout(output), redirect_stderr(error):
            code = cli_main(arguments)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 2
    except Exception as exc:
        code = 1
        error.write(f"Command failed: {exc}")
    text = output.getvalue() + error.getvalue()
    add_memory("command", command)
    return code, text


class SolGuardHandler(BaseHTTPRequestHandler):
    server_version = "SolGuard/1.0"
    session_token = ""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _json(self, status: int, payload: object) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(encoded)

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        port = self.server.server_address[1]
        return origin in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    def _authorized(self) -> bool:
        if not self._host_allowed() or not self._origin_allowed():
            return False
        authorization = self.headers.get("Authorization", "")
        expected = f"Bearer {type(self).session_token}"
        return bool(type(self).session_token) and secrets.compare_digest(authorization, expected)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            raise ValueError("Request body is too large")
        raw = self.rfile.read(length)
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            if not self._host_allowed():
                self._json(403, {"error": "Invalid Host header"})
                return
            html = (Path(__file__).parent / "web_static" / "index.html").read_text(encoding="utf-8")
            html = html.replace("{{SESSION_TOKEN}}", type(self).session_token)
            encoded = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(encoded)
            return
        if path == "/api/health":
            self._json(200, {"status": "ok", "apiKeyConfigured": get_api_key("openai") is not None})
            return
        if path == "/api/memory":
            self._json(200, {"memories": list_memories()})
            return
        if path == "/api/recap":
            self._json(200, recap())
            return
        if path == "/api/skills":
            self._json(200, {"skills": list_skills()})
            return
        if path == "/api/reports":
            self._json(200, {"reports": list_reports()})
            return
        self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            if not self._authorized():
                self._json(403, {"error": "Authentication or request origin rejected"})
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "Content-Type must be application/json"})
                return
            body = self._body()
            if path == "/api/command":
                command = str(body.get("command", "")).strip()
                code, output = run_command(command)
                self._json(200, {"exitCode": code, "output": output})
                return
            if path == "/api/memory":
                content = str(body.get("content", "")).strip()
                kind = str(body.get("kind", "note")).strip() or "note"
                if not content:
                    raise ValueError("Memory content cannot be empty")
                memory_id = add_memory(kind, content)
                self._json(201, {"id": memory_id})
                return
            if path == "/api/skills":
                name = str(body.get("name", "")).strip()
                content = str(body.get("content", "")).strip()
                if not name or not content:
                    raise ValueError("Skill name and content are required")
                skill_id = add_skill(name, content)
                self._json(201, {"id": skill_id})
                return
            if path == "/api/api-key":
                provider = str(body.get("provider", "openai")).strip() or "openai"
                api_key = str(body.get("apiKey", "")).strip()
                if not api_key:
                    raise ValueError("API key cannot be empty")
                set_api_key(provider, api_key)
                self._json(200, {"provider": provider, "configured": True})
                return
            if path == "/api/analyze-source":
                source = str(body.get("source", ""))
                name = str(body.get("name", "pasted-contract.sol")).strip() or "pasted-contract.sol"
                if not source.strip():
                    raise ValueError("Solidity source cannot be empty")
                if len(source) > 1_000_000:
                    raise ValueError("Solidity source exceeds the 1 MB limit")
                findings = analyze_source(source, name)
                add_memory("source-analysis", f"{name}: {len(findings)} finding(s)")
                payload = {
                    "name": name,
                    "findings": [finding.__dict__ for finding in findings],
                    "potentialReviewGaps": POTENTIAL_GAPS,
                }
                add_report(name, "source", payload)
                self._json(200, payload)
                return
            self._json(404, {"error": "Not found"})
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})
        except OSError as exc:
            self._json(500, {"error": str(exc)})


def run_web_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("SolGuard web mode is restricted to loopback hosts (127.0.0.1 or localhost)")
    initialize_database()
    SolGuardHandler.session_token = secrets.token_urlsafe(32)
    server = ThreadingHTTPServer((host, port), SolGuardHandler)
    print(f"SolGuard web terminal: http://{host}:{port}")
    print("The web server binds to loopback by default. Do not expose it publicly without authentication.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
