"""Strict .env and environment loader for Vantage Python tooling (no hardcoded local path fallbacks)."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(dotenv_path: Path | None = None) -> None:
    """Load key=value pairs from .env into os.environ without overwriting existing env vars."""
    path = dotenv_path or (ROOT / ".env")
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, val)


def require_env(key: str) -> str:
    """Return a non-empty environment variable or fail fast with setup instructions."""
    load_dotenv()
    val = os.environ.get(key, "").strip()
    if not val:
        raise RuntimeError(f"Missing required environment variable `{key}`; configure it in .env (see .env.example)")
    return val
