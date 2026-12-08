"""Runtime settings sourced from environment variables (prefix ``D3X_``)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    try:
        return int(raw) if raw is not None else default
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class Settings:
    home: Path
    workspace: Path
    jadx_bin: str | None
    apktool_bin: str | None
    jadx_threads: int
    extract_timeout_s: int
    max_upload_mb: int
    max_unpacked_mb: int
    api_token: str | None
    cors_origins: tuple[str, ...] = field(default_factory=tuple)

    @property
    def llm_settings_path(self) -> Path:
        return self.home / "llm_settings.json"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_unpacked_bytes(self) -> int:
        return self.max_unpacked_mb * 1024 * 1024

    def ensure_dirs(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    home = Path(_env("D3X_HOME", str(Path.home() / ".d3x")) or "").expanduser()
    workspace = Path(_env("D3X_WORKSPACE", str(home / "workspace")) or "").expanduser()
    origins = _env("D3X_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000") or ""
    return Settings(
        home=home,
        workspace=workspace,
        jadx_bin=_env("D3X_JADX_BIN") or shutil.which("jadx"),
        apktool_bin=_env("D3X_APKTOOL_BIN") or shutil.which("apktool"),
        jadx_threads=_env_int("D3X_JADX_THREADS", max(1, (os.cpu_count() or 2) // 2)),
        extract_timeout_s=_env_int("D3X_EXTRACT_TIMEOUT", 900),
        max_upload_mb=_env_int("D3X_MAX_UPLOAD_MB", 512),
        max_unpacked_mb=_env_int("D3X_MAX_UNPACKED_MB", 2048),
        api_token=_env("D3X_API_TOKEN"),
        cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
    )
