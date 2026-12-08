"""Hardened async subprocess runner with line streaming, timeouts and cancellation."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from d3x_core.domain.errors import ExtractionError, ToolNotFoundError

LineHandler = Callable[[str], Awaitable[None]]


@dataclass(slots=True)
class ProcessResult:
    returncode: int
    tail: list[str]


async def run_process(
    cmd: Sequence[str],
    *,
    timeout_s: float,
    on_line: LineHandler | None = None,
    env: dict[str, str] | None = None,
    tail_lines: int = 40,
) -> ProcessResult:
    """Run ``cmd`` (never via a shell), streaming merged stdout/stderr lines to ``on_line``.

    The child runs in its own process group so the whole tree is killed on timeout or
    task cancellation (JADX/apktool fork JVMs).
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, **(env or {})},
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise ToolNotFoundError(f"Executable not found: {cmd[0]}") from exc
    except PermissionError as exc:
        raise ToolNotFoundError(f"Executable not runnable: {cmd[0]}") from exc

    tail: list[str] = []

    async def pump() -> None:
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip()
            if not line:
                continue
            tail.append(line)
            if len(tail) > tail_lines:
                del tail[0]
            if on_line is not None:
                await on_line(line)

    try:
        await asyncio.wait_for(asyncio.gather(pump(), proc.wait()), timeout=timeout_s)
    except TimeoutError as exc:
        _kill_tree(proc)
        await proc.wait()
        raise ExtractionError(
            f"{os.path.basename(cmd[0])} timed out after {timeout_s:.0f}s", detail="\n".join(tail)
        ) from exc
    except asyncio.CancelledError:
        _kill_tree(proc)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=5)
        raise

    return ProcessResult(returncode=proc.returncode or 0, tail=tail)


def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        proc.kill()


async def tool_version(binary: str | None, *args: str) -> str | None:
    if not binary:
        return None
    try:
        result = await run_process([binary, *args], timeout_s=30)
    except (ToolNotFoundError, ExtractionError):
        return None
    return result.tail[-1].strip() if result.tail else "unknown"
