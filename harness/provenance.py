"""Where and with what a measurement was taken, recorded next to every result."""

from __future__ import annotations

import datetime
import os
import platform
import shutil
import subprocess

TOOLS = {
    "anvil": ["anvil", "--version"],
    "forge": ["forge", "--version"],
    "solc": ["solc", "--version"],
    "rustc": ["rustc", "--version"],
    "node": ["node", "--version"],
}


def _run(cmd) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _first_line(text: str) -> str:
    return text.splitlines()[0].strip() if text else ""


def host() -> dict:
    info = {"os": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count()}
    if platform.system() == "Darwin":
        info["cpu"] = _run(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = _run(["sysctl", "-n", "hw.memsize"])
        info["memory_bytes"] = int(mem) if mem.isdigit() else None
    elif os.path.exists("/proc/cpuinfo"):
        with open("/proc/cpuinfo") as f:
            names = [line.split(":", 1)[1].strip() for line in f if line.startswith("model name")]
        info["cpu"] = names[0] if names else platform.processor()
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    info["memory_bytes"] = int(line.split()[1]) * 1024
    return info


def provenance(repo_dir: str | None = None) -> dict:
    repo_dir = repo_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    commit = _run(["git", "-C", repo_dir, "rev-parse", "HEAD"])
    dirty = bool(_run(["git", "-C", repo_dir, "status", "--porcelain", "--untracked-files=no"]))
    tools = {name: _first_line(_run(cmd)) for name, cmd in TOOLS.items() if shutil.which(cmd[0])}
    return {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": commit or None,
        "git_dirty": dirty,
        "host": host(),
        "tools": tools,
    }
