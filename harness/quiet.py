#!/usr/bin/env python3
"""Keep timing measurements honest on a shared machine.

Experiments run side by side on one laptop, and a build in one worktree slows a
timing run in another. This module provides two things:

- **A machine-wide lock.** Only one timing run happens at a time, across every
  worktree and session on this computer. It lives outside the repository, in
  ``~/.cache/monad-pq-verifier/bench.lock`` (override with ``MPQ_BENCH_LOCK``).
  A process that holds it sets ``MPQ_BENCH_LOCK_HELD=1`` for its children, so a
  ``bench.sh`` run under the lock can call ``measure_prover.py`` inside it.
- **Background load.** How many CPU cores *other* work kept busy while a command
  ran: the kernel's system-wide CPU tick counters over the interval, minus the
  command's own CPU time. It needs no third-party packages.

  python3 harness/quiet.py status
  python3 harness/quiet.py run --out results/browser-load.json -- node prove-in-chromium.mjs
  python3 harness/quiet.py run -- ./experiments/04-keccak-circuit/bench.sh

``measure_prover.py`` uses both for every repetition; ``run`` is for timings it
cannot take itself, such as a proof timed inside a browser page.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import json
import os
import platform
import resource
import subprocess
import sys
import time

DEFAULT_MAX_BACKGROUND_CORES = 1.0
DEFAULT_WAIT_QUIET_S = 1800.0
QUIET_SAMPLE_S = 2.0
LOCK_ENV = "MPQ_BENCH_LOCK"
HELD_ENV = "MPQ_BENCH_LOCK_HELD"

# --- CPU tick counters -------------------------------------------------------
#
# A snapshot is (busy, idle) tick components plus the modulus they wrap at.

_DARWIN_HOST = None


def _darwin_snapshot():
    global _DARWIN_HOST
    import ctypes

    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    if _DARWIN_HOST is None:
        lib.mach_host_self.restype = ctypes.c_uint32
        _DARWIN_HOST = lib.mach_host_self()
    host_cpu_load_info = 3  # user, system, idle, nice; summed over all CPUs
    ticks = (ctypes.c_uint32 * 4)()
    count = ctypes.c_uint32(4)
    kr = lib.host_statistics(_DARWIN_HOST, host_cpu_load_info, ctypes.byref(ticks), ctypes.byref(count))
    if kr != 0:
        raise OSError(f"host_statistics failed: {kr}")
    user, system, idle, nice = list(ticks)
    return {"busy": (user, system, nice), "idle": (idle,), "mod": 2 ** 32}


def _linux_snapshot():
    with open("/proc/stat") as f:
        fields = f.readline().split()
    assert fields[0] == "cpu"
    v = [int(x) for x in fields[1:]] + [0] * 8
    user, nice, system, idle, iowait, irq, softirq, steal = v[:8]
    return {"busy": (user, nice, system, irq, softirq, steal), "idle": (idle, iowait), "mod": None}


def snapshot() -> dict | None:
    """System-wide CPU ticks, or None where the platform is not supported."""
    try:
        if platform.system() == "Darwin":
            return _darwin_snapshot()
        if os.path.exists("/proc/stat"):
            return _linux_snapshot()
    except (OSError, AssertionError, ValueError):
        return None
    return None


def _delta(a, b, mod):
    return [((y - x) % mod) if mod else (y - x) for x, y in zip(a, b)]


def busy_fraction(before: dict, after: dict) -> float | None:
    """Share of all CPU time that was busy between two snapshots."""
    if not before or not after:
        return None
    mod = before["mod"]
    busy = sum(_delta(before["busy"], after["busy"], mod))
    idle = sum(_delta(before["idle"], after["idle"], mod))
    total = busy + idle
    return busy / total if total > 0 else None


def background_cores(busy_frac: float | None, ncpu: int, wall_s: float, own_cpu_s: float) -> float | None:
    """Cores kept busy by everything except the measured command."""
    if busy_frac is None or wall_s <= 0:
        return None
    return max(0.0, busy_frac * ncpu - own_cpu_s / wall_s)


def _children_cpu_s() -> float:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime + ru.ru_stime


class Window:
    """Measure background load over an interval; own CPU is that of waited-for children."""

    def __enter__(self):
        self.ncpu = os.cpu_count() or 1
        self._snap = snapshot()
        self._cpu = _children_cpu_s()
        self._t = time.perf_counter()
        self.result = None
        return self

    def __exit__(self, *exc):
        wall = time.perf_counter() - self._t
        own = _children_cpu_s() - self._cpu
        frac = busy_fraction(self._snap, snapshot())
        bg = background_cores(frac, self.ncpu, wall, own)
        self.result = {
            "wall_s": round(wall, 3),
            "own_cores": round(own / wall, 2) if wall > 0 else None,
            "background_cores": None if bg is None else round(bg, 2),
        }
        return False


def sample_background(seconds: float = QUIET_SAMPLE_S) -> float | None:
    with Window() as w:
        time.sleep(seconds)
    return w.result["background_cores"]


def wait_quiet(max_cores: float, timeout_s: float, log=sys.stderr) -> dict:
    """Wait until background load is at most max_cores. Never raises."""
    start = time.perf_counter()
    last_note = -60.0
    while True:
        bg = sample_background()
        waited = time.perf_counter() - start
        if bg is None or bg <= max_cores:
            return {"quiet": bg is not None, "waited_s": round(waited, 1), "background_cores": bg}
        if waited >= timeout_s:
            return {"quiet": False, "waited_s": round(waited, 1), "background_cores": bg}
        if waited - last_note >= 60:
            log.write(f"quiet: waiting for a quiet machine; {bg:.1f} other cores busy (limit {max_cores})\n")
            log.flush()
            last_note = waited


# --- Machine-wide lock -------------------------------------------------------


def lock_path() -> str:
    return os.environ.get(LOCK_ENV) or os.path.join(os.path.expanduser("~"), ".cache", "monad-pq-verifier", "bench.lock")


def holder(path: str | None = None) -> dict | None:
    """Who holds the lock, or None if it is free."""
    path = path or lock_path()
    if not os.path.exists(path):
        return None
    fd = os.open(path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            with open(path) as f:
                text = f.read().strip()
            try:
                return json.loads(text) if text else {"pid": None}
            except ValueError:
                return {"raw": text}
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        os.close(fd)


@contextlib.contextmanager
def lock(what: str = "", timeout_s: float | None = None, path: str | None = None, log=sys.stderr):
    """Hold the machine-wide timing lock. Yields seconds waited.

    Re-entrant across processes through MPQ_BENCH_LOCK_HELD: a child of the
    holder passes straight through.
    """
    if os.environ.get(HELD_ENV) == "1":
        yield 0.0
        return
    path = path or lock_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    start = time.perf_counter()
    noted = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                waited = time.perf_counter() - start
                if timeout_s is not None and waited >= timeout_s:
                    raise TimeoutError(f"timing lock {path} still held after {waited:.0f} s")
                if not noted:
                    with open(path) as f:
                        log.write(f"quiet: waiting for the timing lock, held by {f.read().strip() or 'another process'}\n")
                    log.flush()
                    noted = True
                time.sleep(1.0)
        waited = time.perf_counter() - start
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        info = {
            "pid": os.getpid(),
            "cwd": os.getcwd(),
            "what": what,
            "since": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        os.write(fd, (json.dumps(info) + "\n").encode())
        previous = os.environ.get(HELD_ENV)
        os.environ[HELD_ENV] = "1"
        try:
            yield round(waited, 1)
        finally:
            if previous is None:
                os.environ.pop(HELD_ENV, None)
            else:
                os.environ[HELD_ENV] = previous
            os.ftruncate(fd, 0)
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# --- CLI ---------------------------------------------------------------------


def _status() -> int:
    who = holder()
    print(f"timing lock: {lock_path()}")
    print(f"  held by: {json.dumps(who)}" if who else "  free")
    bg = sample_background()
    print(f"background: {'unknown' if bg is None else f'{bg:.2f} cores busy'} of {os.cpu_count()}"
          f" (quiet means at most {DEFAULT_MAX_BACKGROUND_CORES})")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="show who holds the lock and the background load now")
    run = sub.add_parser("run", help="run a command under the lock on a quiet machine and record the load")
    run.add_argument("--out", help="write the load record (JSON) here")
    run.add_argument("--max-background-cores", type=float, default=DEFAULT_MAX_BACKGROUND_CORES)
    run.add_argument("--wait-quiet", type=float, default=DEFAULT_WAIT_QUIET_S, help="seconds to wait for a quiet machine")
    run.add_argument("--allow-busy", action="store_true", help="run even if the machine never gets quiet")
    run.add_argument("cmd", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if args.action == "status":
        return _status()

    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        p.error("give the command after --")
    with lock(" ".join(cmd)) as lock_wait:
        before = wait_quiet(args.max_background_cores, 0 if args.allow_busy else args.wait_quiet)
        if not before["quiet"] and not args.allow_busy:
            sys.stderr.write("quiet: the machine did not get quiet; not running (use --allow-busy for a smoke test)\n")
            return 3
        with Window() as w:
            code = subprocess.run(cmd).returncode
    bg = w.result["background_cores"]
    record = {
        "command": cmd,
        "exit_code": code,
        "lock_wait_s": lock_wait,
        "quiet_wait": before,
        **w.result,
        "max_background_cores": args.max_background_cores,
        "quiet": bool(before["quiet"] and bg is not None and bg <= args.max_background_cores),
    }
    text = json.dumps(record, indent=2) + "\n"
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    else:
        sys.stderr.write(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
