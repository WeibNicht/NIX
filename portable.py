"""Optional cross-platform Python subset. No fallback to a native interpreter."""

from datetime import datetime
from pathlib import Path
import sys

from sandbox import MAX_OUTPUT


RUNTIME = Path(__file__).resolve().parent / ".runtime" / sys.platform
BINARY = RUNTIME / "bin" / ("monty.exe" if sys.platform == "win32" else "monty")


def run_portable(code):
    if not BINARY.is_file():
        return {"ok": False, "error": "sandbox_unavailable"}
    if str(RUNTIME) not in sys.path:
        sys.path.append(str(RUNTIME))
    try:
        from pydantic_monty import Monty
    except (ImportError, OSError):
        return {"ok": False, "error": "sandbox_unavailable"}

    output = bytearray()
    exceeded = False

    def capture(stream, text):
        nonlocal exceeded
        chunk = text.encode("utf-8")
        if len(output) + len(chunk) > MAX_OUTPUT:
            exceeded = True
            raise OverflowError
        output.extend(chunk)

    limits = dict(max_feed_duration_secs=1.0, max_memory=8 * 1024**2,
                  max_recursion_depth=100, max_suspensions=64, max_total_sleep_secs=0)
    policy = dict(datetime=datetime(2000, 1, 1), sleep="zero", random_start={"seed": 1})
    try:
        with Monty(binary_path=BINARY, max_processes=1, request_timeout=3) as pool:
            with pool.checkout(limits=limits, os_policy=policy) as session:
                # No mounts, external modules, host functions or OS handlers.
                session.feed_run(code + "\npass", print_callback=capture)
    except Exception:
        # Host errors may contain local filesystem paths, keep them private.
        return {"ok": False, "error": "output_limit" if exceeded else "job_failed"}
    if exceeded:
        return {"ok": False, "error": "output_limit"}
    return {"ok": True, "output": output.decode("utf-8")}
