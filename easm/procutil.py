"""Running a scan tool so that its time limit really ends it.

`subprocess.run(..., timeout=N)` kills only the process it started. Several scan tools start helpers of their own:
testssl.sh is a bash script that runs one `openssl s_client` after another, httpx's screenshot mode starts Chromium,
nikto and whatweb can fork. When the parent was killed those helpers lived on as orphans: through a TLS-intercepting
proxy (Zscaler) an `openssl s_client` that never gets an answer waits forever, so every timed-out TLS check left its
openssl processes (and every screenshot its Chromium) running. Over a scan they piled up, held sockets and CPU, and
made the later steps slow enough to time out as well.

`run_bounded` starts the tool in its own process group, ends the whole group (SIGTERM, then SIGKILL) when the time is
up or the scan is cancelled, and stops reading the pipes after a short grace period even if something escaped the
group. It returns a CompletedProcess or raises subprocess.TimeoutExpired carrying whatever the tool printed before it
was stopped, exactly like subprocess.run, so callers keep their partial-result handling.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time

GRACE_SECONDS = 3      # after SIGTERM, before SIGKILL
DRAIN_SECONDS = 5      # after SIGKILL, how long the pipes are read before they are abandoned
POLL_SECONDS = 0.5     # how often the cancel event is checked


class Cancelled(Exception):
    """The cancel event fired while the tool ran. The tool's whole process group has been stopped."""


def _text(x):
    if x is None:
        return ""
    if isinstance(x, (bytes, bytearray)):
        return x.decode("utf-8", "replace")
    return x


def _signal_group(proc, sig):
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.send_signal(sig)
        except (ProcessLookupError, OSError):
            pass


def _stop(proc):
    """End the process group, then collect what it printed. Never blocks for more than GRACE + DRAIN seconds."""
    _signal_group(proc, signal.SIGTERM)
    out = err = ""
    try:
        o, e = proc.communicate(timeout=GRACE_SECONDS)
        return _text(o), _text(e)
    except subprocess.TimeoutExpired as exc:
        out, err = _text(exc.output), _text(exc.stderr)
    except (ValueError, OSError):
        pass
    _signal_group(proc, signal.SIGKILL)
    try:
        o, e = proc.communicate(timeout=DRAIN_SECONDS)
        return _text(o) or out, _text(e) or err
    except subprocess.TimeoutExpired as exc:
        # something outside the group still holds a pipe: stop waiting for it
        out, err = _text(exc.output) or out, _text(exc.stderr) or err
    except (ValueError, OSError):
        pass
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if pipe:
                pipe.close()
        except OSError:
            pass
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass
    return out, err


def run_bounded(cmd, timeout, input=None, cancel_event=None, stop_when=None, **kw):  # noqa: A002 - mirrors subprocess.run
    """subprocess.run(cmd, input=..., capture_output=True, text=True, timeout=timeout) that ends the tool's whole
    process group on timeout or cancel. Raises subprocess.TimeoutExpired (with the partial output) or Cancelled.

    `stop_when(stderr_so_far) -> bool`: read the tool's output as it comes and end the tool (SIGTERM to its group)
    once this says its work is done although the process has not exited. The run then returns a CompletedProcess with
    returncode 0 and what it printed. Used for masscan, whose receive thread can block for ever after the sweep and
    its --wait are over (_masscan_done in scanner.py)."""
    if stop_when is not None:
        return _run_watched(cmd, timeout, input, cancel_event, stop_when, **kw)
    from . import egress
    # a banned tool never starts; a ProjectDiscovery tool always gets -duc (nuclei also -ni) and never an interactsh /
    # update / cloud switch; every tool starts without ProjectDiscovery cloud credentials (egress.py)
    cmd = egress.guard_argv(cmd)
    kw["env"] = egress.tool_env(kw.get("env"))
    kw.pop("capture_output", None)
    kw.pop("text", None)
    stdin = subprocess.PIPE if input is not None else kw.pop("stdin", subprocess.DEVNULL)
    proc = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True, **kw)
    deadline = time.monotonic() + max(0.1, float(timeout))
    first = True
    while True:
        left = deadline - time.monotonic()
        wait = max(0.05, min(POLL_SECONDS if cancel_event is not None else left, left))
        try:
            out, err = proc.communicate(input=input if first else None, timeout=wait)
            return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            first = False
        except BrokenPipeError:   # the tool exited before reading its stdin
            first = False
        if cancel_event is not None and cancel_event.is_set():
            _stop(proc)
            raise Cancelled("Cancelled during a scan step")
        if time.monotonic() >= deadline:
            out, err = _stop(proc)
            raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)


def _run_watched(cmd, timeout, input, cancel_event, stop_when, **kw):  # noqa: A002
    """run_bounded with output read by two threads while the tool runs, so stop_when can look at stderr."""
    import threading
    from . import egress
    cmd = egress.guard_argv(cmd)
    kw["env"] = egress.tool_env(kw.get("env"))
    kw.pop("capture_output", None)
    kw.pop("text", None)
    stdin = subprocess.PIPE if input is not None else kw.pop("stdin", subprocess.DEVNULL)
    proc = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, **kw)
    bufs = {"out": [], "err": []}
    lock = threading.Lock()

    def pump(pipe, key):
        try:
            while True:
                chunk = os.read(pipe.fileno(), 65536)
                if not chunk:
                    break
                with lock:
                    bufs[key].append(chunk)
        except (OSError, ValueError):
            pass

    readers = [threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True)]
    for t in readers:
        t.start()
    if input is not None:
        try:
            proc.stdin.write(input.encode() if isinstance(input, str) else input)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    def text(key):
        with lock:
            return b"".join(bufs[key]).decode("utf-8", "replace")

    def finish(rc):
        for t in readers:
            t.join(DRAIN_SECONDS)
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        return subprocess.CompletedProcess(cmd, rc, text("out"), text("err"))

    def end_group():
        _signal_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _signal_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=DRAIN_SECONDS)
            except subprocess.TimeoutExpired:
                pass

    deadline = time.monotonic() + max(0.1, float(timeout))
    while True:
        try:
            rc = proc.wait(timeout=POLL_SECONDS)
            return finish(rc)
        except subprocess.TimeoutExpired:
            pass
        if cancel_event is not None and cancel_event.is_set():
            end_group()
            finish(None)
            raise Cancelled("Cancelled during a scan step")
        try:
            done = bool(stop_when(text("err")))
        except Exception:  # noqa: BLE001 - a broken check must not stop the tool early
            done = False
        if done:
            end_group()
            return finish(0)
        if time.monotonic() >= deadline:
            end_group()
            res = finish(None)
            raise subprocess.TimeoutExpired(cmd, timeout, output=res.stdout, stderr=res.stderr)
