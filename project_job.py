"""Executed by runner.py only after the Linux syscall filter is active."""
import io
from pathlib import Path
import runpy
import sys
import unittest


def preview(entry, frames, key):
    sys.path.insert(0, "/game")
    import pygame
    count = 0
    original_flip = pygame.display.flip
    original_update = pygame.display.update

    class Finished(BaseException):
        pass

    def frame():
        nonlocal count
        count += 1
        if key != "none" and count in (1, 3):
            event = pygame.KEYDOWN if count == 1 else pygame.KEYUP
            pygame.event.post(pygame.event.Event(event, key=pygame.key.key_code(key)))
        if count >= frames:
            surface = pygame.display.get_surface()
            w, h = surface.get_size()
            print(f"Rendered {count} frames at {w}x{h}")
            ramp = " .:-=+*#%@"
            thumb = pygame.transform.smoothscale(surface.convert(32), (48, 18))
            for y in range(18):
                print("".join(ramp[sum(thumb.get_at((x, y))[:3]) * 9 // 765]
                              for x in range(48)))
            raise Finished

    def flip():
        original_flip()
        frame()

    def update(*args, **kwargs):
        original_update(*args, **kwargs)
        frame()

    pygame.display.flip = flip
    pygame.display.update = update
    try:
        runpy.run_path(entry, run_name="__main__")
    except Finished:
        return
    except SystemExit as exc:
        raise RuntimeError(f"Game exited after {count} of {frames} frames") from exc
    raise RuntimeError(f"Game stopped after {count} of {frames} frames")


def probe(entry):
    # One in-process request. No listener, network socket or host routing.
    namespace = runpy.run_path(entry, run_name="nix_app")
    app = namespace.get("application") or namespace.get("app")
    if not callable(app):
        raise ValueError("Expose a WSGI callable named application or app")
    def start(status, headers, exc_info=None):
        print("GET /", status)
        return lambda chunk: print(chunk.decode("utf8", "replace"))
    response = app({"REQUEST_METHOD": "GET", "SCRIPT_NAME": "", "PATH_INFO": "/",
                    "QUERY_STRING": "", "SERVER_NAME": "localhost", "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1", "wsgi.version": (1, 0),
                    "wsgi.url_scheme": "http", "wsgi.input": io.BytesIO(),
                    "wsgi.errors": sys.stderr, "wsgi.multithread": False,
                    "wsgi.multiprocess": False, "wsgi.run_once": True}, start)
    try:
        for chunk in response:
            print(chunk.decode("utf8", "replace"), end="")
    finally:
        if hasattr(response, "close"):
            response.close()


def execute(files, entry, mode, frames, key):
    for name, text in files.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Invalid project path")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    sys.path[:0] = [str(Path(entry).resolve().parent), "/work"]
    sys.argv = [entry]
    if mode == "game":
        preview(entry, frames, key)
    elif mode == "wsgi":
        probe(entry)
    elif mode == "tests":
        suite = unittest.defaultTestLoader.discover("/work")
        if not suite.countTestCases():
            raise ValueError("No test*.py tests found")
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
        if not result.wasSuccessful():
            raise SystemExit(1)
    else:
        runpy.run_path(entry, run_name="__main__")
