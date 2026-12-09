"""Disposable, hardened containers for dynamic analysis.

Both dynamic features - `vulnfind pentest` (run your own app and probe it) and
`vulnfind detonate` (observe what an untrusted sample does) - build on this module.

Isolation defaults are deliberately strict: every capability dropped, no privilege
escalation, pinned CPU/memory/PID limits, an auto-removing container, and a hard
wall-clock timeout after which the container is killed. The untrusted-sample profile
additionally runs with **no network** and a read-only root filesystem. Nothing from the
host is bind-mounted except read-only inputs, and the container runtime's own socket is
never exposed, so a sample cannot break out onto the host's Docker daemon.

The backend (docker or podman) is reached through an injectable `Runner`, so the logic is
unit-testable without a live daemon; in production `run_cli` shells out for real.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .progress import NULL, Progress

Runner = Callable[[Sequence[str], Optional[float]], Tuple[int, str, str]]

# Flags applied to every analysis container. See module docstring.
_BASE_ISOLATION = [
    "--rm",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--pids-limit", "512",
    "--memory", "1g", "--memory-swap", "1g",
    "--cpus", "1.0",
    "--ulimit", "fsize=1073741824:1073741824",  # 1 GiB max file size - stops disk-filling
    "--ulimit", "nofile=4096:4096",
]
# Extra lock-down for running something you do NOT trust.
_UNTRUSTED_ISOLATION = [
    "--network", "none",      # no connectivity at all; attempts are observed, not served
    "--read-only",            # immutable root fs
    "--tmpfs", "/tmp:rw,size=256m",
    "--tmpfs", "/run:rw,size=16m",
]


def run_cli(cmd: Sequence[str], timeout: Optional[float] = 120) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: command not found"
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or ""), f"{' '.join(cmd[:4])}: timed out after {timeout}s"
    return p.returncode, p.stdout, p.stderr


class SandboxUnavailable(RuntimeError):
    pass


# --- language detection for `pentest` on a source folder with no Dockerfile ------------

def detect_runtime(root: str) -> Optional[str]:
    """Best-effort guess of how to run a project that ships no Dockerfile."""
    has = lambda *names: any(os.path.exists(os.path.join(root, n)) for n in names)
    if has("package.json"):
        return "node"
    if has("requirements.txt", "pyproject.toml", "Pipfile", "manage.py", "app.py", "wsgi.py"):
        return "python"
    if has("go.mod"):
        return "go"
    if has("pom.xml", "build.gradle"):
        return "java"
    if has("composer.json", "index.php"):
        return "php"
    if has("index.html"):
        return "static"
    return None


_SYNTH = {
    # Minimal images that start a typical dev server. These are best-effort for apps with
    # no Dockerfile; a project's own Dockerfile is always preferred when present.
    "node": ("FROM node:20-slim\nWORKDIR /app\nCOPY . .\n"
             "RUN npm install --no-audit --no-fund || true\nEXPOSE {port}\n"
             "CMD [\"sh\",\"-c\",\"npm start || node server.js || node index.js || node app.js\"]\n"),
    "python": ("FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\n"
               "RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || true\n"
               "RUN pip install --no-cache-dir . 2>/dev/null || true\nEXPOSE {port}\n"
               "ENV PORT={port} FLASK_RUN_PORT={port}\n"
               "CMD [\"sh\",\"-c\",\"python app.py || python -m flask run --host 0.0.0.0 --port {port} "
               "|| python wsgi.py || python manage.py runserver 0.0.0.0:{port}\"]\n"),
    "go": ("FROM golang:1.22\nWORKDIR /app\nCOPY . .\nRUN go build -o /srv ./... 2>/dev/null || go build -o /srv .\n"
           "EXPOSE {port}\nCMD [\"/srv\"]\n"),
    "php": ("FROM php:8.2-cli\nWORKDIR /app\nCOPY . .\nEXPOSE {port}\n"
            "CMD [\"php\",\"-S\",\"0.0.0.0:{port}\"]\n"),
    "static": ("FROM nginx:alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 80\n"),
}


def synth_dockerfile(runtime: str, port: int) -> Optional[str]:
    tmpl = _SYNTH.get(runtime)
    return tmpl.format(port=port) if tmpl else None


# --- the sandbox itself ----------------------------------------------------------------

@dataclass
class Sandbox:
    runner: Runner = run_cli
    backend: str = ""          # resolved by ensure(): "docker" or "podman"
    progress: Progress = NULL
    _containers: List[str] = field(default_factory=list)
    _images: List[str] = field(default_factory=list)

    def ensure(self) -> str:
        """Pick an available backend and confirm its daemon answers, or raise."""
        if self.backend:
            return self.backend
        for name in ("docker", "podman"):
            if self.runner is run_cli and not shutil.which(name):
                continue
            rc, _out, _err = self.runner([name, "version", "--format", "{{.Server.Version}}"], 30)
            if rc == 0:
                self.backend = name
                return name
        raise SandboxUnavailable(
            "no working container backend found. Install Docker or Podman and start the daemon "
            "(on macOS: open Docker Desktop or OrbStack). Dynamic analysis needs it; static scans do not.")

    # -- images --

    def build(self, context_dir: str, tag: str, dockerfile_text: Optional[str] = None,
              timeout: float = 900) -> None:
        """Build an image from `context_dir`. If `dockerfile_text` is given it is written
        into a throwaway file inside the context and used instead of any existing one."""
        self.ensure()
        cmd = [self.backend, "build", "-t", tag, "--pull=false"]
        tmp_df = None
        try:
            if dockerfile_text is not None:
                fd, tmp_df = tempfile.mkstemp(prefix=".vulnfind-dockerfile-", dir=context_dir)
                with os.fdopen(fd, "w") as fh:
                    fh.write(dockerfile_text)
                cmd += ["-f", tmp_df]
            cmd += [context_dir]
            rc, out, err = self.runner(cmd, timeout)
        finally:
            if tmp_df and os.path.exists(tmp_df):
                os.unlink(tmp_df)
        if rc != 0:
            raise SandboxUnavailable(f"image build failed:\n{(err or out).strip()[-1500:]}")
        self._images.append(tag)

    def image_exists(self, ref: str) -> bool:
        self.ensure()
        rc, _o, _e = self.runner([self.backend, "image", "inspect", ref], 30)
        return rc == 0

    def pull(self, ref: str, timeout: float = 600) -> None:
        self.ensure()
        rc, out, err = self.runner([self.backend, "pull", ref], timeout)
        if rc != 0:
            raise SandboxUnavailable(f"could not pull {ref}: {(err or out).strip()[-500:]}")

    # -- containers --

    def run_detached(self, image: str, *, name: str, publish: Optional[Tuple[int, int]] = None,
                     untrusted: bool = False, env: Optional[Dict[str, str]] = None,
                     user: Optional[str] = None, cmd: Optional[Sequence[str]] = None,
                     extra_flags: Optional[Sequence[str]] = None) -> str:
        """Start a hardened container in the background; return its name/id.

        `publish` maps a container port to a host port bound to 127.0.0.1 only.
        `untrusted=True` adds the no-network, read-only profile.
        """
        self.ensure()
        argv = [self.backend, "run", "-d", "--name", name]
        argv += list(_BASE_ISOLATION)
        if untrusted:
            argv += list(_UNTRUSTED_ISOLATION)
        if user:
            argv += ["-u", user]
        if publish and not untrusted:
            host, cont = publish
            argv += ["-p", f"127.0.0.1:{host}:{cont}"]  # loopback only - never 0.0.0.0
        for k, v in (env or {}).items():
            argv += ["-e", f"{k}={v}"]
        argv += list(extra_flags or [])
        argv.append(image)
        argv += list(cmd or [])
        rc, out, err = self.runner(argv, 120)
        if rc != 0:
            raise SandboxUnavailable(f"could not start container: {(err or out).strip()[-500:]}")
        self._containers.append(name)
        return name

    def container_exec(self, name: str, cmd: Sequence[str], timeout: float = 60) -> Tuple[int, str, str]:
        self.ensure()
        return self.runner([self.backend, "exec", name, *cmd], timeout)

    def run_blocking(self, image: str, cmd: Sequence[str], *, untrusted: bool = True,
                     mounts: Optional[Sequence[Tuple[str, str]]] = None, user: Optional[str] = None,
                     workdir: Optional[str] = None, tmpfs: Optional[Sequence[str]] = None,
                     timeout: float = 120) -> Tuple[int, str, str]:
        """Run a container to completion and return (rc, stdout, stderr). Used for one-shot,
        auto-removing analysis runs. `mounts` are (host_path, container_path) bound read-only."""
        self.ensure()
        argv = [self.backend, "run"] + list(_BASE_ISOLATION)
        if untrusted:
            argv += list(_UNTRUSTED_ISOLATION)
        for extra in tmpfs or []:
            argv += ["--tmpfs", extra]
        for host, cont in mounts or []:
            argv += ["-v", f"{os.path.abspath(host)}:{cont}:ro"]
        if user:
            argv += ["-u", user]
        if workdir:
            argv += ["-w", workdir]
        argv.append(image)
        argv += list(cmd)
        # Give the daemon a little longer than the in-container timeout to return.
        return self.runner(argv, timeout + 30)

    def logs(self, name: str, timeout: float = 30) -> str:
        self.ensure()
        _rc, out, err = self.runner([self.backend, "logs", name], timeout)
        return (out or "") + (err or "")

    def is_running(self, name: str) -> bool:
        self.ensure()
        rc, out, _e = self.runner([self.backend, "inspect", "-f", "{{.State.Running}}", name], 30)
        return rc == 0 and out.strip() == "true"

    def wait_http(self, host_port: int, path: str = "/", attempts: int = 40, delay: float = 0.5) -> bool:
        """Poll a published loopback port until the app answers (or we give up)."""
        import http.client
        for _ in range(attempts):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", host_port, timeout=2)
                conn.request("GET", path)
                conn.getresponse().read(1)
                conn.close()
                return True
            except (OSError, http.client.HTTPException):
                time.sleep(delay)
        return False

    def kill(self, name: str) -> None:
        self.ensure()
        self.runner([self.backend, "kill", name], 30)

    def cleanup(self) -> None:
        """Best-effort teardown of everything this sandbox created. Always safe to call."""
        if not self.backend:
            return
        for name in self._containers:
            self.runner([self.backend, "rm", "-f", name], 30)
        for tag in self._images:
            self.runner([self.backend, "rmi", "-f", tag], 60)
        self._containers.clear()
        self._images.clear()

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()


def free_port() -> int:
    """An ephemeral loopback port to publish the target on."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
