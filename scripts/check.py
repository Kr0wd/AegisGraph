"""One-command local checks, the same steps as .github/workflows/ci.yml:

    python scripts/check.py                  # lint + backend tests with coverage + frontend typecheck/tests/build
    python scripts/check.py --backend-only   # skip the frontend
    python scripts/check.py --frontend-only  # skip Docker and the backend
    python scripts/check.py --keep-db        # leave the database container running (it prints its URL)

The backend tests need PostgreSQL with pgvector. This starts a *disposable* container (pgvector/pgvector:pg16, random
local port, database `aegis_test`) and removes it afterwards. Needs: Docker, `pip install -r backend/requirements-dev.txt`
and, for the frontend, `npm ci` in frontend/. Nothing here calls an external API.
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "pgvector/pgvector:pg16"


def run(cmd: list[str], cwd: Path, env: dict | None = None) -> None:
    print(f"\n$ {' '.join(cmd)}   (in {cwd.relative_to(ROOT) or '.'})", flush=True)
    subprocess.run(cmd, cwd=cwd, env={**os.environ, **(env or {})}, check=True)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_db() -> tuple[str, str]:
    """Start the disposable database; returns (container name, connection URL)."""
    if not shutil.which("docker"):
        sys.exit("Docker is required for the backend tests (or use --frontend-only).")
    name, port = f"aegis-check-{os.getpid()}", free_port()
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=pw", "-e", "POSTGRES_DB=aegis_test",
         "-p", f"127.0.0.1:{port}:5432", IMAGE],
        check=True, stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(60):  # -h 127.0.0.1: only the final server answers on TCP, not the init-time one
            ready = subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "aegis_test"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if ready.returncode == 0:
                return name, f"postgresql://postgres:pw@127.0.0.1:{port}/aegis_test"
            time.sleep(1)
        sys.exit("The database container did not become ready in 60 s.")
    except BaseException:
        subprocess.run(["docker", "stop", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise


def backend(url: str) -> None:
    run([sys.executable, "-m", "ruff", "check", "backend"], ROOT)
    run([sys.executable, "-m", "pytest", "-q", "--cov=app", "--cov-report=term-missing:skip-covered", "--cov-report=xml"],
        ROOT / "backend", {"AEGIS_TEST_POSTGRES_URL": url})


def frontend() -> None:
    npm = shutil.which("npm") or sys.exit("npm is required for the frontend checks (or use --backend-only).")
    for script in ("typecheck", "test", "build"):
        run([npm, "run", script], ROOT / "frontend")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    only = ap.add_mutually_exclusive_group()
    only.add_argument("--backend-only", action="store_true")
    only.add_argument("--frontend-only", action="store_true")
    ap.add_argument("--keep-db", action="store_true", help="do not remove the database container afterwards")
    args = ap.parse_args()

    try:
        if not args.frontend_only:
            name, url = start_db()
            try:
                backend(url)
            finally:
                if args.keep_db:
                    print(f"\nDatabase left running as {name}: AEGIS_TEST_POSTGRES_URL={url}\nStop it with: docker stop {name}")
                else:
                    subprocess.run(["docker", "stop", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not args.backend_only:
            frontend()
    except subprocess.CalledProcessError as e:
        sys.exit(f"\nFAILED: {' '.join(map(str, e.cmd))} (exit {e.returncode})")
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
