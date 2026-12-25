"""Run one Warrant development server in the foreground."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=["backend", "frontend"])
    parser.add_argument("--port", type=int, help="Override the default server port")
    args = parser.parse_args()
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    if args.service == "backend":
        python = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if not python.exists():
            parser.error("Run scripts/setup.py first.")
        command = [str(python), "-m", "uvicorn", "backend.app:app", "--reload"]
        cwd = ROOT
    else:
        npm = shutil.which("npm")
        if not npm:
            parser.error("Install Node.js with npm first.")
        command = [npm, "run", "dev", "--", "--hostname", "localhost"]
        cwd = ROOT / "frontend"
    if args.port:
        command.extend(["--port", str(args.port)])
    try:
        raise SystemExit(subprocess.call(command, cwd=cwd))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
