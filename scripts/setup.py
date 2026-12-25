"""Prepare a local Warrant checkout with Python 3.12 and Node.js 20.9+."""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run(*args, cwd=ROOT):
    subprocess.run(args, cwd=cwd, check=True)


def main():
    npm = shutil.which("npm")
    if not npm or not shutil.which("node"):
        raise SystemExit("Install Node.js 20.9 or newer with npm.")
    version = subprocess.check_output(["node", "-p", "process.versions.node"], text=True)
    if tuple(map(int, version.split(".")[:2])) < (20, 9):
        raise SystemExit("Node.js 20.9 or newer is required.")
    if not PYTHON.exists():
        if sys.version_info[:2] != (3, 12):
            raise SystemExit("Run this script with Python 3.12.")
        run(sys.executable, "-m", "venv", ".venv")
    run(PYTHON, "-c", "import sys; sys.exit(0 if sys.version_info[:2] == (3,12) else 'Use a Python 3.12 .venv')")
    if subprocess.call([PYTHON, "-m", "pip", "--version"], cwd=ROOT, stderr=subprocess.DEVNULL):
        run(PYTHON, "-m", "ensurepip")
    run(PYTHON, "-m", "pip", "install", "-r", "backend/requirements.txt")
    run(npm, "ci", cwd=ROOT / "frontend")

    env = ROOT / ".env"
    if not env.exists():
        template = (ROOT / ".env.example").read_text(encoding="utf-8")
        template = template.replace("dev-insecure-secret-change-me", secrets.token_urlsafe(48))
        template = template.replace("# WARRANT_OLLAMA_MODEL=qwen3:4b", "WARRANT_OLLAMA_MODEL=qwen3:4b")
        with env.open("x", encoding="utf-8") as out:
            out.write(template)
    else:
        print("Keeping your existing .env and database settings.")
    run(PYTHON, "-m", "alembic", "upgrade", "head")
    run(PYTHON, "-m", "scripts.ingest_capture", "data/captures/small_lab")
    print("Setup complete. Check .env, then start scripts/dev.py in two terminals with backend and frontend.")


if __name__ == "__main__":
    main()
