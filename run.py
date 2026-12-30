"""Start bitchat:  python run.py

The first run creates a private environment in .venv and installs what it needs.
"""
import hashlib
import os
import subprocess
import sys
import venv
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENV = HERE / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def main() -> int:
    if sys.version_info < (3, 11):
        print("bitchat needs Python 3.11 or newer; this is", sys.version.split()[0])
        return 1
    needs = HERE / "requirements.txt"
    stamp = ENV / "installed.txt"
    wanted = hashlib.sha256(needs.read_bytes()).hexdigest()
    if not PYTHON.exists() or not stamp.exists() or stamp.read_text() != wanted:
        print("Setting up (first run only)...")
        if not PYTHON.exists():
            venv.create(ENV, with_pip=True)
        done = subprocess.run([str(PYTHON), "-m", "pip", "install", "-q",
                               "--disable-pip-version-check", "-r", str(needs)])
        if done.returncode:
            print("Installing the required packages failed; see the messages above.")
            return done.returncode
        stamp.write_text(wanted)
    child = subprocess.Popen([str(PYTHON), "-m", "bitchat_desktop", *sys.argv[1:]], cwd=HERE)
    while True:
        try:
            return child.wait()
        except KeyboardInterrupt:
            pass  # Ctrl+C reaches the node too; give it time to say goodbye


if __name__ == "__main__":
    sys.exit(main())
