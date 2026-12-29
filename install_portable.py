"""Install only in the project tree, separately for each host OS."""

from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    path = Path(__file__).resolve().parent / ".runtime" / sys.platform
    subprocess.run([sys.executable, "-m", "pip", "install", "--only-binary=:all:",
                    "--target", str(path), "--upgrade", "pydantic-monty==1.7.0"], check=True)
