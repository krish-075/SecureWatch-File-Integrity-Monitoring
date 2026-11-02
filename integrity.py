
import hashlib
from pathlib import Path


def calculate_sha256(file_path):
    """
    Calculate SHA-256 hash of a file.
    """

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    if not file_path.is_file():
        raise IsADirectoryError(f"Not a file: {file_path}")

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        while True:
            chunk = file.read(4096)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def compare_hashes(old_hash, new_hash):
    """
    Compare two SHA-256 hashes.
    Returns True if unchanged, False if changed.
    """

    return old_hash == new_hash
