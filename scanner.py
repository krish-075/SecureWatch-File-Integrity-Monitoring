
import json
import argparse

from pathlib import Path
from datetime import datetime, timezone

from integrity import calculate_sha256


# Project directories
BASE_DIR = Path(__file__).resolve().parent

DEFAULT_FOLDER = BASE_DIR / "monitored_files"
DEFAULT_BASELINE = BASE_DIR / "data" / "baseline.json"


def scan_folder(folder_path):
    """
    Scan a folder and calculate SHA-256 hashes
    of all regular files.
    """

    root = Path(folder_path).expanduser().resolve()

    if not root.exists():
        raise FileNotFoundError(f"Folder not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a folder: {root}")

    file_records = {}

    for file_path in root.rglob("*"):

        # Skip directories and symbolic links
        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            file_hash = calculate_sha256(file_path)
            file_info = file_path.stat()

            relative_path = file_path.relative_to(root).as_posix()

            file_records[relative_path] = {
                "sha256": file_hash,
                "size_bytes": file_info.st_size,
                "modified_time": datetime.fromtimestamp(
                    file_info.st_mtime
                ).astimezone().isoformat()
            }

        except OSError as error:
            print(f"Could not scan {file_path}: {error}")

    return file_records


def create_baseline(folder_path=None, baseline_path=None, overwrite=False):
    """
    Create and save the trusted file baseline.
    """

    folder_path = folder_path or DEFAULT_FOLDER
    baseline_path = Path(baseline_path or DEFAULT_BASELINE)

    if baseline_path.exists() and not overwrite:
        raise FileExistsError(
            "Baseline already exists. Use --reset to replace it."
        )

    file_records = scan_folder(folder_path)

    baseline = {
        "version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "monitored_folder": str(Path(folder_path).resolve()),
        "total_files": len(file_records),
        "files": file_records
    }

    baseline_path.parent.mkdir(parents=True, exist_ok=True)

    # Write to a temporary file first
    temp_path = baseline_path.with_name(
        baseline_path.name + ".tmp"
    )

    try:
        temp_path.write_text(
            json.dumps(baseline, indent=4),
            encoding="utf-8"
        )

        # Replace the baseline atomically
        temp_path.replace(baseline_path)

    finally:
        if temp_path.exists():
            temp_path.unlink()

    return baseline


def load_baseline(baseline_path=None):
    """
    Load the previously saved baseline.
    """

    baseline_path = Path(baseline_path or DEFAULT_BASELINE)

    if not baseline_path.is_file():
        raise FileNotFoundError("No baseline found. Create one first.")

    with baseline_path.open("r", encoding="utf-8") as file:
        baseline = json.load(file)

    if not isinstance(baseline.get("files"), dict):
        raise ValueError("Invalid baseline file format.")

    return baseline

def approve_file_change(relative_path, baseline_path=None):
    """
    Approve the current state of a file and update
    its trusted SHA-256 baseline.
    """

    baseline_path = Path(baseline_path or DEFAULT_BASELINE)

    # Load existing trusted baseline
    baseline = load_baseline(baseline_path)

    root = Path(
        baseline["monitored_folder"]
    ).resolve()

    relative = Path(relative_path)

    # Reject absolute paths and directory traversal
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Invalid file path.")

    requested_path = root / relative

    # Reject symbolic links
    if requested_path.is_symlink():
        raise ValueError("Symbolic links cannot be approved.")

    if not requested_path.is_file():
        raise FileNotFoundError(
            "File does not exist. Cannot approve this change."
        )

    file_path = requested_path.resolve(strict=True)

    # Ensure the file is inside the monitored folder
    try:
        file_path.relative_to(root)
    except ValueError:
        raise ValueError("File is outside the monitored folder.")

    # Check that the file did not change while being hashed
    before = file_path.stat()
    new_hash = calculate_sha256(file_path)
    after = file_path.stat()

    if new_hash is None:
        raise OSError("Unable to calculate file hash.")

    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise RuntimeError(
            "File changed during approval. Please retry."
        )

    # Update the trusted baseline entry
    baseline["files"][relative.as_posix()] = {
        "sha256": new_hash,
        "size_bytes": after.st_size,
        "modified_time": datetime.fromtimestamp(
            after.st_mtime
        ).astimezone().isoformat()
    }

    baseline["total_files"] = len(baseline["files"])

    # Save baseline safely using a temporary file
    baseline_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = baseline_path.with_name(
        baseline_path.name + ".tmp"
    )

    try:
        temp_path.write_text(
            json.dumps(baseline, indent=4),
            encoding="utf-8"
        )

        temp_path.replace(baseline_path)

    finally:
        if temp_path.exists():
            temp_path.unlink()

    print(f"Baseline approved for: {relative.as_posix()}")

    return baseline



def main():

    parser = argparse.ArgumentParser(
        description="SecureWatch File Integrity Scanner"
    )

    parser.add_argument(
        "--folder",
        default=str(DEFAULT_FOLDER),
        help="Folder to scan"
    )

    parser.add_argument(
        "--reset",
        action="store_true",
        help="Replace the existing baseline"
    )

    args = parser.parse_args()

    try:
        baseline = create_baseline(
            folder_path=args.folder,
            overwrite=args.reset
        )

        print("\nSecureWatch - File Integrity Scanner")
        print("------------------------------------")
        print("Baseline created successfully!")
        print(f"Monitored folder: {baseline['monitored_folder']}")
        print(f"Total files scanned: {baseline['total_files']}")
        print(f"Baseline saved at: {DEFAULT_BASELINE}")

    except (OSError, ValueError) as error:
        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
