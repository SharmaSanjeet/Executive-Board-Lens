import hashlib
from pathlib import Path

from app.config import get_settings

MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def store_document(data: bytes) -> tuple[str, str]:
    """Returns (sha256, relative_path). Files are addressed by content hash."""
    sha256 = hashlib.sha256(data).hexdigest()
    root = Path(get_settings().storage_dir)
    rel = Path(sha256[:2]) / sha256
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        target.write_bytes(data)
    return sha256, str(rel)


def load_document(rel_path: str) -> bytes:
    root = Path(get_settings().storage_dir)
    target = root / rel_path
    if not target.is_file():
        raise FileNotFoundError(f"Stored document not found: {rel_path}")
    return target.read_bytes()
