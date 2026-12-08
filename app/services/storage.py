"""Local filesystem storage for uploaded files.

Uploads are streamed to disk in chunks, hashed as they arrive, size-limited, and
written with owner read/write permissions only (never executable).
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

CHUNK_SIZE = 1024 * 1024
FILE_MODE = 0o600
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class StorageReadError(OSError):
    """A stored file could not be read back (missing, or its SHA-256 no longer matches)."""

    def __init__(self, message: str) -> None:
        super().__init__(5, message)  # EIO; ``strerror`` carries the safe message


class UploadError(ValueError):
    """Raised when an upload is rejected. The message is safe to show to users."""


@dataclass(frozen=True)
class StoredFile:
    original_name: str
    stored_name: str
    content_type: str
    size_bytes: int
    sha256: str


class FileStorage:
    def __init__(self, root: Path, max_bytes: int, allowed_extensions: frozenset[str]) -> None:
        self.root = Path(root)
        self.max_bytes = max_bytes
        # Longest first so ".tar.gz" wins over ".gz".
        self.allowed_extensions = sorted(allowed_extensions, key=len, reverse=True)
        self.root.mkdir(parents=True, exist_ok=True)

    # ---- validation -----------------------------------------------------
    @staticmethod
    def clean_filename(filename: str | None) -> str:
        name = (filename or "").replace("\\", "/").split("/")[-1]
        name = _CONTROL_CHARS.sub("", name).strip().lstrip(".")
        return name[:255]

    def extension_for(self, filename: str) -> str | None:
        lower = filename.lower()
        for ext in self.allowed_extensions:
            if lower.endswith(ext) and len(lower) > len(ext):
                return ext
        return None

    def validate_filename(self, filename: str | None) -> tuple[str, str]:
        name = self.clean_filename(filename)
        if not name:
            raise UploadError("No file was selected, or the file name is invalid.")
        ext = self.extension_for(name)
        if ext is None:
            raise UploadError(
                f"'{name}' is not an allowed file type. Allowed: "
                + ", ".join(sorted(self.allowed_extensions))
            )
        return name, ext

    # ---- paths ----------------------------------------------------------
    def project_dir(self, project_id: int) -> Path:
        return self.root / f"project_{int(project_id)}"

    def path_for(self, project_id: int, stored_name: str) -> Path:
        base = self.project_dir(project_id).resolve()
        path = (base / stored_name).resolve()
        if base not in path.parents:
            raise UploadError("Invalid stored file path.")
        return path

    # ---- operations -----------------------------------------------------
    async def save(self, project_id: int, upload) -> StoredFile:
        """Persist a Starlette UploadFile. Raises UploadError on invalid input."""
        try:
            name, ext = self.validate_filename(getattr(upload, "filename", None))
            dest_dir = self.project_dir(project_id)
            dest_dir.mkdir(parents=True, exist_ok=True)
            stored_name = f"{uuid.uuid4().hex}{ext}"
            dest = dest_dir / stored_name
            size, sha = await stream_to_disk(upload, dest, self.max_bytes, name, self._limit_label())
        finally:
            close = getattr(upload, "close", None)
            if close is not None:
                await close()
        return StoredFile(
            original_name=name,
            stored_name=stored_name,
            content_type=getattr(upload, "content_type", None) or "application/octet-stream",
            size_bytes=size,
            sha256=sha,
        )

    @contextmanager
    def local_copy(self, project_id: int, stored_name: str, expected_sha256: str | None = None) -> Iterator[Path]:
        """Yield a local filesystem path for read-only analysis.

        Local mode analyses the stored file in place. The cloud backend implements the
        same interface by downloading to a private temporary file and removing it afterwards,
        so the analysis engine never depends on where files are kept.
        """
        yield self.path_for(project_id, stored_name)

    def exists(self, project_id: int, stored_name: str) -> bool:
        return self.path_for(project_id, stored_name).is_file()

    def download_response(self, project_id: int, stored_name: str, filename: str):
        from fastapi.responses import FileResponse
        return FileResponse(self.path_for(project_id, stored_name), filename=filename,
                            media_type="application/octet-stream")

    def delete(self, project_id: int, stored_name: str) -> None:
        self.path_for(project_id, stored_name).unlink(missing_ok=True)

    def delete_project_dir(self, project_id: int) -> None:
        shutil.rmtree(self.project_dir(project_id), ignore_errors=True)

    def _limit_label(self) -> str:
        mb = self.max_bytes / (1024 * 1024)
        return f"{mb:g} MB" if mb >= 1 else f"{self.max_bytes} byte"


async def stream_to_disk(upload, dest: Path, max_bytes: int, name: str, limit_label: str) -> tuple[int, str]:
    """Stream an upload to ``dest`` (created exclusively, mode 0600), hashing and size-limiting it.

    Shared by the local and cloud storage backends so both enforce identical limits.
    Returns (size, sha256). Removes the partial file on any failure.
    """
    digest = hashlib.sha256()
    size = 0
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
        with os.fdopen(fd, "wb") as out:
            while chunk := await upload.read(CHUNK_SIZE):
                size += len(chunk)
                if size > max_bytes:
                    raise UploadError(f"'{name}' is larger than the {limit_label} upload limit.")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise UploadError(f"'{name}' is empty.")
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return size, digest.hexdigest()


class LocalReportStore:
    """Generated PDF reports on the local filesystem (local mode)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def _path(self, project_id: int, filename: str) -> Path:
        base = (self.root / f"project_{int(project_id)}").resolve()
        path = (base / filename).resolve()
        if base not in path.parents:
            raise ValueError("Invalid report path.")
        return path

    @contextmanager
    def output_path(self, project_id: int, filename: str) -> Iterator[Path]:
        """Where the report generator writes the PDF. Local mode writes it in place."""
        path = self._path(project_id, filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        yield path

    def publish(self, project_id: int, filename: str, path: Path, sha256: str) -> None:
        """Called after the PDF is written. Nothing to do locally: it is already in place."""

    def download_response(self, project_id: int, filename: str):
        from fastapi import HTTPException
        from fastapi.responses import FileResponse
        path = self._path(project_id, filename)
        if not path.is_file():
            raise HTTPException(status_code=404, detail="The report file is missing from storage.")
        return FileResponse(path, filename=filename, media_type="application/pdf")

    def delete_project(self, project_id: int) -> None:
        shutil.rmtree(self.root / f"project_{int(project_id)}", ignore_errors=True)
