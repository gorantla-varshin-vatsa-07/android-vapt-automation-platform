"""File-processing service: runs read-only inspectors on stored files.

Inspectors are registered per file extension. Each one takes a path and returns
a JSON-serialisable dict, or raises ``ApkInspectionError``. Nothing here
executes, installs, or modifies the inspected file.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from app.services import apk_inspector, manifest_evidence
from app.services.apk_inspector import ApkInspectionError

InspectorFn = Callable[[Path], dict[str, Any]]


@dataclass(frozen=True)
class Inspector:
    name: str
    run: InspectorFn
    rejects_invalid: bool = False  # if it fails at upload time, the upload is rejected


@dataclass
class InspectionOutcome:
    inspector: str
    status: str  # "ok" | "failed"
    sha256: str | None
    metadata: dict[str, Any] | None
    error: str | None


def _apk_metadata(path: Path) -> dict[str, Any]:
    return apk_inspector.inspect_apk(path).to_dict()


DEFAULT_INSPECTORS: dict[str, tuple[Inspector, ...]] = {
    ".apk": (
        Inspector(apk_inspector.INSPECTOR_NAME, _apk_metadata, rejects_invalid=True),
        Inspector(manifest_evidence.INSPECTOR_NAME, manifest_evidence.inspect_manifest_security),
    ),
}


class FileProcessor:
    def __init__(self, inspectors: dict[str, tuple[Inspector, ...]] | None = None) -> None:
        self.inspectors = inspectors if inspectors is not None else DEFAULT_INSPECTORS

    @staticmethod
    def extension(filename: str) -> str:
        return Path(filename).suffix.lower()

    def inspectors_for(self, filename: str) -> tuple[Inspector, ...]:
        return self.inspectors.get(self.extension(filename), ())

    def supports(self, filename: str) -> bool:
        return bool(self.inspectors_for(filename))

    def get(self, filename: str, name: str) -> Inspector | None:
        return next((i for i in self.inspectors_for(filename) if i.name == name), None)

    def run_one(self, inspector: Inspector, path: Path, expected_sha256: str | None = None) -> InspectionOutcome:
        try:
            metadata = inspector.run(path)
        except ApkInspectionError as exc:
            return InspectionOutcome(inspector.name, "failed", None, None, str(exc))
        except Exception as exc:  # never let an inspector crash a request
            return InspectionOutcome(inspector.name, "failed", None, None,
                                     f"Unexpected inspection error: {type(exc).__name__}")
        sha = metadata.get("sha256")
        if expected_sha256 is not None:
            metadata["sha256_matches_upload"] = sha == expected_sha256
        return InspectionOutcome(inspector.name, "ok", sha, metadata, None)

    def process(self, filename: str, path: Path, expected_sha256: str | None = None) -> list[InspectionOutcome]:
        return [self.run_one(i, path, expected_sha256) for i in self.inspectors_for(filename)]
