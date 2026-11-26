"""Atomic installation of certificate bundles.

A bundle is a directory of files (for example cert.pem, key.pem and ca.pem)
published as <directory>/<name>. The name is a symbolic link that is
replaced in one rename, so readers never see a half-written bundle and
always see files that belong together.
"""

import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar, Dict, Optional


@dataclass(frozen=True)
class Store:
    directory: Path

    KEEP: ClassVar[int] = 2

    def path(self, bundle: str, name: str) -> Path:
        return self.directory / bundle / name

    def read(self, bundle: str, name: str) -> Optional[bytes]:
        try:
            return self.path(bundle, name).read_bytes()
        except FileNotFoundError:
            return None

    def exists(self, bundle: str) -> bool:
        return (self.directory / bundle).is_dir()

    def prepare(self) -> None:
        """Creates the directory and removes leftovers of an interrupted install."""
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o755)
        for leftover in self.directory.glob(".tmp.*"):
            shutil.rmtree(leftover, ignore_errors=True)

    def install(self, bundle: str, files: Dict[str, bytes]) -> None:
        self.prepare()
        target = f".{bundle}.{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
        staging = Path(tempfile.mkdtemp(prefix=".tmp.", dir=self.directory))
        for name, content in files.items():
            descriptor = os.open(staging / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as file:
                file.write(content)
                file.flush()
                os.fsync(file.fileno())
        os.chmod(staging, 0o700)
        staging.rename(self.directory / target)
        link = self.directory / f".{bundle}.link"
        try:
            link.unlink()
        except FileNotFoundError:
            pass
        link.symlink_to(target)
        published = self.directory / bundle
        if published.is_dir() and not published.is_symlink():
            # A plain directory (for example created by a bind mount) cannot be
            # replaced by a rename; move it aside so the link can take its place.
            published.rename(self.directory / f".{bundle}.{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}.old")
        link.replace(published)
        for old in sorted(self.directory.glob(f".{bundle}.[0-9]*"))[:-self.KEEP]:
            shutil.rmtree(old, ignore_errors=True)
