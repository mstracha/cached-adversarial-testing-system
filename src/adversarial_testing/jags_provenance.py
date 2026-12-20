"""Verify the local Jags release candidate without resolving dependencies."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import importlib.resources
import importlib.util
import json
import platform
import re
import sys
import sysconfig
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from types import MappingProxyType, ModuleType
from typing import Final

_PACKAGE: Final = "gated_semantic_cache"
_MODULES: Final = (
    _PACKAGE,
    f"{_PACKAGE}.api",
    f"{_PACKAGE}.cache.exact_cache",
    f"{_PACKAGE}.cache.semantic_store",
    f"{_PACKAGE}.routing.classifier",
)
_IMPORT_LOCK = Lock()
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REQUIREMENT = re.compile(r"([a-z0-9][a-z0-9-]*)==([A-Za-z0-9.!+_]+) --hash=sha256:([0-9a-f]{64})")
_WHEEL_NAME = re.compile(
    r"([A-Za-z0-9_.]+)-([A-Za-z0-9.!+_]+)(?:-[0-9][A-Za-z0-9_]*)?"
    r"-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl"
)


class JagsIdentityError(RuntimeError):
    """The explicitly supplied wheelhouse or installed Jags identity could not be verified."""


@dataclass(frozen=True, slots=True)
class JagsWheelhouse:
    """The three explicit inputs for the local wheelhouse verification."""

    wheel: Path
    manifest: Path
    requirements: Path

    @classmethod
    def from_directory(cls, directory: Path) -> JagsWheelhouse:
        return cls(
            directory / "wheels" / load_jags_pin().filename,
            directory / "wheelhouse-manifest.json",
            directory / "offline-requirements.txt",
        )


@dataclass(frozen=True, slots=True)
class JagsPin:
    distribution: str
    version: str
    filename: str
    size_bytes: int
    wheel_sha256: str
    manifest_sha256: str
    manifest_schema: str
    requirements_sha256: str
    license_path: str
    license_sha256: str
    package_files: dict[str, str]
    python_implementation: str
    python_major_minor: tuple[int, ...]
    runtime_platform: str


def load_jags_pin() -> JagsPin:
    manifest = importlib.resources.files("adversarial_testing").joinpath(
        "model", "jags-artifact.json"
    )
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data["schema_version"] != "cached-ats/jags-artifact/1":
        raise JagsIdentityError("Unsupported Jags provenance manifest")
    return JagsPin(
        distribution=data["distribution"],
        version=data["version"],
        filename=data["wheel"]["filename"],
        size_bytes=data["wheel"]["size_bytes"],
        wheel_sha256=data["wheel"]["sha256"],
        manifest_sha256=data["wheelhouse_manifest_sha256"],
        manifest_schema=data["wheelhouse_manifest_schema"],
        requirements_sha256=data["offline_requirements_sha256"],
        license_path=data["license"]["path"],
        license_sha256=data["license"]["sha256"],
        package_files=data["package_files"],
        python_implementation=data["runtime_target"]["python_implementation"],
        python_major_minor=tuple(data["runtime_target"]["python_major_minor"]),
        runtime_platform=data["runtime_target"]["platform"],
    )


def _file_sha256(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as error:
        raise JagsIdentityError(f"Cannot read Jags artifact file: {path.name}") from error


def _local_file(supplied: Path, expected: Path) -> Path:
    if (
        supplied.name != expected.name
        or supplied.is_symlink()
        or supplied.resolve() != expected
        or not expected.is_file()
    ):
        raise JagsIdentityError(f"Expected local wheelhouse file: {expected.name}")
    return expected


def _verify_file(path: Path, digest: str, size: int) -> None:
    try:
        actual_size = path.stat().st_size
    except OSError as error:
        raise JagsIdentityError(f"Cannot read Jags wheelhouse file: {path.name}") from error
    if actual_size != size or _file_sha256(path) != digest:
        raise JagsIdentityError(f"Jags wheelhouse file has the wrong SHA-256 or size: {path.name}")


def _pinned_text(path: Path, digest: str, maximum: int) -> str:
    try:
        with path.open("rb") as stream:
            data = stream.read(maximum + 1)
        if len(data) > maximum or hashlib.sha256(data).hexdigest() != digest:
            raise JagsIdentityError(
                f"Jags wheelhouse input has the wrong pinned SHA-256: {path.name}"
            )
        return data.decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise JagsIdentityError(f"Cannot read Jags wheelhouse input: {path.name}") from error


def verify_jags_bundle(bundle: JagsWheelhouse) -> JagsPin:
    """Verify every binary and exact hash requirement before an offline installation."""
    pin = load_jags_pin()
    directory = bundle.manifest.parent.resolve()
    wheels = directory / "wheels"
    if wheels.resolve() != wheels or not wheels.is_dir():
        raise JagsIdentityError("Expected a local wheels directory inside the supplied wheelhouse")
    manifest = _local_file(bundle.manifest, directory / "wheelhouse-manifest.json")
    requirements = _local_file(bundle.requirements, directory / "offline-requirements.txt")
    _local_file(bundle.wheel, wheels / pin.filename)
    try:
        data = json.loads(_pinned_text(manifest, pin.manifest_sha256, 1024 * 1024))
    except ValueError as error:
        raise JagsIdentityError("Invalid Jags wheelhouse manifest JSON") from error
    if (
        not isinstance(data, dict)
        or data.get("schema") != pin.manifest_schema
        or data.get("status") != "wheelhouse_verified"
        or not isinstance(data.get("artifacts"), list)
        or not 1 <= len(data["artifacts"]) <= 128
    ):
        raise JagsIdentityError("Unsupported Jags wheelhouse manifest")

    expected: dict[str, tuple[str, str]] = {}
    files: dict[str, tuple[str, int]] = {}
    for artifact in data["artifacts"]:
        if not isinstance(artifact, dict):
            raise JagsIdentityError("Invalid Jags wheelhouse artifact")
        name = artifact.get("name")
        version = artifact.get("version")
        filename = artifact.get("filename")
        digest = artifact.get("sha256")
        size = artifact.get("size_bytes")
        parsed = _WHEEL_NAME.fullmatch(filename) if isinstance(filename, str) else None
        if (
            parsed is None
            or not isinstance(filename, str)
            or not isinstance(name, str)
            or not isinstance(version, str)
            or re.sub(r"[-_.]+", "-", parsed[1]).lower() != name
            or parsed[2] != version
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or type(size) is not int
            or not 1 <= size <= 1024 * 1024 * 1024
            or name in expected
            or filename in files
        ):
            raise JagsIdentityError("Invalid or duplicate binary in the Jags wheelhouse manifest")
        expected[name] = (version, digest)
        files[filename] = (digest, size)
    if expected.get(pin.distribution) != (pin.version, pin.wheel_sha256) or files.get(
        pin.filename
    ) != (pin.wheel_sha256, pin.size_bytes):
        raise JagsIdentityError("Jags wheelhouse manifest differs from the pinned Jags wheel")

    listed: dict[str, tuple[str, str]] = {}
    for line in _pinned_text(requirements, pin.requirements_sha256, 128 * 1024).splitlines():
        match = _REQUIREMENT.fullmatch(line)
        if match is None or match[1] in listed:
            raise JagsIdentityError("Invalid or duplicate offline Jags hash requirement")
        listed[match[1]] = (match[2], match[3])
    if listed != expected:
        raise JagsIdentityError(
            "Offline Jags hash requirements differ from the wheelhouse manifest"
        )
    if {path.name for path in wheels.iterdir()} != files.keys():
        raise JagsIdentityError("Jags wheelhouse contains missing or extra files")
    for filename, (digest, size) in files.items():
        path = wheels / filename
        _verify_file(_local_file(path, path), digest, size)
    return pin


def _installed_root(pin: JagsPin) -> Path:
    try:
        distribution = importlib.metadata.distribution(pin.distribution)
    except importlib.metadata.PackageNotFoundError as error:
        raise JagsIdentityError("Pinned Jags dependency is not installed") from error
    if distribution.version != pin.version:
        raise JagsIdentityError("Installed Jags version differs from the pin")
    location = distribution.locate_file("")
    if not isinstance(location, Path):
        raise JagsIdentityError("Jags distribution must be installed as local files")
    root = location.resolve()
    if root != Path(sysconfig.get_path("purelib")).resolve():
        raise JagsIdentityError("Jags distribution is outside the active environment")
    package = root / _PACKAGE
    actual_files = {
        path.relative_to(root).as_posix()
        for path in package.rglob("*")
        if path.is_file() and not (path.suffix == ".pyc" and path.parent.name == "__pycache__")
    }
    if actual_files != pin.package_files.keys():
        raise JagsIdentityError("Installed Jags package inventory differs from the pinned wheel")
    for name, digest in (*pin.package_files.items(), (pin.license_path, pin.license_sha256)):
        path = root / name
        if path.resolve() != path or _file_sha256(path) != digest:
            raise JagsIdentityError(f"Installed Jags bytes differ from the pinned wheel: {name}")
    return root


def _import_verified_modules(pin: JagsPin, root: Path) -> Mapping[str, ModuleType]:
    modules: dict[str, ModuleType] = {}
    for name in _MODULES:
        stem = name.replace(".", "/")
        relative = f"{stem}/__init__.py" if name == _PACKAGE else f"{stem}.py"
        expected = root / relative
        try:
            spec = importlib.util.find_spec(name)
            if (
                spec is None
                or spec.origin is None
                or Path(spec.origin).resolve() != expected
                or relative not in pin.package_files
            ):
                raise JagsIdentityError(f"Jags import origin differs from the pinned wheel: {name}")
            module = importlib.import_module(name)
        except (ImportError, OSError, ValueError) as error:
            raise JagsIdentityError(f"Cannot load pinned Jags module: {name}") from error
        if module.__file__ is None or Path(module.__file__).resolve() != expected:
            raise JagsIdentityError(f"Loaded Jags origin differs from the pinned wheel: {name}")
        modules[name] = module
    return MappingProxyType(modules)


class VerifiedJagsRuntime:
    """Bind a fresh, verified import once and share it across local cache compositions."""

    def __init__(self, bundle: JagsWheelhouse) -> None:
        self.pin = verify_jags_bundle(bundle)
        if (
            platform.python_implementation() != self.pin.python_implementation
            or sys.version_info[:2] != self.pin.python_major_minor
            or sysconfig.get_platform() != self.pin.runtime_platform
        ):
            raise JagsIdentityError(
                "Jags runtime must match the qualified CPython 3.12 Windows x64 target"
            )
        with _IMPORT_LOCK:
            if any(name == _PACKAGE or name.startswith(f"{_PACKAGE}.") for name in sys.modules):
                raise JagsIdentityError(
                    "Preloaded Jags modules are forbidden before verified import"
                )
            root = _installed_root(self.pin)
            self._modules = _import_verified_modules(self.pin, root)

    @property
    def modules(self) -> Mapping[str, ModuleType]:
        if any(sys.modules.get(name) is not module for name, module in self._modules.items()):
            raise JagsIdentityError("A verified Jags module binding has changed")
        return self._modules


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="Path to the verified local Jags wheel")
    parser.add_argument(
        "wheelhouse_manifest", type=Path, help="Path to the pinned wheelhouse manifest"
    )
    parser.add_argument(
        "offline_requirements", type=Path, help="Path to the pinned hash requirements"
    )
    parser.add_argument(
        "--installed", action="store_true", help="Also verify active package origins"
    )
    args = parser.parse_args()
    try:
        bundle = JagsWheelhouse(args.wheel, args.wheelhouse_manifest, args.offline_requirements)
        pin = VerifiedJagsRuntime(bundle).pin if args.installed else verify_jags_bundle(bundle)
    except (JagsIdentityError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "status": "verified",
                "name": pin.distribution,
                "version": pin.version,
                "wheel_sha256": pin.wheel_sha256,
                "wheelhouse_manifest_sha256": pin.manifest_sha256,
                "offline_requirements_sha256": pin.requirements_sha256,
                "verified_installed": args.installed,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
