"""
Stage 1 dataset tooling for CTU-IDSEVAL-6 (Zeek conn.log telemetry + ground-truth separation).

Provides:
- Immutable metadata specifications for the 4 permitted CTU-IDSEVAL-6 Zenodo files
  (explicitly excluding ``pcap.zip``)
- Streaming MD5/SHA-256 verification (``verify_file_checksums``)
- Hardened ZIP extraction with path-traversal, symlink, and streaming-byte bounds
  (``safe_extract_zip``)
- Dual-format Zeek ASCII TSV and Zeek JSONL streaming parser that strictly strips
  ``label`` / ``detailedlabel`` BEFORE constructing V2 ``ZeekConnectionObservation`` records
- Separate JSONL ground-truth manifest writer/loader keyed by ``observation_id``
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path, PureWindowsPath
import re
import stat
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Set, Tuple, Union
import zipfile

from src.ingestion.community_id import resolve_community_id
from src.ingestion.v2_models import (
    ZeekConnectionObservation,
    add_exact_decimals,
    canonicalize_event_timestamp,
    compute_observation_id,
    compute_v2_flow_key,
    scoped_ip_id,
)
from src.ingestion.zeek_conn_parser import (
    MAX_LOGGED_WARNINGS,
    MAX_SAMPLE_ERRORS,
    _SUPPORTED_TRANSPORT_PROTOS,
    _parse_non_negative_decimal,
    _parse_non_negative_int,
    _parse_optional_bool,
    _parse_optional_str,
    _parse_port,
    _parse_zeek_timestamp,
    _validate_parser_config,
)

logger = logging.getLogger(__name__)

CTU_IDSEVAL_6_DOI = "10.5281/zenodo.21027042"
CTU_IDSEVAL_6_LICENSE = "CC BY 4.0"
CTU_IDSEVAL_6_PUBLICATION_DATE = "2026-06-29"
CTU_IDSEVAL_6_EXCLUDED_FILES = frozenset({"pcap.zip"})

_HASH_CHUNK_BYTES = 65_536
_ZIP_STREAM_CHUNK_BYTES = 65_536
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_MD5_HEX_RE = re.compile(r"^[0-9a-f]{32}$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

# Strict telemetry allowlist — evaluation label fields are NEVER in this set.
TELEMETRY_ALLOWED_COLUMNS = frozenset(
    {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "local_orig",
        "local_resp",
        "missed_bytes",
        "history",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
        "community_id",
    }
)

_LABEL_COLUMN_NAMES = frozenset({"label"})
_DETAILED_LABEL_COLUMN_NAMES = frozenset({"detailedlabel", "detailed-label", "detailed_label"})
_ALL_GROUND_TRUTH_COLUMN_NAMES = _LABEL_COLUMN_NAMES | _DETAILED_LABEL_COLUMN_NAMES


@dataclass(frozen=True)
class DatasetFileSpec:
    """Provenance and integrity specification for one permitted external dataset file."""

    filename: str
    size_bytes: int
    md5: str
    doi: str = CTU_IDSEVAL_6_DOI
    license: str = CTU_IDSEVAL_6_LICENSE
    publication_date: str = CTU_IDSEVAL_6_PUBLICATION_DATE
    download_url: str = ""

    def __post_init__(self) -> None:
        if not self.filename or not self.filename.strip():
            raise ValueError("DatasetFileSpec.filename must be non-empty")
        if self.filename in CTU_IDSEVAL_6_EXCLUDED_FILES:
            raise ValueError(f"File '{self.filename}' is explicitly excluded from ingestion")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int) or self.size_bytes < 0:
            raise ValueError(f"DatasetFileSpec.size_bytes must be a non-negative int, got {self.size_bytes!r}")
        if not _MD5_HEX_RE.fullmatch(self.md5.lower()):
            raise ValueError(f"DatasetFileSpec.md5 must be a 32-char lowercase hex string, got {self.md5!r}")


CTU_IDSEVAL_6_SPECS: Mapping[str, DatasetFileSpec] = MappingProxyType(
    {
        "README.md": DatasetFileSpec(
            filename="README.md",
            size_bytes=2868,
            md5="3dad0e775de07f8854f7f5d01c795cfb",
            doi=CTU_IDSEVAL_6_DOI,
            license=CTU_IDSEVAL_6_LICENSE,
            publication_date=CTU_IDSEVAL_6_PUBLICATION_DATE,
            download_url="https://zenodo.org/records/21027042/files/README.md?download=1",
        ),
        "CTU-IDSEVAL-6-summary.csv": DatasetFileSpec(
            filename="CTU-IDSEVAL-6-summary.csv",
            size_bytes=519,
            md5="e408b8431e38428e8f9dfd0538986254",
            doi=CTU_IDSEVAL_6_DOI,
            license=CTU_IDSEVAL_6_LICENSE,
            publication_date=CTU_IDSEVAL_6_PUBLICATION_DATE,
            download_url="https://zenodo.org/records/21027042/files/CTU-IDSEVAL-6-summary.csv?download=1",
        ),
        "labels.zip": DatasetFileSpec(
            filename="labels.zip",
            size_bytes=17486,
            md5="a017b6f47fe0603595cec7d643f7e4a2",
            doi=CTU_IDSEVAL_6_DOI,
            license=CTU_IDSEVAL_6_LICENSE,
            publication_date=CTU_IDSEVAL_6_PUBLICATION_DATE,
            download_url="https://zenodo.org/records/21027042/files/labels.zip?download=1",
        ),
        "zeek.zip": DatasetFileSpec(
            filename="zeek.zip",
            size_bytes=7291205,
            md5="33b57c813053eed12ec3738b65f27ef0",
            doi=CTU_IDSEVAL_6_DOI,
            license=CTU_IDSEVAL_6_LICENSE,
            publication_date=CTU_IDSEVAL_6_PUBLICATION_DATE,
            download_url="https://zenodo.org/records/21027042/files/zeek.zip?download=1",
        ),
    }
)


@dataclass(frozen=True)
class GroundTruthRecord:
    """Separated evaluation-only ground-truth label keyed by V2 ``observation_id``."""

    capture_id: str
    observation_id: str
    raw_label: Optional[str]
    normalized_label: str
    detailed_label: Optional[str]
    line_no: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "observation_id": self.observation_id,
            "raw_label": self.raw_label,
            "normalized_label": self.normalized_label,
            "detailed_label": self.detailed_label,
            "line_no": self.line_no,
        }


@dataclass(frozen=True)
class DatasetParseSummary:
    """Deterministic parsing summary for a labeled Zeek conn.log capture."""

    capture_id: str
    format_detected: str
    total_raw_records: int
    valid_records: int
    skipped_records: int
    label_counts: Dict[str, int]
    warning_counts: Dict[str, int]
    sample_errors: Tuple[str, ...]


def normalize_ground_truth_label(raw_label: Optional[str]) -> str:
    """Map raw CTU-IDSEVAL-6 labels into canonical evaluation classes.

    - ``Benign`` -> ``BENIGN``
    - ``Malicious`` -> ``MALICIOUS``
    - ``Background`` -> ``UNKNOWN``
    - Any missing/other value -> ``UNKNOWN``
    """
    if raw_label is None or not isinstance(raw_label, str):
        return "UNKNOWN"
    cleaned = raw_label.strip().lower()
    if cleaned == "benign":
        return "BENIGN"
    if cleaned == "malicious":
        return "MALICIOUS"
    if cleaned == "background":
        return "UNKNOWN"
    return "UNKNOWN"


def verify_file_checksums(path: Union[str, os.PathLike[str]], expected_md5: str) -> Dict[str, Any]:
    """Compute MD5 and SHA-256 checksums for ``path`` and verify against ``expected_md5``.

    Raises:
        FileNotFoundError: If ``path`` does not exist.
        ValueError: If ``path`` is not a file, ``expected_md5`` is malformed, or MD5 differs.
    """
    if not isinstance(expected_md5, str) or not _MD5_HEX_RE.fullmatch(expected_md5.strip().lower()):
        raise ValueError(f"expected_md5 must be a 32-character hex MD5 digest, got {expected_md5!r}")
    norm_expected = expected_md5.strip().lower()

    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"Expected a regular file for checksum verification: {file_path}")

    md5_hasher = hashlib.md5()
    sha256_hasher = hashlib.sha256()
    size_bytes = 0

    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            size_bytes += len(chunk)
            md5_hasher.update(chunk)
            sha256_hasher.update(chunk)

    computed_md5 = md5_hasher.hexdigest()
    computed_sha256 = sha256_hasher.hexdigest()

    if computed_md5 != norm_expected:
        raise ValueError(
            f"MD5 checksum mismatch for '{file_path.name}': "
            f"expected {norm_expected}, got {computed_md5}"
        )

    return {
        "path": str(file_path),
        "size_bytes": size_bytes,
        "md5": computed_md5,
        "sha256": computed_sha256,
        "md5_verified": True,
    }


def _validate_zip_member_path(member_name: str, dest_root: Path, *, is_dir: bool = False) -> Path:
    """Validate a ZIP member path against traversal, absolute paths, and Windows drive letters."""
    if not isinstance(member_name, str) or not member_name:
        raise ValueError("ZIP archive contains an empty member name")
    if "\x00" in member_name:
        raise ValueError(f"ZIP archive member contains NUL byte: {member_name!r}")

    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise ValueError(f"ZIP archive member uses absolute path: {member_name!r}")
    if _DRIVE_PREFIX_RE.match(normalized) or PureWindowsPath(member_name).drive:
        raise ValueError(f"ZIP archive member uses Windows drive letter: {member_name!r}")

    parts = [p for p in normalized.split("/") if p != ""]
    if any(part == ".." for part in parts):
        raise ValueError(f"ZIP archive member contains parent traversal ('..'): {member_name!r}")
    if any(":" in part for part in parts):
        raise ValueError(f"ZIP archive member contains prohibited ':' segment: {member_name!r}")

    target = (dest_root.joinpath(*parts)).resolve()
    try:
        target.relative_to(dest_root)
    except ValueError as exc:
        raise ValueError(
            f"ZIP archive member escapes destination directory: {member_name!r}"
        ) from exc

    if not is_dir and (target == dest_root or not parts or all(part == "." for part in parts)):
        raise ValueError(
            f"ZIP archive non-directory member resolves to destination root: {member_name!r}"
        )

    return target


def safe_extract_zip(
    zip_path: Union[str, os.PathLike[str]],
    dest_dir: Union[str, os.PathLike[str]],
    *,
    max_files: int = 100,
    max_single_file_bytes: int = 100_000_000,
    max_total_bytes: int = 150_000_000,
) -> List[Path]:
    """Safely extract a ZIP archive with path-traversal, symlink, and streaming-size guards.

    Pre-validates all archive member headers (paths, symlinks, special modes, file count,
    and path collisions) BEFORE writing any files to disk, then enforces per-file and
    cumulative uncompressed byte limits by counting actual bytes streamed from the archive
    rather than trusting ZIP header metadata alone.
    """
    for param_name, param_val in (
        ("max_files", max_files),
        ("max_single_file_bytes", max_single_file_bytes),
        ("max_total_bytes", max_total_bytes),
    ):
        if isinstance(param_val, bool) or not isinstance(param_val, int) or param_val <= 0:
            raise ValueError(f"{param_name} must be a positive integer, got {param_val!r}")

    archive_path = Path(zip_path)
    if not archive_path.exists():
        raise FileNotFoundError(f"ZIP archive not found: {archive_path}")
    if not archive_path.is_file():
        raise ValueError(f"ZIP path is not a regular file: {archive_path}")

    dest_root = Path(dest_dir).resolve()

    extracted_paths: List[Path] = []
    total_bytes = 0

    with zipfile.ZipFile(archive_path, "r") as zf:
        # Phase 1: Pre-validate ALL entries before creating directories or writing any file.
        validated_entries: List[Tuple[zipfile.ZipInfo, Path]] = []
        planned_file_count = 0
        planned_dir_paths: Set[Path] = set()
        planned_file_paths: Set[Path] = set()

        for info in zf.infolist():
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"ZIP archive contains prohibited symlink entry: {info.filename!r}")
            file_type = stat.S_IFMT(mode)
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError(
                    f"ZIP archive contains prohibited special file mode {oct(file_type)}: {info.filename!r}"
                )

            is_dir_entry = info.is_dir() or file_type == stat.S_IFDIR
            target_path = _validate_zip_member_path(info.filename, dest_root, is_dir=is_dir_entry)

            if is_dir_entry:
                if target_path in planned_file_paths:
                    raise ValueError(
                        f"ZIP archive directory collides with file entry: {info.filename!r}"
                    )
                planned_dir_paths.add(target_path)
            else:
                planned_file_count += 1
                if planned_file_count > max_files:
                    raise ValueError(
                        f"ZIP archive exceeds maximum allowed file count ({max_files})"
                    )
                if target_path in planned_dir_paths:
                    raise ValueError(
                        f"ZIP archive file collides with directory entry: {info.filename!r}"
                    )
                planned_file_paths.add(target_path)

            validated_entries.append((info, target_path))

        # Phase 2: Extract validated entries with streaming byte-bound enforcement.
        dest_root.mkdir(parents=True, exist_ok=True)
        for info, target_path in validated_entries:
            mode = info.external_attr >> 16
            if info.is_dir() or stat.S_IFMT(mode) == stat.S_IFDIR:
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            # Re-verify no symlink was traversed along target parent path
            resolved_parent = target_path.parent.resolve()
            try:
                resolved_parent.relative_to(dest_root)
            except ValueError as exc:
                raise ValueError(
                    f"ZIP archive target parent escapes destination directory: {info.filename!r}"
                ) from exc

            file_bytes = 0
            try:
                with zf.open(info, "r") as src_stream, target_path.open("wb") as dst_stream:
                    while True:
                        chunk = src_stream.read(_ZIP_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        file_bytes += len(chunk)
                        if file_bytes > max_single_file_bytes:
                            raise ValueError(
                                f"ZIP archive member '{info.filename}' exceeds max_single_file_bytes "
                                f"({max_single_file_bytes})"
                            )
                        total_bytes += len(chunk)
                        if total_bytes > max_total_bytes:
                            raise ValueError(
                                f"ZIP archive exceeds max_total_bytes ({max_total_bytes})"
                            )
                        dst_stream.write(chunk)
            except Exception:
                if target_path.exists():
                    try:
                        target_path.unlink()
                    except OSError:
                        pass
                raise

            extracted_paths.append(target_path)

    return sorted(extracted_paths)


def _decode_zeek_separator(raw_sep: str) -> str:
    """Decode Zeek ASCII ``#separator`` header escapes (e.g. ``\\x09`` -> ``\\t``)."""
    def _replace_hex(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    decoded = _HEX_ESCAPE_RE.sub(_replace_hex, raw_sep)
    return decoded if decoded else "\t"


def _parse_tsv_bool(raw_val: Any) -> Tuple[Optional[bool], bool]:
    """Parse Zeek boolean values supporting JSON booleans and Zeek ASCII T/F."""
    if raw_val is None:
        return None, True
    if isinstance(raw_val, bool):
        return raw_val, True
    if isinstance(raw_val, str):
        cleaned = raw_val.strip()
        if not cleaned:
            return None, True
        if cleaned in ("T", "true", "True"):
            return True, True
        if cleaned in ("F", "false", "False"):
            return False, True
    return _parse_optional_bool(raw_val)


def _emit_ground_truth(
    sink: Union[List[GroundTruthRecord], Callable[[GroundTruthRecord], Any]],
    record: GroundTruthRecord,
) -> None:
    if callable(sink):
        sink(record)
    elif isinstance(sink, list):
        sink.append(record)
    else:
        raise TypeError("ground_truth_sink must be a callable, a list, or None")


def _default_ctu_routing_domain_id(capture_id: str) -> str:
    """Derive default CTU routing_domain_id without doubling an existing 'ctu-idseval-6-' prefix.

    Impact note (Phase 6B-1):
    Because ``routing_domain_id`` feeds ``src_scoped_id``, ``dst_scoped_id``, ``flow_key``, and
    ``observation_id``, normalizing double-prefixed CTU capture IDs (e.g.,
    ``ctu-idseval-6-benign-user-traffic-1``) changes derived identities for those captures
    relative to pre-6B-1 double-prefixed runs. Existing ground-truth manifests on disk are
    NEVER silently migrated; callers joining against legacy manifests must pass explicit
    ``routing_domain_id`` or regenerate the manifest explicitly.
    """
    cleaned = capture_id.strip()
    if not cleaned:
        raise ValueError("capture_id must be a non-empty string")
    prefix = "ctu-idseval-6-"
    if cleaned.lower().startswith(prefix):
        return cleaned
    return f"{prefix}{cleaned}"


class ZeekLabeledConnStream:
    """Dual-format (Zeek ASCII TSV + Zeek JSONL) streaming parser with strict label stripping.

    Ground-truth columns (``label``, ``detailedlabel`` / ``detailed-label``) are removed
    BEFORE constructing V2 ``ZeekConnectionObservation`` instances. Only when an explicit
    ``ground_truth_sink`` is supplied are separated ``GroundTruthRecord`` items emitted.
    """

    def __init__(
        self,
        lines: Iterable[str],
        *,
        capture_id: str,
        routing_domain_id: Optional[str] = None,
        sensor_id: Optional[str] = None,
        source_provenance: Optional[str] = None,
        community_id_seed: int = 0,
        ground_truth_sink: Optional[Union[List[GroundTruthRecord], Callable[[GroundTruthRecord], Any]]] = None,
        close_resource: Optional[Any] = None,
    ) -> None:
        if not isinstance(capture_id, str) or not capture_id.strip():
            raise ValueError("capture_id must be a non-empty string")
        self._capture_id = capture_id.strip()

        eff_domain = (
            routing_domain_id
            if routing_domain_id is not None
            else _default_ctu_routing_domain_id(self._capture_id)
        )
        eff_sensor = sensor_id if sensor_id is not None else self._capture_id
        eff_prov = source_provenance if source_provenance is not None else f"ctu-idseval-6:{self._capture_id}"

        (
            self._sensor_id,
            self._routing_domain_id,
            self._source_provenance,
            self._community_id_seed,
        ) = _validate_parser_config(
            sensor_id=eff_sensor,
            routing_domain_id=eff_domain,
            source_provenance=eff_prov,
            community_id_seed=community_id_seed,
        )

        if ground_truth_sink is not None and not (callable(ground_truth_sink) or isinstance(ground_truth_sink, list)):
            raise TypeError("ground_truth_sink must be a callable, a list, or None")

        self._lines = lines
        self._ground_truth_sink = ground_truth_sink
        self._close_resource = close_resource

        self._format_detected = "empty"
        self._total_raw_records = 0
        self._valid_records = 0
        self._skipped_records = 0
        self._label_counts: Dict[str, int] = {}
        self._warning_counts: Dict[str, int] = {}
        self._sample_errors: List[str] = []
        self._logged_warnings = 0
        self._warning_log_suppressed = False
        self._closed = False

    @property
    def summary(self) -> DatasetParseSummary:
        """Return a snapshot ``DatasetParseSummary`` of records processed so far."""
        return DatasetParseSummary(
            capture_id=self._capture_id,
            format_detected=self._format_detected,
            total_raw_records=self._total_raw_records,
            valid_records=self._valid_records,
            skipped_records=self._skipped_records,
            label_counts=dict(self._label_counts),
            warning_counts=dict(self._warning_counts),
            sample_errors=tuple(self._sample_errors),
        )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self._close_resource is not None:
                self._close_resource.close()

    def __enter__(self) -> "ZeekLabeledConnStream":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _record_warning(self, reason: str, detail: str) -> None:
        self._warning_counts[reason] = self._warning_counts.get(reason, 0) + 1
        if len(self._sample_errors) < MAX_SAMPLE_ERRORS:
            self._sample_errors.append(f"{reason}: {detail}")
        if self._logged_warnings < MAX_LOGGED_WARNINGS:
            self._logged_warnings += 1
            logger.warning("CTU Zeek labeled conn parse warning [%s]: %s", reason, detail)
        elif not self._warning_log_suppressed:
            self._warning_log_suppressed = True
            logger.warning(
                "CTU Zeek labeled conn warning limit (%d) reached; suppressing further logs",
                MAX_LOGGED_WARNINGS,
            )

    @staticmethod
    def _strip_labels_and_filter_telemetry(
        raw_entry: Mapping[str, Any],
    ) -> Tuple[Dict[str, Any], Optional[str], Optional[str]]:
        """Separate ground-truth labels from telemetry columns BEFORE observation construction."""
        raw_label: Optional[str] = None
        detailed_label: Optional[str] = None
        telemetry: Dict[str, Any] = {}

        for key, value in raw_entry.items():
            key_lower = key.strip().lower()
            if key_lower in _LABEL_COLUMN_NAMES:
                if value is not None:
                    text = str(value).strip()
                    raw_label = text if text else None
                continue
            if key_lower in _DETAILED_LABEL_COLUMN_NAMES:
                if value is not None:
                    text = str(value).strip()
                    detailed_label = text if text else None
                continue
            if key in TELEMETRY_ALLOWED_COLUMNS:
                telemetry[key] = value

        return telemetry, raw_label, detailed_label

    def _build_observation(
        self,
        telemetry: Mapping[str, Any],
        line_no: int,
    ) -> Optional[ZeekConnectionObservation]:
        """Build a V2 ``ZeekConnectionObservation`` strictly from telemetry-only columns."""
        # 1. Required timestamp ('ts') with lossless Decimal precision
        raw_ts = telemetry.get("ts")
        if raw_ts is None or (isinstance(raw_ts, str) and not raw_ts.strip()):
            self._record_warning("missing_timestamp", f"Line {line_no} missing required 'ts'")
            return None

        start_ts, start_epoch, ts_for_identity = _parse_zeek_timestamp(raw_ts)
        if start_ts is None or ts_for_identity is None:
            self._record_warning("invalid_timestamp", f"Line {line_no} has invalid 'ts': {raw_ts!r}")
            return None

        # 2. Required native Zeek UID ('uid')
        raw_uid = telemetry.get("uid")
        if raw_uid is None or (isinstance(raw_uid, str) and not raw_uid.strip()):
            self._record_warning("missing_uid", f"Line {line_no} missing required 'uid'")
            return None
        if not isinstance(raw_uid, str):
            self._record_warning("invalid_uid", f"Line {line_no} has non-string 'uid': {raw_uid!r}")
            return None
        zeek_uid = raw_uid.strip()

        # 3. Required IP endpoints ('id.orig_h', 'id.resp_h')
        raw_src_ip = telemetry.get("id.orig_h")
        raw_dst_ip = telemetry.get("id.resp_h")
        if (
            raw_src_ip is None
            or raw_dst_ip is None
            or (isinstance(raw_src_ip, str) and not raw_src_ip.strip())
            or (isinstance(raw_dst_ip, str) and not raw_dst_ip.strip())
        ):
            self._record_warning("missing_ip", f"Line {line_no} missing required 'id.orig_h' or 'id.resp_h'")
            return None

        if not isinstance(raw_src_ip, str):
            self._record_warning("invalid_src_ip", f"Line {line_no} has non-string 'id.orig_h': {raw_src_ip!r}")
            return None
        try:
            src_ip_obj = ipaddress.ip_address(raw_src_ip.strip())
        except ValueError:
            self._record_warning("invalid_src_ip", f"Line {line_no} has invalid 'id.orig_h': '{raw_src_ip}'")
            return None

        if not isinstance(raw_dst_ip, str):
            self._record_warning("invalid_dst_ip", f"Line {line_no} has non-string 'id.resp_h': {raw_dst_ip!r}")
            return None
        try:
            dst_ip_obj = ipaddress.ip_address(raw_dst_ip.strip())
        except ValueError:
            self._record_warning("invalid_dst_ip", f"Line {line_no} has invalid 'id.resp_h': '{raw_dst_ip}'")
            return None

        if src_ip_obj.version != dst_ip_obj.version:
            self._record_warning(
                "mismatched_ip_version",
                f"Line {line_no} mismatched IP versions: IPv{src_ip_obj.version} -> IPv{dst_ip_obj.version}",
            )
            return None

        canonical_src = str(src_ip_obj)
        canonical_dst = str(dst_ip_obj)

        # 4. Required transport protocol ('proto')
        raw_proto = telemetry.get("proto")
        if raw_proto is None or (isinstance(raw_proto, str) and not raw_proto.strip()):
            self._record_warning("missing_protocol", f"Line {line_no} missing required 'proto'")
            return None
        if not isinstance(raw_proto, str):
            self._record_warning("invalid_protocol", f"Line {line_no} has non-string 'proto': {raw_proto!r}")
            return None

        protocol = raw_proto.strip().upper()
        is_supported_proto = protocol in _SUPPORTED_TRANSPORT_PROTOS
        if not is_supported_proto:
            self._record_warning(
                "unsupported_protocol",
                f"Line {line_no} has unsupported transport protocol '{protocol}'",
            )

        # 5. Optional transport ports
        src_port, src_port_ok = _parse_port(telemetry.get("id.orig_p"))
        if not src_port_ok:
            self._record_warning("invalid_src_port", f"Line {line_no} has invalid 'id.orig_p': {telemetry.get('id.orig_p')!r}")
            return None

        dst_port, dst_port_ok = _parse_port(telemetry.get("id.resp_p"))
        if not dst_port_ok:
            self._record_warning("invalid_dst_port", f"Line {line_no} has invalid 'id.resp_p': {telemetry.get('id.resp_p')!r}")
            return None

        # 6. Optional duration & derived end_epoch
        duration: Optional[Decimal] = None
        end_epoch: Optional[Decimal] = None
        end_ts: Optional[str] = None
        raw_duration = telemetry.get("duration")
        if raw_duration is not None and not (isinstance(raw_duration, str) and not raw_duration.strip()):
            parsed_dur = _parse_non_negative_decimal(raw_duration)
            if parsed_dur is None:
                self._record_warning("invalid_duration", f"Line {line_no} has invalid 'duration': {raw_duration!r}")
            else:
                if start_epoch is not None:
                    try:
                        derived_end_epoch = add_exact_decimals(start_epoch, parsed_dur)
                        derived_end_ts = canonicalize_event_timestamp(derived_end_epoch)
                    except ValueError:
                        self._record_warning("invalid_duration", f"Line {line_no} has out-of-range 'duration': {raw_duration!r}")
                    else:
                        duration = parsed_dur
                        end_epoch = derived_end_epoch
                        end_ts = derived_end_ts
                else:
                    try:
                        canonicalize_event_timestamp(parsed_dur)
                    except ValueError:
                        self._record_warning("invalid_duration", f"Line {line_no} has out-of-range 'duration': {raw_duration!r}")
                    else:
                        duration = parsed_dur

        # 7. Optional directional counters
        metric_values: Dict[str, Optional[int]] = {}
        for field_name in (
            "orig_bytes",
            "resp_bytes",
            "orig_pkts",
            "resp_pkts",
            "orig_ip_bytes",
            "resp_ip_bytes",
            "missed_bytes",
        ):
            raw_metric = telemetry.get(field_name)
            parsed_metric, metric_ok = _parse_non_negative_int(raw_metric)
            if not metric_ok:
                self._record_warning("invalid_metric", f"Line {line_no} has invalid '{field_name}': {raw_metric!r}")
                metric_values[field_name] = None
            else:
                metric_values[field_name] = parsed_metric

        # 8. Optional string and boolean metadata
        str_values: Dict[str, Optional[str]] = {}
        for field_name in ("service", "conn_state", "history"):
            parsed_str, str_ok = _parse_optional_str(telemetry.get(field_name))
            if not str_ok:
                self._record_warning("invalid_optional_field", f"Line {line_no} has invalid '{field_name}': {telemetry.get(field_name)!r}")
                str_values[field_name] = None
            else:
                str_values[field_name] = parsed_str

        bool_values: Dict[str, Optional[bool]] = {}
        for field_name in ("local_orig", "local_resp"):
            parsed_bool, bool_ok = _parse_tsv_bool(telemetry.get(field_name))
            if not bool_ok:
                self._record_warning("invalid_optional_field", f"Line {line_no} has invalid '{field_name}': {telemetry.get(field_name)!r}")
                bool_values[field_name] = None
            else:
                bool_values[field_name] = parsed_bool

        # 9. Deterministic V2 identities
        src_scoped = scoped_ip_id(self._routing_domain_id, canonical_src)
        dst_scoped = scoped_ip_id(self._routing_domain_id, canonical_dst)
        flow_key = compute_v2_flow_key(
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
        )
        observation_id = compute_observation_id(
            source_type="zeek",
            sensor_id=self._sensor_id,
            source_record_id=zeek_uid,
            timestamp=ts_for_identity,
            flow_key=flow_key,
            source_provenance=self._source_provenance,
        )

        # 10. Community ID correlation
        raw_cid = telemetry.get("community_id")
        existing_cid: Optional[str] = None
        if raw_cid is not None:
            if isinstance(raw_cid, str):
                existing_cid = raw_cid.strip() or None
            else:
                self._record_warning("invalid_community_id", f"Line {line_no} has non-string 'community_id': {raw_cid!r}")

        cid_proto: Optional[str] = None
        if is_supported_proto:
            if protocol in {"ICMP", "ICMP6", "ICMPV6"}:
                if (
                    src_port is not None
                    and dst_port is not None
                    and 0 <= src_port <= 255
                    and 0 <= dst_port <= 255
                ):
                    cid_proto = "ICMP6" if (protocol == "ICMP" and src_ip_obj.version == 6) else protocol
            else:
                cid_proto = protocol

        community_id = resolve_community_id(
            existing_id=existing_cid,
            ip_src=canonical_src,
            ip_dst=canonical_dst,
            protocol=cid_proto,
            src_port=src_port,
            dst_port=dst_port,
            seed=self._community_id_seed,
        )

        return ZeekConnectionObservation(
            observation_id=observation_id,
            flow_key=flow_key,
            zeek_uid=zeek_uid,
            routing_domain_id=self._routing_domain_id,
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            src_ip=canonical_src,
            dst_ip=canonical_dst,
            protocol=protocol,
            start_ts=start_ts,
            src_port=src_port,
            dst_port=dst_port,
            community_id=community_id,
            start_epoch=start_epoch,
            duration=duration,
            end_epoch=end_epoch,
            end_ts=end_ts,
            orig_bytes=metric_values["orig_bytes"],
            resp_bytes=metric_values["resp_bytes"],
            orig_pkts=metric_values["orig_pkts"],
            resp_pkts=metric_values["resp_pkts"],
            orig_ip_bytes=metric_values["orig_ip_bytes"],
            resp_ip_bytes=metric_values["resp_ip_bytes"],
            missed_bytes=metric_values["missed_bytes"],
            service=str_values["service"],
            conn_state=str_values["conn_state"],
            history=str_values["history"],
            local_orig=bool_values["local_orig"],
            local_resp=bool_values["local_resp"],
            sensor_id=self._sensor_id,
            source_type="zeek",
            source_provenance=self._source_provenance,
        )

    def __iter__(self) -> Iterator[ZeekConnectionObservation]:
        separator = "\t"
        empty_field = "(empty)"
        unset_field = "-"
        tsv_fields: Optional[List[str]] = None
        trailing_ws_label_cols: Optional[List[str]] = None

        try:
            for line_no, raw_line in enumerate(self._lines, start=1):
                line = raw_line.rstrip("\r\n")
                if not line.strip():
                    continue

                if self._format_detected == "empty":
                    if line.lstrip().startswith("{"):
                        self._format_detected = "zeek_jsonl"
                    else:
                        self._format_detected = "zeek_tsv"

                if self._format_detected == "zeek_jsonl":
                    self._total_raw_records += 1
                    try:
                        parsed = json.loads(line, parse_float=Decimal)
                    except json.JSONDecodeError as exc:
                        self._record_warning("malformed_json", f"Line {line_no} malformed JSON: {exc.msg}")
                        self._skipped_records += 1
                        continue
                    if not isinstance(parsed, dict):
                        self._record_warning(
                            "invalid_record_format",
                            f"Line {line_no} expected JSON object, got {type(parsed).__name__}",
                        )
                        self._skipped_records += 1
                        continue
                    raw_entry: Dict[str, Any] = parsed
                else:
                    # Zeek ASCII TSV mode
                    if line.startswith("#"):
                        if line.startswith("#separator"):
                            raw_sep = line[len("#separator"):].lstrip(" ")
                            separator = _decode_zeek_separator(raw_sep)
                        elif line.startswith("#empty_field"):
                            rest = line[len("#empty_field"):]
                            if rest.startswith(separator):
                                empty_field = rest[len(separator):]
                            else:
                                empty_field = rest.strip()
                        elif line.startswith("#unset_field"):
                            rest = line[len("#unset_field"):]
                            if rest.startswith(separator):
                                unset_field = rest[len(separator):]
                            else:
                                unset_field = rest.strip()
                        elif line.startswith("#fields"):
                            rest = line[len("#fields"):]
                            if rest.startswith(separator):
                                rest = rest[len(separator):]
                            else:
                                rest = rest.lstrip()
                            cols = rest.split(separator)
                            # Support CTU-style trailing space-delimited label columns
                            # e.g., "tunnel_parents   label   detailed-label"
                            trailing_ws_label_cols = None
                            if cols and any(tok.lower() in _ALL_GROUND_TRUTH_COLUMN_NAMES for tok in cols[-1].split()):
                                sub_tokens = cols[-1].split()
                                if len(sub_tokens) > 1:
                                    trailing_ws_label_cols = sub_tokens
                                    cols = cols[:-1]
                            tsv_fields = cols
                        continue

                    self._total_raw_records += 1
                    if tsv_fields is None:
                        self._record_warning(
                            "missing_tsv_fields_header",
                            f"Line {line_no} encountered data before '#fields' header",
                        )
                        self._skipped_records += 1
                        continue

                    parts = line.split(separator)
                    raw_entry = {}

                    if trailing_ws_label_cols is not None:
                        expected_tab_cols = len(tsv_fields) + 1
                        if len(parts) < expected_tab_cols:
                            self._record_warning(
                                "malformed_tsv_columns",
                                f"Line {line_no} expected {expected_tab_cols} columns, got {len(parts)}",
                            )
                            self._skipped_records += 1
                            continue
                        for idx, col_name in enumerate(tsv_fields):
                            val = parts[idx]
                            raw_entry[col_name] = None if val in (unset_field, empty_field) else val
                        tail_str = separator.join(parts[len(tsv_fields):])
                        tail_tokens = tail_str.split(None, len(trailing_ws_label_cols) - 1)
                        for idx, sub_col in enumerate(trailing_ws_label_cols):
                            if idx < len(tail_tokens):
                                tok = tail_tokens[idx]
                                raw_entry[sub_col] = None if tok in (unset_field, empty_field) else tok
                            else:
                                raw_entry[sub_col] = None
                    else:
                        if len(parts) != len(tsv_fields):
                            self._record_warning(
                                "malformed_tsv_columns",
                                f"Line {line_no} expected {len(tsv_fields)} columns, got {len(parts)}",
                            )
                            self._skipped_records += 1
                            continue
                        for col_name, val in zip(tsv_fields, parts):
                            raw_entry[col_name] = None if val in (unset_field, empty_field) else val

                # Strictly separate ground-truth labels BEFORE constructing observation
                telemetry, raw_label, detailed_label = self._strip_labels_and_filter_telemetry(raw_entry)
                obs = self._build_observation(telemetry, line_no)
                if obs is None:
                    self._skipped_records += 1
                    continue

                norm_label = normalize_ground_truth_label(raw_label)
                self._label_counts[norm_label] = self._label_counts.get(norm_label, 0) + 1
                self._valid_records += 1

                if self._ground_truth_sink is not None:
                    _emit_ground_truth(
                        self._ground_truth_sink,
                        GroundTruthRecord(
                            capture_id=self._capture_id,
                            observation_id=obs.observation_id,
                            raw_label=raw_label,
                            normalized_label=norm_label,
                            detailed_label=detailed_label,
                            line_no=line_no,
                        ),
                    )

                yield obs
        finally:
            self.close()


def iter_zeek_labeled_conn_lines(
    lines: Iterable[str],
    *,
    capture_id: str,
    routing_domain_id: Optional[str] = None,
    sensor_id: Optional[str] = None,
    source_provenance: Optional[str] = None,
    community_id_seed: int = 0,
    ground_truth_sink: Optional[Union[List[GroundTruthRecord], Callable[[GroundTruthRecord], Any]]] = None,
) -> ZeekLabeledConnStream:
    """Create a streaming ``ZeekLabeledConnStream`` over an iterable of TSV or JSONL lines."""
    return ZeekLabeledConnStream(
        lines,
        capture_id=capture_id,
        routing_domain_id=routing_domain_id,
        sensor_id=sensor_id,
        source_provenance=source_provenance,
        community_id_seed=community_id_seed,
        ground_truth_sink=ground_truth_sink,
    )


def stream_zeek_labeled_conn_file(
    file_path: Union[str, os.PathLike[str]],
    *,
    capture_id: str,
    routing_domain_id: Optional[str] = None,
    sensor_id: Optional[str] = None,
    source_provenance: Optional[str] = None,
    community_id_seed: int = 0,
    ground_truth_sink: Optional[Union[List[GroundTruthRecord], Callable[[GroundTruthRecord], Any]]] = None,
) -> ZeekLabeledConnStream:
    """Open a Zeek labeled conn.log file (ASCII TSV or JSONL) and return a streaming parser."""
    if not isinstance(capture_id, str) or not capture_id.strip():
        raise ValueError("capture_id must be a non-empty string")
    clean_capture = capture_id.strip()
    eff_domain = (
        routing_domain_id
        if routing_domain_id is not None
        else _default_ctu_routing_domain_id(clean_capture)
    )
    eff_sensor = sensor_id if sensor_id is not None else clean_capture
    eff_prov = source_provenance if source_provenance is not None else f"ctu-idseval-6:{clean_capture}"

    _validate_parser_config(
        sensor_id=eff_sensor,
        routing_domain_id=eff_domain,
        source_provenance=eff_prov,
        community_id_seed=community_id_seed,
    )

    if ground_truth_sink is not None and not (callable(ground_truth_sink) or isinstance(ground_truth_sink, list)):
        raise TypeError("ground_truth_sink must be a callable, a list, or None")

    path_str = os.fspath(file_path)
    if not os.path.exists(path_str):
        raise FileNotFoundError(f"Zeek labeled conn.log file not found: {path_str}")
    if os.path.isdir(path_str):
        raise ValueError(f"Zeek labeled conn.log path is a directory, expected a file: {path_str}")

    fh = open(path_str, "r", encoding="utf-8")
    try:
        return ZeekLabeledConnStream(
            fh,
            capture_id=clean_capture,
            routing_domain_id=eff_domain,
            sensor_id=eff_sensor,
            source_provenance=eff_prov,
            community_id_seed=community_id_seed,
            ground_truth_sink=ground_truth_sink,
            close_resource=fh,
        )
    except Exception:
        fh.close()
        raise


def write_ground_truth_manifest(
    records: Iterable[GroundTruthRecord],
    output_path: Union[str, os.PathLike[str]],
) -> int:
    """Write ``GroundTruthRecord`` items to a deterministic UTF-8 JSONL manifest file."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", encoding="utf-8") as fh:
        for rec in records:
            if not isinstance(rec, GroundTruthRecord):
                raise TypeError(f"Expected GroundTruthRecord, got {type(rec).__name__}")
            fh.write(json.dumps(rec.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
            count += 1
    return count


def load_ground_truth_manifest(
    manifest_path: Union[str, os.PathLike[str]],
) -> Dict[str, GroundTruthRecord]:
    """Load a JSONL ground-truth manifest into a dictionary keyed by ``observation_id``."""
    path = Path(manifest_path)
    if not path.exists():
        raise FileNotFoundError(f"Ground-truth manifest not found: {path}")
    if not path.is_file():
        raise ValueError(f"Ground-truth manifest path is not a file: {path}")

    manifest: Dict[str, GroundTruthRecord] = {}
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Malformed JSON in ground-truth manifest line {line_no}: {exc.msg}"
                ) from exc
            if not isinstance(obj, dict):
                raise ValueError(
                    f"Expected JSON object in ground-truth manifest line {line_no}"
                )

            for req_key in ("capture_id", "observation_id", "normalized_label", "line_no"):
                if req_key not in obj:
                    raise ValueError(
                        f"Missing required field '{req_key}' in ground-truth manifest line {line_no}"
                    )

            rec = GroundTruthRecord(
                capture_id=str(obj["capture_id"]),
                observation_id=str(obj["observation_id"]),
                raw_label=obj.get("raw_label"),
                normalized_label=str(obj["normalized_label"]),
                detailed_label=obj.get("detailed_label"),
                line_no=int(obj["line_no"]),
            )
            existing = manifest.get(rec.observation_id)
            if existing is not None and existing != rec:
                raise ValueError(
                    f"Conflicting duplicate observation_id '{rec.observation_id}' in ground-truth manifest"
                )
            manifest[rec.observation_id] = rec

    return manifest
