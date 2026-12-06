"""
Phase 5D.4 Reproducible Realistic-Volume Neo4j V2 Benchmark Harness.

Measures actual ingestion throughput, conservative Zeek-Suricata correlation
execution (including Path A/B candidate-cap pressure), cold vs. warm query
latency percentiles (p50/p95/p99), EXPLAIN/PROFILE index access operators and
dbHits, client memory usage, and Neo4j graph/storage telemetry across realistic
synthetic dataset tiers (10,000, 50,000, and resource-gated 100,000 observations).

Safety Guards (Section 8 & Phase 6.0-H — Fail-Closed):
  - Unique benchmark execution ID (`bench5d4-<hex>`) scoping domains and ruleset.
  - `--mode docker`: launches a dedicated `neo4j:5.26.29-community` container
    (`nsga-bench5d4-<id>`) backed by a dedicated temporary volume
    (`nsga-bench5d4-vol-<id>`), tagged with `nsga.benchmark.execution_id=<id>`,
    bound strictly to `127.0.0.1:<port>:7687`, with explicit memory/CPU limits,
    env-only `NEO4J_AUTH` passing (never in subprocess argv), sanitized startup
    errors, and signal/BaseException/finally teardown removing ONLY its own
    container and volume.
  - `--mode disposable-uri`: requires `RUN_NEO4J_BENCHMARK=1`, enforces
    loopback-only URI validation via `validate_disposable_neo4j_uri`, validates
    target DB (`neo4j`) and `(db_id, db_name)` provenance via
    `inspect_database_identity(driver)`, verifies the database is completely
    empty (`MATCH (n) RETURN count(n) == 0`) before every DDL/write, enforces
    bounded tier/workload caps (`100000` gated behind `--allow-large-tier`),
    and removes ONLY current-run owned synthetic entities with ZERO
    `DETACH DELETE`, `size(labels(n)) = 1`, explicit owned-edge deletion, and
    ordinary `DELETE` with unattached/allowlist guards.
  - Zero unstable wall-clock pass/fail thresholds.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
import tracemalloc
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import uuid

try:
    import resource as _posix_resource
except ImportError:  # pragma: no cover - Windows
    _posix_resource = None  # type: ignore[assignment]

import neo4j
from neo4j import GraphDatabase

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.profile_neo4j_queries import (
    _build_flow_triage_queries,
    _build_triage_alert_queries,
    resample_online_range_indexes,
    summarize_plan_tree,
    validate_disposable_neo4j_uri,
    verify_database_provenance,
)
from src.config import get_neo4j_driver_kwargs
from src.correlation import CorrelationPolicy, SensorPairingPolicy
from src.graph.correlation_repository import (
    CYPHER_COUNT_ALERT_FLOW_CORRELATIONS,
    CYPHER_LIST_ALERT_FLOW_CORRELATIONS,
    CYPHER_RETRIEVE_CANDIDATES_BY_CID,
    CYPHER_RETRIEVE_CANDIDATES_BY_ENDPOINTS,
)
from src.graph.repository import Neo4jRepository
from src.graph.schema import ensure_schema
from src.ingestion.community_id import compute_community_id
from src.ingestion.v2_models import (
    SuricataAlertObservation,
    ZeekConnectionObservation,
    alert_definition_id,
    compute_alert_event_id,
    compute_observation_id,
    compute_v2_flow_key,
    scoped_ip_id,
)
from src.services.correlation_service import run_alert_flow_correlation
from src.services.v2_demo_helpers import validate_demo_target_database

# ---------------------------------------------------------------------------
# Benchmark Constants & Workload Topology
# ---------------------------------------------------------------------------

BENCH_DOMAIN_CORP = "bench5d4-corp"
BENCH_DOMAIN_BRANCH = "bench5d4-branch"
BENCH_DOMAIN_DMZ = "bench5d4-dmz"
BENCH_DOMAINS: Tuple[str, ...] = (
    BENCH_DOMAIN_CORP,
    BENCH_DOMAIN_BRANCH,
    BENCH_DOMAIN_DMZ,
)

SURICATA_SENSORS: Tuple[str, ...] = ("suricata-edge-01", "suricata-core-01")
ZEEK_SENSORS: Tuple[str, ...] = ("zeek-edge-01", "zeek-core-01", "zeek-tap-02")

BENCH_EXPLICIT_SENSOR_PAIRS: Dict[str, Tuple[str, ...]] = {
    "suricata-edge-01": ("zeek-edge-01", "zeek-tap-02"),
    "suricata-core-01": ("zeek-core-01",),
}

BENCH_RULESET_NS = "bench5d4-rules"
BENCH_PROVENANCE_ZEEK = "bench5d4-zeek-synth"
BENCH_PROVENANCE_SURICATA = "bench5d4-suricata-synth"

RARE_SID = 2100999
COMMON_SID = 2000001
MEDIUM_SIDS: Tuple[int, ...] = tuple(2000002 + i for i in range(9))

RARE_PIVOT_SRC_IP = "10.80.99.10"
RARE_PIVOT_DST_IP = "10.90.99.20"
COMMON_SRC_IP = "10.80.0.1"
COMMON_DST_IP = "10.90.0.1"

# Candidate-cap pressure & dense correlation hot-spot IP pairs
HOTSPOT_PATH_B_SRC_IP = "10.80.250.10"
HOTSPOT_PATH_B_DST_IP = "10.90.250.20"
HOTSPOT_PATH_AB_SRC_IP = "10.80.251.10"
HOTSPOT_PATH_AB_DST_IP = "10.90.251.20"
DENSE_AMBIGUOUS_SRC_IP = "10.80.240.10"
DENSE_AMBIGUOUS_DST_IP = "10.90.240.20"
SENSOR_MISMATCH_SRC_IP = "10.80.245.10"
SENSOR_MISMATCH_DST_IP = "10.90.245.20"
OUT_OF_WINDOW_SRC_IP = "10.80.246.10"
OUT_OF_WINDOW_DST_IP = "10.90.246.20"

BASE_EPOCH_SEC = 1785000000  # Deterministic epoch anchor (2026-07-25 UTC)

DEFAULT_SEED = 5401
DEFAULT_CANDIDATE_CAP = 200
DEFAULT_WARM_SAMPLES = 15
DEFAULT_BATCH_SIZE = 2000
DEFAULT_CORRELATION_SAMPLE_10K = 250
DEFAULT_CORRELATION_SAMPLE_50K = 400
DEFAULT_CORRELATION_SAMPLE_100K = 500

ALLOWED_TIERS: Tuple[int, ...] = (10_000, 50_000, 100_000)
LARGE_TIER_THRESHOLD = 50_000
MAX_WARM_SAMPLES = 100
MIN_BATCH_SIZE = 100
MAX_BATCH_SIZE = 5000

DEFAULT_DOCKER_IMAGE = "neo4j:5.26.29-community"
DEFAULT_DOCKER_MEMORY = "2g"
DEFAULT_DOCKER_CPUS = "2"
DEFAULT_DOCKER_HEAP_MAX = "1G"
DEFAULT_DOCKER_PAGECACHE = "512M"
DEFAULT_DOCKER_STARTUP_TIMEOUT_SEC = 90
DOCKER_LABEL_KEY = "nsga.benchmark.execution_id"


# ---------------------------------------------------------------------------
# Pure Helpers: Execution IDs, Percentiles, Tier & Safety Validation
# ---------------------------------------------------------------------------


BENCH_EXECUTION_PREFIX = "bench5d4-"
_BENCH_EXECUTION_ID_RE = re.compile(r"^bench5d4-[0-9a-zA-Z_-]+$")
_DOCKER_EXECUTION_PREFIXES: Tuple[str, ...] = ("bench5d4-", "perf5d2-")


def generate_execution_id() -> str:
    """Return a unique execution ID prefixed with `bench5d4-`."""
    return f"{BENCH_EXECUTION_PREFIX}{uuid.uuid4().hex[:12]}"


def validate_benchmark_execution_id(execution_id: str) -> str:
    """Validate that `execution_id` is a safe `bench5d4-<id>` identifier."""
    if not isinstance(execution_id, str) or not _BENCH_EXECUTION_ID_RE.match(execution_id):
        raise ValueError(
            f"execution_id must match {BENCH_EXECUTION_PREFIX}<alnum/hyphen/underscore>, "
            f"got {execution_id!r}"
        )
    return execution_id


def benchmark_domains_for_execution(execution_id: str) -> Tuple[str, str, str]:
    """Return execution-scoped synthetic benchmark domains (`bench5d4-<id>-corp`/`-branch`/`-dmz`)."""
    exec_id = validate_benchmark_execution_id(execution_id)
    return (f"{exec_id}-corp", f"{exec_id}-branch", f"{exec_id}-dmz")


def benchmark_ruleset_for_execution(execution_id: str) -> str:
    """Return execution-scoped synthetic benchmark AlertDefinition ruleset (`bench5d4-<id>-rules`)."""
    exec_id = validate_benchmark_execution_id(execution_id)
    return f"{exec_id}-rules"


def sanitize_credential_text(text: Any, secret: Optional[str]) -> str:
    """Redact every occurrence of `secret` from text before surfacing in errors or logs."""
    raw = "" if text is None else str(text)
    if not secret or not isinstance(secret, str):
        return raw
    return raw.replace(secret, "[REDACTED]")


def docker_resource_names(execution_id: str) -> Tuple[str, str]:
    """Derive deterministic isolated Docker container and volume names from execution_id."""
    if not isinstance(execution_id, str):
        raise ValueError(f"execution_id must be a string, got {execution_id!r}")
    matched_prefix = next(
        (p for p in _DOCKER_EXECUTION_PREFIXES if execution_id.startswith(p)),
        None,
    )
    if matched_prefix is None:
        raise ValueError(
            f"execution_id must start with one of {_DOCKER_EXECUTION_PREFIXES}, got {execution_id!r}"
        )
    short_id = execution_id[len(matched_prefix) :]
    if not short_id or any(not (ch.isalnum() or ch in "-_") for ch in short_id):
        raise ValueError(f"Invalid execution_id suffix: {execution_id!r}")
    prefix_stem = matched_prefix.rstrip("-")
    return f"nsga-{prefix_stem}-{short_id}", f"nsga-{prefix_stem}-vol-{short_id}"


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (NIST R-7) over non-empty float samples."""
    if not values:
        raise ValueError("Cannot compute percentile of an empty sample sequence.")
    if isinstance(pct, bool) or not (0.0 <= float(pct) <= 100.0):
        raise ValueError(f"Percentile must be in [0, 100], got {pct!r}")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (float(pct) / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    frac = rank - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def summarize_latencies(cold_ms: float, warm_ms_samples: Sequence[float]) -> Dict[str, Any]:
    """Summarize cold latency plus warm sample distribution (min, p50, p95, p99, max, mean)."""
    if not warm_ms_samples:
        raise ValueError("warm_ms_samples must contain at least one measurement.")
    ordered = sorted(float(v) for v in warm_ms_samples)
    mean_ms = sum(ordered) / len(ordered)
    return {
        "cold_ms": round(float(cold_ms), 3),
        "warm_samples": len(ordered),
        "warm_min_ms": round(ordered[0], 3),
        "warm_p50_ms": round(compute_percentile(ordered, 50.0), 3),
        "warm_p95_ms": round(compute_percentile(ordered, 95.0), 3),
        "warm_p99_ms": round(compute_percentile(ordered, 99.0), 3),
        "warm_max_ms": round(ordered[-1], 3),
        "warm_mean_ms": round(mean_ms, 3),
    }


def validate_tier_plan(
    tiers: Sequence[int],
    *,
    allow_large_tier: bool = False,
) -> List[int]:
    """Validate requested observation tiers and enforce the 100k resource gate."""
    if not tiers:
        raise ValueError("At least one benchmark tier must be requested.")
    validated: List[int] = []
    for raw in tiers:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValueError(f"Tier must be an integer, got {raw!r}")
        if raw not in ALLOWED_TIERS:
            raise ValueError(
                f"Unsupported tier {raw}. Allowed tiers: {list(ALLOWED_TIERS)}."
            )
        if raw > LARGE_TIER_THRESHOLD and not allow_large_tier:
            raise ValueError(
                f"Tier {raw:,} exceeds the standard safety ceiling ({LARGE_TIER_THRESHOLD:,}) "
                "and is resource-gated. Pass --allow-large-tier explicitly to run 100,000 observations."
            )
        if raw not in validated:
            validated.append(raw)
    return validated


@dataclass(frozen=True)
class ScenarioSpec:
    """Declarative specification for one benchmark scenario execution."""

    name: str
    tier: int
    workload_kind: str  # "zeek_only", "suricata_only", "combined"
    total_flows: int
    total_alerts: int
    deep_offset: int
    correlation_sample_target: int


def build_scenario_plan(
    tiers: Sequence[int],
    *,
    allow_large_tier: bool = False,
) -> List[ScenarioSpec]:
    """Expand validated tiers into concrete benchmark scenarios."""
    clean_tiers = validate_tier_plan(tiers, allow_large_tier=allow_large_tier)
    scenarios: List[ScenarioSpec] = []
    for tier in clean_tiers:
        if tier == 10_000:
            scenarios.extend(
                [
                    ScenarioSpec(
                        name="10k_zeek_only",
                        tier=10_000,
                        workload_kind="zeek_only",
                        total_flows=10_000,
                        total_alerts=0,
                        deep_offset=2_000,
                        correlation_sample_target=0,
                    ),
                    ScenarioSpec(
                        name="10k_suricata_only",
                        tier=10_000,
                        workload_kind="suricata_only",
                        total_flows=0,
                        total_alerts=10_000,
                        deep_offset=2_000,
                        correlation_sample_target=0,
                    ),
                    ScenarioSpec(
                        name="10k_combined",
                        tier=10_000,
                        workload_kind="combined",
                        total_flows=5_000,
                        total_alerts=5_000,
                        deep_offset=2_000,
                        correlation_sample_target=DEFAULT_CORRELATION_SAMPLE_10K,
                    ),
                ]
            )
        elif tier == 50_000:
            scenarios.append(
                ScenarioSpec(
                    name="50k_combined",
                    tier=50_000,
                    workload_kind="combined",
                    total_flows=25_000,
                    total_alerts=25_000,
                    deep_offset=10_000,
                    correlation_sample_target=DEFAULT_CORRELATION_SAMPLE_50K,
                )
            )
        elif tier == 100_000:
            scenarios.append(
                ScenarioSpec(
                    name="100k_combined",
                    tier=100_000,
                    workload_kind="combined",
                    total_flows=50_000,
                    total_alerts=50_000,
                    deep_offset=20_000,
                    correlation_sample_target=DEFAULT_CORRELATION_SAMPLE_100K,
                )
            )
    return scenarios


def require_disposable_benchmark_env() -> Dict[str, str]:
    """Fail-closed env guard for `--mode disposable-uri`."""
    if os.environ.get("RUN_NEO4J_BENCHMARK") != "1":
        raise RuntimeError(
            "Refusing to run benchmark in disposable-uri mode: set RUN_NEO4J_BENCHMARK=1 "
            "to confirm you are targeting a disposable local Neo4j database."
        )
    uri = os.environ.get("NEO4J_BENCHMARK_URI")
    username = os.environ.get("NEO4J_BENCHMARK_USERNAME")
    password = os.environ.get("NEO4J_BENCHMARK_PASSWORD")
    if not uri or not username or not password:
        raise RuntimeError(
            "NEO4J_BENCHMARK_URI, NEO4J_BENCHMARK_USERNAME, and NEO4J_BENCHMARK_PASSWORD "
            "must all be set for --mode disposable-uri."
        )
    validated_uri = validate_disposable_neo4j_uri(uri)
    return {"uri": validated_uri, "username": username, "password": password}


def assert_benchmark_database_is_empty(driver, *, database: str = "neo4j") -> None:
    """Fail closed unless `MATCH (n) RETURN count(n)` equals 0 on the validated target DB."""
    target_db = validate_demo_target_database(database)
    with driver.session(database=target_db) as session:
        rec = session.run("MATCH (n) RETURN count(n) AS total_nodes").single()
    if rec is None:
        raise RuntimeError(
            "Fail-closed empty-DB check failed: Neo4j returned no result row for node count."
        )
    raw_total = rec["total_nodes"] if isinstance(rec, dict) else rec.get("total_nodes")
    if raw_total is None:
        raise RuntimeError(
            "Fail-closed empty-DB check failed: Neo4j returned NULL total_nodes."
        )
    total_nodes = int(raw_total)
    if total_nodes != 0:
        raise RuntimeError(
            f"Refusing to run benchmark against non-empty Neo4j database "
            f"({total_nodes} existing node(s) found). Benchmark requires a completely empty "
            "disposable database (`MATCH (n) RETURN count(n) == 0`)."
        )


def _pick_free_loopback_port() -> int:
    """Bind an ephemeral port on 127.0.0.1 and return its port number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# ---------------------------------------------------------------------------
# Isolated Docker Lifecycle Manager (--mode docker)
# ---------------------------------------------------------------------------


class ManagedDockerNeo4j:
    """Spawns and cleans up an isolated loopback-only Neo4j 5.26.29-community container."""

    def __init__(
        self,
        *,
        execution_id: str,
        image: str = DEFAULT_DOCKER_IMAGE,
        memory: str = DEFAULT_DOCKER_MEMORY,
        cpus: str = DEFAULT_DOCKER_CPUS,
        heap_max: str = DEFAULT_DOCKER_HEAP_MAX,
        pagecache: str = DEFAULT_DOCKER_PAGECACHE,
        port: Optional[int] = None,
        startup_timeout_sec: int = DEFAULT_DOCKER_STARTUP_TIMEOUT_SEC,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        self.execution_id = execution_id
        self.container_name, self.volume_name = docker_resource_names(execution_id)
        self.image = image
        self.memory = memory
        self.cpus = cpus
        self.heap_max = heap_max
        self.pagecache = pagecache
        self.port = port if port is not None else _pick_free_loopback_port()
        self.startup_timeout_sec = startup_timeout_sec
        self.password = secrets.token_hex(16)
        self.username = "neo4j"
        self.uri = f"bolt://127.0.0.1:{self.port}"
        self._runner = runner
        self._started = False
        self._cleaned_up = False
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None

    def build_volume_create_cmd(self) -> List[str]:
        return [
            "docker",
            "volume",
            "create",
            "--label",
            f"{DOCKER_LABEL_KEY}={self.execution_id}",
            self.volume_name,
        ]

    def build_docker_run_cmd(self) -> List[str]:
        return [
            "docker",
            "run",
            "-d",
            "--name",
            self.container_name,
            "--label",
            f"{DOCKER_LABEL_KEY}={self.execution_id}",
            "--memory",
            self.memory,
            "--cpus",
            str(self.cpus),
            "-p",
            f"127.0.0.1:{self.port}:7687",
            "-v",
            f"{self.volume_name}:/data",
            "-e",
            "NEO4J_AUTH",
            "-e",
            "NEO4J_PLUGINS=[]",
            "-e",
            f"NEO4J_server_memory_heap_max__size={self.heap_max}",
            "-e",
            f"NEO4J_server_memory_pagecache_size={self.pagecache}",
            self.image,
        ]

    def build_cleanup_cmds(self) -> Tuple[List[str], List[str]]:
        return (
            ["docker", "rm", "-f", self.container_name],
            ["docker", "volume", "rm", "-f", self.volume_name],
        )

    def _install_signal_handlers(self) -> None:
        def _handle_signal(signum: int, _frame: Any) -> None:
            self.cleanup()
            if signum == signal.SIGINT:
                raise KeyboardInterrupt("Benchmark interrupted by SIGINT; cleaned up Docker resources.")
            raise SystemExit(128 + signum)

        try:
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, _handle_signal)
        except (ValueError, OSError):
            self._prev_sigint = None

        if hasattr(signal, "SIGTERM"):
            try:
                self._prev_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGTERM, _handle_signal)
            except (ValueError, OSError):
                self._prev_sigterm = None

    def _restore_signal_handlers(self) -> None:
        if self._prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, self._prev_sigint)
            except (ValueError, OSError):
                pass
            self._prev_sigint = None
        if self._prev_sigterm is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, self._prev_sigterm)
            except (ValueError, OSError):
                pass
            self._prev_sigterm = None

    def _run_docker_checked(
        self,
        cmd: List[str],
        *,
        env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        """Run a docker subprocess command and sanitize any credential leakage on failure."""
        kwargs: Dict[str, Any] = {
            "check": True,
            "capture_output": True,
            "text": True,
        }
        if env is not None:
            kwargs["env"] = env
        try:
            return self._runner(cmd, **kwargs)
        except subprocess.CalledProcessError as exc:
            safe_cmd = sanitize_credential_text(exc.cmd, self.password)
            safe_stderr = sanitize_credential_text(exc.stderr, self.password)
            safe_stdout = sanitize_credential_text(exc.stdout, self.password)
            details = safe_stderr.strip() or safe_stdout.strip() or "no output"
            raise RuntimeError(
                f"Docker command failed (exit={exc.returncode}, cmd={safe_cmd}): {details}"
            ) from None
        except OSError as exc:
            safe_err = sanitize_credential_text(str(exc), self.password)
            raise RuntimeError(
                f"Failed to invoke Docker CLI for container {self.container_name!r}: {safe_err}"
            ) from None

    def start(self) -> str:
        """Create temporary volume, launch container, and wait for Bolt readiness."""
        validate_disposable_neo4j_uri(self.uri)
        self._install_signal_handlers()
        try:
            self._run_docker_checked(self.build_volume_create_cmd())
            docker_env = {
                **os.environ,
                "NEO4J_AUTH": f"{self.username}/{self.password}",
            }
            self._run_docker_checked(self.build_docker_run_cmd(), env=docker_env)
            self._started = True
            self._wait_for_bolt_ready()
            return self.uri
        except RuntimeError as exc:
            self.cleanup()
            safe_msg = sanitize_credential_text(str(exc), self.password)
            raise RuntimeError(safe_msg) from None
        except Exception as exc:
            self.cleanup()
            safe_msg = sanitize_credential_text(f"{type(exc).__name__}: {exc}", self.password)
            raise RuntimeError(
                f"Isolated Docker Neo4j startup failed for {self.container_name!r}: {safe_msg}"
            ) from None
        except BaseException:
            self.cleanup()
            raise

    def _wait_for_bolt_ready(self) -> None:
        deadline = time.monotonic() + self.startup_timeout_sec
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            driver = None
            try:
                driver = GraphDatabase.driver(
                    self.uri,
                    auth=(self.username, self.password),
                    connection_timeout=3.0,
                )
                driver.verify_connectivity()
                return
            except Exception as exc:
                last_err = exc
                time.sleep(1.0)
            finally:
                if driver is not None:
                    try:
                        driver.close()
                    except Exception:
                        pass
        safe_err = sanitize_credential_text(str(last_err), self.password)
        raise RuntimeError(
            f"Isolated Docker Neo4j container {self.container_name!r} did not become ready on "
            f"{self.uri} within {self.startup_timeout_sec}s: {safe_err}"
        ) from None

    def cleanup(self) -> None:
        """Remove ONLY this execution's container and volume by exact name."""
        if self._cleaned_up:
            return
        self._cleaned_up = True
        rm_container_cmd, rm_volume_cmd = self.build_cleanup_cmds()
        try:
            self._runner(rm_container_cmd, check=False, capture_output=True, text=True)
        except Exception:
            pass
        try:
            self._runner(rm_volume_cmd, check=False, capture_output=True, text=True)
        except Exception:
            pass
        self._restore_signal_handlers()

    def __enter__(self) -> "ManagedDockerNeo4j":
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        self.cleanup()


# ---------------------------------------------------------------------------
# Deterministic Synthetic Workload Generator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BenchmarkDatasetBundle:
    """Deterministic multi-domain benchmark dataset and reference probe identifiers."""

    scenario_name: str
    seed: int
    domains: Tuple[str, ...]
    execution_id: str
    domain_prefix: str
    ruleset_namespace: str
    flows: Tuple[ZeekConnectionObservation, ...]
    alerts: Tuple[SuricataAlertObservation, ...]
    flow_ids: Tuple[str, ...]
    alert_ids: Tuple[str, ...]
    definition_ids: Tuple[str, ...]
    scoped_ids: Tuple[str, ...]
    correlation_sample_event_ids: Tuple[str, ...]
    sample_strong_event_id: str
    sample_strong_sensor_id: str
    sample_strong_cid: str
    sample_strong_src_scoped_id: str
    sample_strong_dst_scoped_id: str
    hotspot_path_b_src_scoped_id: str
    hotspot_path_b_dst_scoped_id: str
    hotspot_path_b_event_id: str
    hotspot_path_ab_cid: str
    hotspot_path_ab_src_scoped_id: str
    hotspot_path_ab_dst_scoped_id: str
    hotspot_path_ab_event_id: str
    sample_any_alert_event_id: str
    sample_any_flow_cid: str
    window_10pct_start_ns: int
    window_10pct_end_ns: int
    stats: Dict[str, Any]


def _split_counts(total: int, buckets: int) -> List[int]:
    """Deterministically distribute `total` items across `buckets`."""
    base, rem = divmod(total, buckets)
    return [base + (1 if idx < rem else 0) for idx in range(buckets)]


def _build_stratified_sids(total_alerts: int, rng: random.Random) -> List[int]:
    """Build exact ~1% rare, ~40% common, ~59% medium SID assignment shuffled by rng."""
    if total_alerts <= 0:
        return []
    n_rare = max(1, round(total_alerts * 0.01))
    n_common = min(total_alerts - n_rare, round(total_alerts * 0.40))
    n_medium = max(0, total_alerts - n_rare - n_common)
    sids = (
        [RARE_SID] * n_rare
        + [COMMON_SID] * n_common
        + [MEDIUM_SIDS[idx % len(MEDIUM_SIDS)] for idx in range(n_medium)]
    )
    rng.shuffle(sids)
    return sids


def _build_stratified_severities(total_alerts: int, rng: random.Random) -> List[int]:
    """Build exact ~3% severity=1, ~27% severity=2, ~70% severity=3 assignment shuffled by rng."""
    if total_alerts <= 0:
        return []
    n_sev1 = max(1, round(total_alerts * 0.03))
    n_sev3 = min(total_alerts - n_sev1, round(total_alerts * 0.70))
    n_sev2 = max(0, total_alerts - n_sev1 - n_sev3)
    sevs = [1] * n_sev1 + [2] * n_sev2 + [3] * n_sev3
    rng.shuffle(sevs)
    return sevs


def build_benchmark_dataset(
    *,
    scenario_name: str,
    total_flows: int,
    total_alerts: int,
    seed: int = DEFAULT_SEED,
    domains: Optional[Sequence[str]] = None,
    candidate_cap: int = DEFAULT_CANDIDATE_CAP,
    correlation_sample_target: int = DEFAULT_CORRELATION_SAMPLE_10K,
    execution_id: Optional[str] = None,
    ruleset_namespace: Optional[str] = None,
) -> BenchmarkDatasetBundle:
    """Construct a deterministic, realistic multi-domain V2 benchmark dataset.

    Guarantees:
    - Exact total_flows and total_alerts counts.
    - Reproducible under `random.Random(seed)`.
    - Multiple routing domains (`bench5d4-corp`, `bench5d4-branch`, `bench5d4-dmz` or
      execution-scoped `bench5d4-<id>-*`) with overlapping RFC 1918 address pools.
    - Multiple Suricata and Zeek sensors aligned with `BENCH_EXPLICIT_SENSOR_PAIRS`.
    - Both correlated and uncorrelated observations, NULL `community_id` flows,
      and ~2% NULL-timestamp records.
    - In combined workloads, includes sparse strong matches (CID and NULL-CID),
      dense ambiguous sets, out-of-window rejected alerts, sensor-mismatch alerts,
      Path B endpoint candidate-cap pressure (> candidate_cap flows on one pair),
      and Path A+B CID candidate-cap pressure (> candidate_cap flows on one CID).
    """
    if total_flows < 0 or total_alerts < 0 or (total_flows == 0 and total_alerts == 0):
        raise ValueError("total_flows and total_alerts must be non-negative with sum > 0.")

    if execution_id is not None:
        resolved_exec_id = validate_benchmark_execution_id(execution_id)
        domain_prefix = f"{resolved_exec_id}-"
        domain_tuple = (
            tuple(domains)
            if domains is not None
            else benchmark_domains_for_execution(resolved_exec_id)
        )
        resolved_ruleset = (
            ruleset_namespace
            if ruleset_namespace is not None
            else benchmark_ruleset_for_execution(resolved_exec_id)
        )
        if resolved_ruleset != benchmark_ruleset_for_execution(resolved_exec_id):
            raise ValueError(
                f"ruleset_namespace must equal {benchmark_ruleset_for_execution(resolved_exec_id)!r} "
                f"for execution_id={resolved_exec_id!r}, got {resolved_ruleset!r}"
            )
    else:
        resolved_exec_id = "bench5d4"
        domain_prefix = BENCH_EXECUTION_PREFIX
        domain_tuple = tuple(domains) if domains is not None else BENCH_DOMAINS
        resolved_ruleset = ruleset_namespace if ruleset_namespace is not None else BENCH_RULESET_NS

    if not domain_tuple:
        raise ValueError("domains must be non-empty.")
    for dom in domain_tuple:
        if not isinstance(dom, str) or not dom.startswith(domain_prefix):
            raise ValueError(
                f"Every synthetic benchmark domain must start with {domain_prefix!r}, got {dom!r}"
            )

    rng = random.Random(seed)
    n_domains = len(domain_tuple)

    flow_domain_targets = _split_counts(total_flows, n_domains)
    alert_domain_targets = _split_counts(total_alerts, n_domains)

    sids = _build_stratified_sids(total_alerts, rng)
    severities = _build_stratified_severities(total_alerts, rng)

    flows: List[ZeekConnectionObservation] = []
    alerts: List[SuricataAlertObservation] = []
    scoped_ids_set = set()
    definition_ids_set = set()

    is_combined = total_flows > 0 and total_alerts > 0

    # Counters for dataset summary stats
    null_cid_flows = 0
    null_ts_flows = 0
    null_ts_alerts = 0
    hotspot_path_b_flow_count = 0
    hotspot_path_ab_flow_count = 0
    dense_ambiguous_flow_count = 0
    rare_pivot_flow_count = 0

    # Reference IDs for queries and correlation sample
    sample_strong_event_id = ""
    sample_strong_sensor_id = ""
    sample_strong_cid = ""
    sample_strong_src_scoped_id = ""
    sample_strong_dst_scoped_id = ""
    hotspot_path_b_src_scoped_id = scoped_ip_id(domain_tuple[0], HOTSPOT_PATH_B_SRC_IP)
    hotspot_path_b_dst_scoped_id = scoped_ip_id(domain_tuple[0], HOTSPOT_PATH_B_DST_IP)
    hotspot_path_b_event_id = ""
    hotspot_path_ab_cid = compute_community_id(
        HOTSPOT_PATH_AB_SRC_IP, HOTSPOT_PATH_AB_DST_IP, "TCP", src_port=50000, dst_port=443
    )
    hotspot_path_ab_src_scoped_id = scoped_ip_id(domain_tuple[0], HOTSPOT_PATH_AB_SRC_IP)
    hotspot_path_ab_dst_scoped_id = scoped_ip_id(domain_tuple[0], HOTSPOT_PATH_AB_DST_IP)
    hotspot_path_ab_event_id = ""
    sample_any_alert_event_id = ""
    sample_any_flow_cid = ""

    # Track categorized alert IDs for stratified correlation sampling
    cat_hotspot_b_alerts: List[str] = []
    cat_hotspot_ab_alerts: List[str] = []
    cat_ambiguous_alerts: List[str] = []
    cat_rejected_oow_alerts: List[str] = []
    cat_sensor_mismatch_alerts: List[str] = []
    cat_strong_cid_alerts: List[str] = []
    cat_strong_nocid_alerts: List[str] = []
    cat_null_ts_alerts: List[str] = []
    cat_unmatched_alerts: List[str] = []

    global_flow_idx = 0
    global_alert_idx = 0

    def _make_flow(
        *,
        d_idx: int,
        domain: str,
        sensor: str,
        src_ip: str,
        dst_ip: str,
        proto: str,
        src_port: int,
        dst_port: int,
        cid: Optional[str],
        start_sec: Optional[int],
        duration_sec: int = 10,
    ) -> ZeekConnectionObservation:
        nonlocal global_flow_idx, null_cid_flows, null_ts_flows, sample_any_flow_cid
        idx = global_flow_idx
        global_flow_idx += 1

        src_scoped = scoped_ip_id(domain, src_ip)
        dst_scoped = scoped_ip_id(domain, dst_ip)
        scoped_ids_set.add(src_scoped)
        scoped_ids_set.add(dst_scoped)
        flow_key = compute_v2_flow_key(
            src_scoped, dst_scoped, proto, src_port=src_port, dst_port=dst_port
        )
        zeek_uid = f"Cb5d4{scenario_name[:6]}{d_idx}{idx:07d}"

        if cid is None:
            null_cid_flows += 1
        elif not sample_any_flow_cid and domain == domain_tuple[0]:
            sample_any_flow_cid = cid

        if start_sec is None:
            null_ts_flows += 1
            start_epoch = None
            duration = None
            end_epoch = None
            start_ts = f"2026-07-25T12:{(idx // 60) % 60:02d}:{idx % 60:02d}"
            ts_for_id: Any = start_ts
        else:
            start_epoch = Decimal(f"{start_sec}.100000")
            duration = Decimal(f"{duration_sec}.000000")
            end_epoch = start_epoch + duration
            start_ts = f"{start_sec}.100000"
            ts_for_id = start_epoch

        prov = f"{BENCH_PROVENANCE_ZEEK}-{scenario_name}"
        obs_id = compute_observation_id(
            source_type="zeek",
            sensor_id=sensor,
            source_record_id=zeek_uid,
            timestamp=ts_for_id,
            flow_key=flow_key,
            source_provenance=prov,
        )
        obs = ZeekConnectionObservation(
            observation_id=obs_id,
            flow_key=flow_key,
            zeek_uid=zeek_uid,
            routing_domain_id=domain,
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=proto,
            start_ts=start_ts,
            src_port=src_port,
            dst_port=dst_port,
            community_id=cid,
            start_epoch=start_epoch,
            duration=duration,
            end_epoch=end_epoch,
            orig_bytes=400 + (idx % 4096),
            resp_bytes=1200 + (idx % 8192),
            orig_pkts=6 + (idx % 12),
            resp_pkts=8 + (idx % 16),
            service="ssl" if proto == "TCP" else "dns",
            conn_state="SF",
            sensor_id=sensor,
            source_type="zeek",
            source_provenance=prov,
        )
        flows.append(obs)
        return obs

    def _make_alert(
        *,
        d_idx: int,
        domain: str,
        sensor: str,
        src_ip: str,
        dst_ip: str,
        proto: str,
        src_port: int,
        dst_port: int,
        cid: Optional[str],
        ts_sec: Optional[int],
    ) -> SuricataAlertObservation:
        nonlocal global_alert_idx, null_ts_alerts, sample_any_alert_event_id
        idx = global_alert_idx
        global_alert_idx += 1

        sid = sids[idx]
        severity = severities[idx]
        def_id = alert_definition_id(
            engine="suricata",
            ruleset_namespace=resolved_ruleset,
            gid=1,
            sid=sid,
        )
        definition_ids_set.add(def_id)

        src_scoped = scoped_ip_id(domain, src_ip)
        dst_scoped = scoped_ip_id(domain, dst_ip)
        scoped_ids_set.add(src_scoped)
        scoped_ids_set.add(dst_scoped)
        flow_key = compute_v2_flow_key(
            src_scoped, dst_scoped, proto, src_port=src_port, dst_port=dst_port
        )

        log_source_id = f"eve-{domain}-{scenario_name}"
        source_record_id = f"line-{d_idx}-{idx:07d}"
        prov = f"{BENCH_PROVENANCE_SURICATA}-{scenario_name}"

        if ts_sec is None:
            null_ts_alerts += 1
            ts_dec = None
            ts_src = f"2026-07-25T12:{(idx // 60) % 60:02d}:{idx % 60:02d}"
            ts_for_id: Any = ts_src
        else:
            ts_dec = Decimal(f"{ts_sec}.500000")
            ts_src = (
                f"2026-07-25T{(idx // 3600) % 24:02d}:"
                f"{(idx // 60) % 60:02d}:{idx % 60:02d}.500000+0000"
            )
            ts_for_id = ts_dec

        ev_id = compute_alert_event_id(
            source_type="suricata",
            sensor_id=sensor,
            source_record_id=f"{log_source_id}:{source_record_id}",
            timestamp=ts_for_id,
            def_id=def_id,
            flow_reference=flow_key,
            source_provenance=prov,
        )
        if not sample_any_alert_event_id and domain == domain_tuple[0] and ts_sec is not None:
            sample_any_alert_event_id = ev_id

        obs = SuricataAlertObservation(
            event_id=ev_id,
            alert_definition_id=def_id,
            source_record_id=source_record_id,
            log_source_id=log_source_id,
            sensor_id=sensor,
            ruleset_namespace=resolved_ruleset,
            routing_domain_id=domain,
            flow_key=flow_key,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            timestamp_source=ts_src,
            sid=sid,
            source_type="suricata",
            source_provenance=prov,
            timestamp_epoch_decimal=ts_dec,
            protocol=proto,
            src_port=src_port,
            dst_port=dst_port,
            flow_id=80000000 + d_idx * 1000000 + idx,
            community_id=cid,
            gid=1,
            rev=1,
            signature=f"BENCH5D4 Rule SID {sid}",
            category="Attempted Information Leak" if severity == 1 else "Misc Activity",
            severity=severity,
            action="allowed",
        )
        alerts.append(obs)
        return obs

    # Generate per-domain records
    for d_idx, domain in enumerate(domain_tuple):
        d_flow_budget = flow_domain_targets[d_idx]
        d_alert_budget = alert_domain_targets[d_idx]
        d_flows_created = 0
        d_alerts_created = 0

        # 1. Combined-mode structured correlation populations in domain 0 (corp)
        if is_combined and d_idx == 0:
            # 1a. Path B Endpoint Candidate-Cap Hot-Spot (> candidate_cap flows on one pair)
            target_b = min(candidate_cap + 60, max(0, d_flow_budget - d_flows_created))
            if target_b > 0:
                b_flow_specs: List[Tuple[int, Optional[str], int]] = []
                for k in range(target_b):
                    sport = 42000 + (k % 15000)
                    cid = (
                        compute_community_id(
                            HOTSPOT_PATH_B_SRC_IP,
                            HOTSPOT_PATH_B_DST_IP,
                            "TCP",
                            src_port=sport,
                            dst_port=443,
                        )
                        if (k % 3 != 0)
                        else None
                    )
                    sec = BASE_EPOCH_SEC + 100 + k * 2
                    _make_flow(
                        d_idx=d_idx,
                        domain=domain,
                        sensor="zeek-edge-01",
                        src_ip=HOTSPOT_PATH_B_SRC_IP,
                        dst_ip=HOTSPOT_PATH_B_DST_IP,
                        proto="TCP",
                        src_port=sport,
                        dst_port=443,
                        cid=cid,
                        start_sec=sec,
                        duration_sec=8,
                    )
                    d_flows_created += 1
                    hotspot_path_b_flow_count += 1
                    b_flow_specs.append((sport, cid, sec))

                n_b_alerts = min(8, len(b_flow_specs), d_alert_budget - d_alerts_created)
                for k in range(n_b_alerts):
                    sport, cid, sec = b_flow_specs[k]
                    a = _make_alert(
                        d_idx=d_idx,
                        domain=domain,
                        sensor="suricata-edge-01",
                        src_ip=HOTSPOT_PATH_B_SRC_IP,
                        dst_ip=HOTSPOT_PATH_B_DST_IP,
                        proto="TCP",
                        src_port=sport,
                        dst_port=443,
                        cid=cid,
                        ts_sec=sec + 2,
                    )
                    d_alerts_created += 1
                    cat_hotspot_b_alerts.append(a.event_id)
                    if not hotspot_path_b_event_id:
                        hotspot_path_b_event_id = a.event_id

            # 1b. Path A+B CID Candidate-Cap Hot-Spot (> candidate_cap flows sharing same CID)
            target_ab = min(candidate_cap + 20, max(0, d_flow_budget - d_flows_created))
            if target_ab > 0:
                for k in range(target_ab):
                    sec = BASE_EPOCH_SEC + 2000 + k * 3
                    _make_flow(
                        d_idx=d_idx,
                        domain=domain,
                        sensor="zeek-edge-01",
                        src_ip=HOTSPOT_PATH_AB_SRC_IP,
                        dst_ip=HOTSPOT_PATH_AB_DST_IP,
                        proto="TCP",
                        src_port=50000,
                        dst_port=443,
                        cid=hotspot_path_ab_cid,
                        start_sec=sec,
                        duration_sec=5,
                    )
                    d_flows_created += 1
                    hotspot_path_ab_flow_count += 1

                n_ab_alerts = min(6, target_ab, d_alert_budget - d_alerts_created)
                for k in range(n_ab_alerts):
                    sec = BASE_EPOCH_SEC + 2000 + k * 3
                    a = _make_alert(
                        d_idx=d_idx,
                        domain=domain,
                        sensor="suricata-edge-01",
                        src_ip=HOTSPOT_PATH_AB_SRC_IP,
                        dst_ip=HOTSPOT_PATH_AB_DST_IP,
                        proto="TCP",
                        src_port=50000,
                        dst_port=443,
                        cid=hotspot_path_ab_cid,
                        ts_sec=sec + 1,
                    )
                    d_alerts_created += 1
                    cat_hotspot_ab_alerts.append(a.event_id)
                    if not hotspot_path_ab_event_id:
                        hotspot_path_ab_event_id = a.event_id

            # 1c. Dense Ambiguous Set (overlapping flows with identical 5-tuple & overlapping window)
            n_ambig_flows = min(30, max(0, d_flow_budget - d_flows_created))
            ambig_cid = compute_community_id(
                DENSE_AMBIGUOUS_SRC_IP, DENSE_AMBIGUOUS_DST_IP, "TCP", src_port=51000, dst_port=443
            )
            for k in range(n_ambig_flows):
                _make_flow(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="zeek-edge-01",
                    src_ip=DENSE_AMBIGUOUS_SRC_IP,
                    dst_ip=DENSE_AMBIGUOUS_DST_IP,
                    proto="TCP",
                    src_port=51000,
                    dst_port=443,
                    cid=ambig_cid,
                    start_sec=BASE_EPOCH_SEC + 4000 + (k % 3),
                    duration_sec=60,
                )
                d_flows_created += 1
                dense_ambiguous_flow_count += 1

            n_ambig_alerts = min(15, d_alert_budget - d_alerts_created)
            for k in range(n_ambig_alerts):
                a = _make_alert(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="suricata-edge-01",
                    src_ip=DENSE_AMBIGUOUS_SRC_IP,
                    dst_ip=DENSE_AMBIGUOUS_DST_IP,
                    proto="TCP",
                    src_port=51000,
                    dst_port=443,
                    cid=ambig_cid,
                    ts_sec=BASE_EPOCH_SEC + 4010 + k,
                )
                d_alerts_created += 1
                cat_ambiguous_alerts.append(a.event_id)

            # 1d. Out-of-Window Rejected Set (matching endpoints & sensor, outside [start, end])
            n_oow = min(25, d_flow_budget - d_flows_created, d_alert_budget - d_alerts_created)
            for k in range(n_oow):
                sport = 52000 + k
                oow_cid = compute_community_id(
                    OUT_OF_WINDOW_SRC_IP, OUT_OF_WINDOW_DST_IP, "TCP", src_port=sport, dst_port=443
                )
                sec = BASE_EPOCH_SEC + 5000 + k * 20
                _make_flow(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="zeek-edge-01",
                    src_ip=OUT_OF_WINDOW_SRC_IP,
                    dst_ip=OUT_OF_WINDOW_DST_IP,
                    proto="TCP",
                    src_port=sport,
                    dst_port=443,
                    cid=oow_cid,
                    start_sec=sec,
                    duration_sec=5,
                )
                d_flows_created += 1
                a = _make_alert(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="suricata-edge-01",
                    src_ip=OUT_OF_WINDOW_SRC_IP,
                    dst_ip=OUT_OF_WINDOW_DST_IP,
                    proto="TCP",
                    src_port=sport,
                    dst_port=443,
                    cid=oow_cid,
                    ts_sec=sec + 12,  # Strictly after end_epoch (sec + 5) -> REJECTED
                )
                d_alerts_created += 1
                cat_rejected_oow_alerts.append(a.event_id)

            # 1e. Sensor-Mismatch Set (flows on zeek-edge-01, alerts on suricata-core-01 -> disallowed)
            n_sm = min(20, d_flow_budget - d_flows_created, d_alert_budget - d_alerts_created)
            for k in range(n_sm):
                sport = 53000 + k
                sm_cid = compute_community_id(
                    SENSOR_MISMATCH_SRC_IP, SENSOR_MISMATCH_DST_IP, "TCP", src_port=sport, dst_port=443
                )
                sec = BASE_EPOCH_SEC + 6000 + k * 10
                _make_flow(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="zeek-edge-01",
                    src_ip=SENSOR_MISMATCH_SRC_IP,
                    dst_ip=SENSOR_MISMATCH_DST_IP,
                    proto="TCP",
                    src_port=sport,
                    dst_port=443,
                    cid=sm_cid,
                    start_sec=sec,
                    duration_sec=8,
                )
                d_flows_created += 1
                a = _make_alert(
                    d_idx=d_idx,
                    domain=domain,
                    sensor="suricata-core-01",
                    src_ip=SENSOR_MISMATCH_SRC_IP,
                    dst_ip=SENSOR_MISMATCH_DST_IP,
                    proto="TCP",
                    src_port=sport,
                    dst_port=443,
                    cid=sm_cid,
                    ts_sec=sec + 2,
                )
                d_alerts_created += 1
                cat_sensor_mismatch_alerts.append(a.event_id)

        # 2. Sparse Strong Correlated Pairs across ALL domains (using overlapping RFC 1918 pools)
        if is_combined:
            n_strong = min(100, d_flow_budget - d_flows_created, d_alert_budget - d_alerts_created)
            for k in range(n_strong):
                # Unique endpoint pair per index k (repeated across domains to test isolation!)
                src_ip = f"10.80.10.{(k % 200) + 1}"
                dst_ip = f"10.90.10.{(k % 200) + 1}"
                sport = 31000 + k
                dport = 443 if (k % 3 != 0) else 53
                proto = "TCP" if dport != 53 else "UDP"
                sec = BASE_EPOCH_SEC + 7000 + k * 15

                # Exercise all EXPLICIT_PAIRS mappings
                if k % 4 == 0:
                    suri_sensor = "suricata-core-01"
                    zeek_sensor = "zeek-core-01"
                elif k % 4 == 1:
                    suri_sensor = "suricata-edge-01"
                    zeek_sensor = "zeek-tap-02"
                else:
                    suri_sensor = "suricata-edge-01"
                    zeek_sensor = "zeek-edge-01"

                use_cid = (k % 4 != 3)  # 75% with CID, 25% NULL-CID (Path B strong fallback)
                cid = (
                    compute_community_id(src_ip, dst_ip, proto, src_port=sport, dst_port=dport)
                    if use_cid
                    else None
                )
                _make_flow(
                    d_idx=d_idx,
                    domain=domain,
                    sensor=zeek_sensor,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    proto=proto,
                    src_port=sport,
                    dst_port=dport,
                    cid=cid,
                    start_sec=sec,
                    duration_sec=10,
                )
                d_flows_created += 1
                a = _make_alert(
                    d_idx=d_idx,
                    domain=domain,
                    sensor=suri_sensor,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    proto=proto,
                    src_port=sport,
                    dst_port=dport,
                    cid=cid,
                    ts_sec=sec + 3,
                )
                d_alerts_created += 1

                if use_cid:
                    cat_strong_cid_alerts.append(a.event_id)
                    if d_idx == 0 and not sample_strong_event_id:
                        sample_strong_event_id = a.event_id
                        sample_strong_sensor_id = a.sensor_id
                        sample_strong_cid = cid or ""
                        sample_strong_src_scoped_id = a.src_scoped_id
                        sample_strong_dst_scoped_id = a.dst_scoped_id
                else:
                    cat_strong_nocid_alerts.append(a.event_id)

        # 3. Rare Suricata->Zeek IP pivot flows (no CID, repeated across domains)
        if d_flow_budget > d_flows_created:
            n_rare_piv = min(15, d_flow_budget - d_flows_created)
            for k in range(n_rare_piv):
                sec = BASE_EPOCH_SEC + 9000 + k * 5
                _make_flow(
                    d_idx=d_idx,
                    domain=domain,
                    sensor=ZEEK_SENSORS[k % len(ZEEK_SENSORS)],
                    src_ip=RARE_PIVOT_SRC_IP,
                    dst_ip=RARE_PIVOT_DST_IP,
                    proto="TCP",
                    src_port=41000 + k,
                    dst_port=8443,
                    cid=None,
                    start_sec=sec,
                    duration_sec=6,
                )
                d_flows_created += 1
                rare_pivot_flow_count += 1

        # 4. Remaining Background FlowObservations (overlapping IPs, ~40% NULL CID, ~2% NULL ts)
        bg_flow_idx = 0
        while d_flows_created < d_flow_budget:
            is_null_ts = (bg_flow_idx % 50 == 49)
            src_ip = f"10.80.0.{(bg_flow_idx % 50) + 1}"
            dst_ip = f"10.90.0.{((bg_flow_idx * 7 + rng.randint(0, 2)) % 50) + 1}"
            sport = 20000 + (bg_flow_idx % 20000)
            dport = 443 if (bg_flow_idx % 3 != 0) else 53
            proto = "TCP" if dport != 53 else "UDP"
            sensor = ZEEK_SENSORS[bg_flow_idx % len(ZEEK_SENSORS)]
            cid = (
                compute_community_id(src_ip, dst_ip, proto, src_port=sport, dst_port=dport)
                if (bg_flow_idx % 5 < 3)  # 60% CID, 40% NULL CID
                else None
            )
            start_sec = None if is_null_ts else (BASE_EPOCH_SEC + 10000 + bg_flow_idx)
            _make_flow(
                d_idx=d_idx,
                domain=domain,
                sensor=sensor,
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto=proto,
                src_port=sport,
                dst_port=dport,
                cid=cid,
                start_sec=start_sec,
                duration_sec=5,
            )
            d_flows_created += 1
            bg_flow_idx += 1

        # 5. Remaining Background Unlinked AlertEvents (overlapping IPs, ~2% NULL ts)
        bg_alert_idx = 0
        while d_alerts_created < d_alert_budget:
            is_null_ts = (bg_alert_idx % 50 == 49)
            src_ip = f"10.80.0.{(bg_alert_idx % 50) + 1}"
            dst_ip = f"10.90.0.{((bg_alert_idx * 11 + rng.randint(0, 2)) % 50) + 1}"
            sport = 45000 + (bg_alert_idx % 15000)
            dport = 443 if (bg_alert_idx % 4 != 0) else 80
            proto = "TCP"
            sensor = SURICATA_SENSORS[bg_alert_idx % len(SURICATA_SENSORS)]
            ts_sec = None if is_null_ts else (BASE_EPOCH_SEC + 10000 + bg_alert_idx)
            a = _make_alert(
                d_idx=d_idx,
                domain=domain,
                sensor=sensor,
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto=proto,
                src_port=sport,
                dst_port=dport,
                cid=None,
                ts_sec=ts_sec,
            )
            d_alerts_created += 1
            if is_null_ts:
                cat_null_ts_alerts.append(a.event_id)
            else:
                cat_unmatched_alerts.append(a.event_id)
            bg_alert_idx += 1

    # Assemble bounded stratified correlation sample
    sample_ids: List[str] = []
    if is_combined and correlation_sample_target > 0:
        priority_buckets = [
            [sample_strong_event_id] if sample_strong_event_id else [],
            cat_hotspot_b_alerts,
            cat_hotspot_ab_alerts,
            cat_ambiguous_alerts,
            cat_rejected_oow_alerts,
            cat_sensor_mismatch_alerts,
            cat_null_ts_alerts[:15],
            cat_unmatched_alerts[:35],
            cat_strong_nocid_alerts,
            cat_strong_cid_alerts,
            cat_unmatched_alerts[35:],
        ]
        seen_sample = set()
        for bucket in priority_buckets:
            for ev_id in bucket:
                if len(sample_ids) >= correlation_sample_target:
                    break
                if ev_id not in seen_sample:
                    seen_sample.add(ev_id)
                    sample_ids.append(ev_id)
            if len(sample_ids) >= correlation_sample_target:
                break

    # Compute deterministic 10% time window over background timestamps
    max_bg_span = max(
        100,
        max(flow_domain_targets[0], alert_domain_targets[0]),
    )
    win_len = max(50, max_bg_span // 10)
    window_10pct_start_ns = (BASE_EPOCH_SEC + 10000 + win_len) * 1_000_000_000
    window_10pct_end_ns = (BASE_EPOCH_SEC + 10000 + win_len * 2) * 1_000_000_000

    rare_sid_count = sum(1 for a in alerts if a.sid == RARE_SID)
    common_sid_count = sum(1 for a in alerts if a.sid == COMMON_SID)
    rare_sev_count = sum(1 for a in alerts if a.severity == 1)
    common_sev_count = sum(1 for a in alerts if a.severity == 3)

    stats: Dict[str, Any] = {
        "total_observations": len(flows) + len(alerts),
        "total_flows": len(flows),
        "total_alerts": len(alerts),
        "domains": list(domain_tuple),
        "distinct_scoped_ips": len(scoped_ids_set),
        "distinct_alert_definitions": len(definition_ids_set),
        "null_cid_flows": null_cid_flows,
        "null_ts_flows": null_ts_flows,
        "null_ts_alerts": null_ts_alerts,
        "hotspot_path_b_flows": hotspot_path_b_flow_count,
        "hotspot_path_ab_flows": hotspot_path_ab_flow_count,
        "dense_ambiguous_flows": dense_ambiguous_flow_count,
        "rare_pivot_flows": rare_pivot_flow_count,
        "rare_sid_alerts": rare_sid_count,
        "common_sid_alerts": common_sid_count,
        "rare_severity_1_alerts": rare_sev_count,
        "common_severity_3_alerts": common_sev_count,
        "correlation_sample_size": len(sample_ids),
    }

    return BenchmarkDatasetBundle(
        scenario_name=scenario_name,
        seed=seed,
        domains=domain_tuple,
        execution_id=resolved_exec_id,
        domain_prefix=domain_prefix,
        ruleset_namespace=resolved_ruleset,
        flows=tuple(flows),
        alerts=tuple(alerts),
        flow_ids=tuple(f.observation_id for f in flows),
        alert_ids=tuple(a.event_id for a in alerts),
        definition_ids=tuple(sorted(definition_ids_set)),
        scoped_ids=tuple(sorted(scoped_ids_set)),
        correlation_sample_event_ids=tuple(sample_ids),
        sample_strong_event_id=sample_strong_event_id or sample_any_alert_event_id,
        sample_strong_sensor_id=sample_strong_sensor_id or SURICATA_SENSORS[0],
        sample_strong_cid=sample_strong_cid or sample_any_flow_cid,
        sample_strong_src_scoped_id=sample_strong_src_scoped_id,
        sample_strong_dst_scoped_id=sample_strong_dst_scoped_id,
        hotspot_path_b_src_scoped_id=hotspot_path_b_src_scoped_id,
        hotspot_path_b_dst_scoped_id=hotspot_path_b_dst_scoped_id,
        hotspot_path_b_event_id=hotspot_path_b_event_id,
        hotspot_path_ab_cid=hotspot_path_ab_cid,
        hotspot_path_ab_src_scoped_id=hotspot_path_ab_src_scoped_id,
        hotspot_path_ab_dst_scoped_id=hotspot_path_ab_dst_scoped_id,
        hotspot_path_ab_event_id=hotspot_path_ab_event_id,
        sample_any_alert_event_id=sample_any_alert_event_id,
        sample_any_flow_cid=sample_any_flow_cid,
        window_10pct_start_ns=window_10pct_start_ns,
        window_10pct_end_ns=window_10pct_end_ns,
        stats=stats,
    )


# ---------------------------------------------------------------------------
# Ingestion, Correlation, Query Measurement, Telemetry & Cleanup
# ---------------------------------------------------------------------------


def ingest_benchmark_dataset(
    driver,
    bundle: BenchmarkDatasetBundle,
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Ingest synthetic flows & alerts via production Neo4jRepository write paths."""
    verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    repo = Neo4jRepository(driver, batch_size=batch_size)

    flow_stats: Dict[str, Any] = {
        "flows_received": 0,
        "flows_created": 0,
        "batches_committed": 0,
        "elapsed_ms": 0.0,
        "obs_per_sec": 0.0,
    }
    if bundle.flows:
        t0 = time.perf_counter()
        summary = repo.write_zeek_observations(bundle.flows, batch_size=batch_size)
        elapsed_sec = time.perf_counter() - t0
        flow_stats = {
            "flows_received": summary.total_received,
            "flows_created": summary.created_count,
            "batches_committed": summary.batches_committed,
            "elapsed_ms": round(elapsed_sec * 1000.0, 2),
            "obs_per_sec": round(summary.created_count / elapsed_sec, 1) if elapsed_sec > 0 else 0.0,
        }

    alert_stats: Dict[str, Any] = {
        "alerts_received": 0,
        "alerts_created": 0,
        "definitions_created": 0,
        "batches_committed": 0,
        "elapsed_ms": 0.0,
        "obs_per_sec": 0.0,
    }
    if bundle.alerts:
        t1 = time.perf_counter()
        summary = repo.write_suricata_alert_events(bundle.alerts, batch_size=batch_size)
        elapsed_sec = time.perf_counter() - t1
        alert_stats = {
            "alerts_received": summary.total_received,
            "alerts_created": summary.created_count,
            "definitions_created": summary.definitions_created_count,
            "batches_committed": summary.batches_committed,
            "elapsed_ms": round(elapsed_sec * 1000.0, 2),
            "obs_per_sec": round(summary.created_count / elapsed_sec, 1) if elapsed_sec > 0 else 0.0,
        }

    total_obs = flow_stats["flows_created"] + alert_stats["alerts_created"]
    total_ms = flow_stats["elapsed_ms"] + alert_stats["elapsed_ms"]
    combined_ops = round(total_obs / (total_ms / 1000.0), 1) if total_ms > 0 else 0.0

    return {
        "batch_size": batch_size,
        "zeek_flows": flow_stats,
        "suricata_alerts": alert_stats,
        "total_observations_created": total_obs,
        "total_elapsed_ms": round(total_ms, 2),
        "combined_obs_per_sec": combined_ops,
    }


def _probe_candidate_query(
    driver,
    *,
    name: str,
    cypher: str,
    params: Dict[str, Any],
    candidate_cap: int,
) -> Dict[str, Any]:
    """Measure one Path A/B candidate retrieval probe including truncation detection."""
    with driver.session() as session:
        t0 = time.perf_counter()
        res = session.run(f"CYPHER replan=force PROFILE {cypher}", **params)
        rows = list(res)
        summary = res.consume()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        plan = summarize_plan_tree(summary.profile)
    return {
        "probe": name,
        "rows_returned": len(rows),
        "candidate_cap": candidate_cap,
        "truncated": len(rows) > candidate_cap,
        "elapsed_ms": round(elapsed_ms, 3),
        "db_hits": plan["total_db_hits"],
        "access_operators": plan["access_operators"],
    }


def benchmark_correlation(
    driver,
    bundle: BenchmarkDatasetBundle,
    *,
    candidate_cap: int = DEFAULT_CANDIDATE_CAP,
    batch_size: int = 50,
) -> Optional[Dict[str, Any]]:
    """Run real Phase 4A+4B correlation over the stratified sample and probe Path A/B."""
    if not bundle.correlation_sample_event_ids:
        return None

    sensor_policy = SensorPairingPolicy.from_explicit_pairs(BENCH_EXPLICIT_SENSOR_PAIRS)
    policy = CorrelationPolicy(
        sensor_policy=sensor_policy,
        candidate_cap=candidate_cap,
    )

    sample_ids = list(bundle.correlation_sample_event_ids)
    t0 = time.perf_counter()
    summary = run_alert_flow_correlation(
        driver=driver,
        policy=policy,
        event_ids=sample_ids,
        max_alerts=len(sample_ids),
        batch_size=batch_size,
        dry_run=False,
    )
    elapsed_sec = time.perf_counter() - t0

    allowed_edge_sensors = list(BENCH_EXPLICIT_SENSOR_PAIRS["suricata-edge-01"])
    allowed_strong_sensors = list(
        BENCH_EXPLICIT_SENSOR_PAIRS.get(
            bundle.sample_strong_sensor_id,
            BENCH_EXPLICIT_SENSOR_PAIRS["suricata-edge-01"],
        )
    )
    primary_domain = bundle.domains[0]
    fetch_limit = candidate_cap + 1
    probes: List[Dict[str, Any]] = []
    if bundle.sample_strong_cid:
        probes.append(
            _probe_candidate_query(
                driver,
                name="path_a_cid_sparse",
                cypher=CYPHER_RETRIEVE_CANDIDATES_BY_CID,
                params={
                    "community_id": bundle.sample_strong_cid,
                    "routing_domain_id": primary_domain,
                    "allowed_sensors": allowed_strong_sensors,
                    "fetch_limit": fetch_limit,
                },
                candidate_cap=candidate_cap,
            )
        )
    if bundle.sample_strong_src_scoped_id and bundle.sample_strong_dst_scoped_id:
        probes.append(
            _probe_candidate_query(
                driver,
                name="path_b_endpoints_sparse",
                cypher=CYPHER_RETRIEVE_CANDIDATES_BY_ENDPOINTS,
                params={
                    "src_scoped_id": bundle.sample_strong_src_scoped_id,
                    "dst_scoped_id": bundle.sample_strong_dst_scoped_id,
                    "routing_domain_id": primary_domain,
                    "allowed_sensors": allowed_strong_sensors,
                    "fetch_limit": fetch_limit,
                },
                candidate_cap=candidate_cap,
            )
        )
    if bundle.stats["hotspot_path_b_flows"] > 0:
        probes.append(
            _probe_candidate_query(
                driver,
                name="path_b_endpoints_cap_pressure",
                cypher=CYPHER_RETRIEVE_CANDIDATES_BY_ENDPOINTS,
                params={
                    "src_scoped_id": bundle.hotspot_path_b_src_scoped_id,
                    "dst_scoped_id": bundle.hotspot_path_b_dst_scoped_id,
                    "routing_domain_id": primary_domain,
                    "allowed_sensors": allowed_edge_sensors,
                    "fetch_limit": fetch_limit,
                },
                candidate_cap=candidate_cap,
            )
        )
    if bundle.stats["hotspot_path_ab_flows"] > 0:
        probes.append(
            _probe_candidate_query(
                driver,
                name="path_a_cid_cap_pressure",
                cypher=CYPHER_RETRIEVE_CANDIDATES_BY_CID,
                params={
                    "community_id": bundle.hotspot_path_ab_cid,
                    "routing_domain_id": primary_domain,
                    "allowed_sensors": allowed_edge_sensors,
                    "fetch_limit": fetch_limit,
                },
                candidate_cap=candidate_cap,
            )
        )

    return {
        "policy_mode": "EXPLICIT_PAIRS",
        "explicit_sensor_pairs": {k: list(v) for k, v in BENCH_EXPLICIT_SENSOR_PAIRS.items()},
        "candidate_cap": candidate_cap,
        "policy_fingerprint": summary.policy_fingerprint,
        "alerts_evaluated": summary.alerts_evaluated,
        "batch_size": batch_size,
        "batches_committed": summary.batches_committed,
        "elapsed_ms": round(elapsed_sec * 1000.0, 2),
        "alerts_per_sec": round(summary.alerts_evaluated / elapsed_sec, 2) if elapsed_sec > 0 else 0.0,
        "outcomes": {
            "strong": summary.strong,
            "ambiguous": summary.ambiguous,
            "insufficient": summary.insufficient,
            "rejected": summary.rejected,
            "candidate_cap_exceeded": summary.candidate_cap_exceeded,
            "retrieval_errors": summary.retrieval_errors,
            "incomplete_evaluations": summary.incomplete_evaluations,
        },
        "persistence": {
            "correlations_created": summary.correlations_created,
            "correlations_unchanged": summary.correlations_unchanged,
            "correlations_updated": summary.correlations_updated,
            "stale_correlations_removed": summary.stale_correlations_removed,
        },
        "path_a_b_probes": probes,
    }


def build_benchmark_query_suite(
    bundle: BenchmarkDatasetBundle,
    *,
    deep_offset: int,
) -> List[Dict[str, Any]]:
    """Build exact production-shaped Cypher queries tailored to the active workload."""
    queries: List[Dict[str, Any]] = []
    primary_domain = bundle.domains[0]

    def _add(name: str, category: str, cypher: str, params: Dict[str, Any]) -> None:
        queries.append(
            {
                "name": name,
                "category": category,
                "cypher": cypher.strip(),
                "params": params,
            }
        )

    has_alerts = len(bundle.alerts) > 0
    has_flows = len(bundle.flows) > 0
    is_combined = has_alerts and has_flows

    if has_alerts:
        c_sid, p_sid = _build_triage_alert_queries(["ae.sid = $sid"])
        _add("ae_triage_sid_rare_count", "alert_triage", c_sid, {"source_type": "suricata", "sid": RARE_SID})
        _add(
            "ae_triage_sid_rare_page",
            "alert_triage",
            p_sid,
            {"source_type": "suricata", "sid": RARE_SID, "offset": 0, "limit": 50},
        )
        _add("ae_triage_sid_common_count", "alert_triage", c_sid, {"source_type": "suricata", "sid": COMMON_SID})
        _add(
            "ae_triage_sid_common_page",
            "alert_triage",
            p_sid,
            {"source_type": "suricata", "sid": COMMON_SID, "offset": 0, "limit": 50},
        )

        c_sev, p_sev = _build_triage_alert_queries(["ae.severity = $severity"])
        _add("ae_triage_sev_rare_count", "alert_triage", c_sev, {"source_type": "suricata", "severity": 1})
        _add(
            "ae_triage_sev_rare_page",
            "alert_triage",
            p_sev,
            {"source_type": "suricata", "severity": 1, "offset": 0, "limit": 50},
        )
        _add("ae_triage_sev_common_count", "alert_triage", c_sev, {"source_type": "suricata", "severity": 3})
        _add(
            "ae_triage_sev_common_page",
            "alert_triage",
            p_sev,
            {"source_type": "suricata", "severity": 3, "offset": 0, "limit": 50},
        )

        c_dt, p_dt = _build_triage_alert_queries(
            [
                "ae.routing_domain_id = $routing_domain_id",
                "ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns >= $start_epoch_ns",
                "ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns <= $end_epoch_ns",
            ]
        )
        _add(
            "ae_triage_domain_time_10pct_count",
            "alert_triage",
            c_dt,
            {
                "source_type": "suricata",
                "routing_domain_id": primary_domain,
                "start_epoch_ns": bundle.window_10pct_start_ns,
                "end_epoch_ns": bundle.window_10pct_end_ns,
            },
        )
        _add(
            "ae_triage_domain_time_10pct_page",
            "alert_triage",
            p_dt,
            {
                "source_type": "suricata",
                "routing_domain_id": primary_domain,
                "start_epoch_ns": bundle.window_10pct_start_ns,
                "end_epoch_ns": bundle.window_10pct_end_ns,
                "offset": 0,
                "limit": 50,
            },
        )

        _, p_all = _build_triage_alert_queries([])
        _add(
            "ae_triage_shallow_offset_0",
            "pagination",
            p_all,
            {"source_type": "suricata", "offset": 0, "limit": 50},
        )
        effective_ae_deep = min(deep_offset, max(0, len(bundle.alerts) - 50))
        _add(
            f"ae_triage_deep_offset_{effective_ae_deep}",
            "pagination",
            p_all,
            {"source_type": "suricata", "offset": effective_ae_deep, "limit": 50},
        )

        if bundle.sample_strong_event_id:
            _add(
                "inv_graph_alert_lookup",
                "investigation_graph",
                """
                MATCH (ae:AlertEvent {event_id: $event_id})
                WHERE ae.source_type = 'suricata'
                  AND ae.routing_domain_id IS NOT NULL
                  AND trim(ae.routing_domain_id) <> ''
                  AND NOT ae.routing_domain_id CONTAINS '#'
                  AND ($routing_domain_id IS NULL OR toLower(trim(ae.routing_domain_id)) = $routing_domain_id)
                RETURN ae.event_id AS event_id,
                       [(ae)-[:HAS_SOURCE]->(src_ip:IPAddress) | src_ip.scoped_id] AS src_endpoints,
                       [(ae)-[:HAS_DESTINATION]->(dst_ip:IPAddress) | dst_ip.scoped_id] AS dst_endpoints,
                       [(ae)-[:TRIGGERED_RULE]->(ad:AlertDefinition) | ad.definition_id] AS alert_definitions
                """,
                {
                    "event_id": bundle.sample_strong_event_id,
                    "routing_domain_id": primary_domain,
                },
            )

    if has_flows:
        fc_dt, fp_dt = _build_flow_triage_queries(
            [
                "fo.routing_domain_id = $routing_domain_id",
                "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns >= $start_epoch_ns_min",
                "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns <= $start_epoch_ns_max",
            ]
        )
        _add(
            "fo_triage_domain_time_10pct_count",
            "flow_triage",
            fc_dt,
            {
                "source_type": "zeek",
                "routing_domain_id": primary_domain,
                "start_epoch_ns_min": bundle.window_10pct_start_ns,
                "start_epoch_ns_max": bundle.window_10pct_end_ns,
            },
        )
        _add(
            "fo_triage_domain_time_10pct_page",
            "flow_triage",
            fp_dt,
            {
                "source_type": "zeek",
                "routing_domain_id": primary_domain,
                "start_epoch_ns_min": bundle.window_10pct_start_ns,
                "start_epoch_ns_max": bundle.window_10pct_end_ns,
                "offset": 0,
                "limit": 50,
            },
        )

        _, fp_piv_rare = _build_flow_triage_queries(
            [
                "fo.routing_domain_id = $routing_domain_id",
                "fo.src_ip = $src_ip",
                "fo.dst_ip = $dst_ip",
            ]
        )
        _add(
            "fo_pivot_domain_src_dst_rare_page",
            "flow_pivot",
            fp_piv_rare,
            {
                "source_type": "zeek",
                "routing_domain_id": primary_domain,
                "src_ip": RARE_PIVOT_SRC_IP,
                "dst_ip": RARE_PIVOT_DST_IP,
                "offset": 0,
                "limit": 50,
            },
        )

        _, fp_piv_src = _build_flow_triage_queries(
            ["fo.routing_domain_id = $routing_domain_id", "fo.src_ip = $src_ip"]
        )
        _add(
            "fo_pivot_domain_src_common_page",
            "flow_pivot",
            fp_piv_src,
            {
                "source_type": "zeek",
                "routing_domain_id": primary_domain,
                "src_ip": COMMON_SRC_IP,
                "offset": 0,
                "limit": 50,
            },
        )

        if bundle.sample_strong_cid:
            _, fp_cid = _build_flow_triage_queries(
                ["fo.routing_domain_id = $routing_domain_id", "fo.community_id = $community_id"]
            )
            _add(
                "fo_pivot_domain_cid_page",
                "flow_pivot",
                fp_cid,
                {
                    "source_type": "zeek",
                    "routing_domain_id": primary_domain,
                    "community_id": bundle.sample_strong_cid,
                    "offset": 0,
                    "limit": 50,
                },
            )

        _, fp_all = _build_flow_triage_queries([])
        _add(
            "fo_triage_shallow_offset_0",
            "pagination",
            fp_all,
            {"source_type": "zeek", "offset": 0, "limit": 50},
        )
        effective_fo_deep = min(deep_offset, max(0, len(bundle.flows) - 50))
        _add(
            f"fo_triage_deep_offset_{effective_fo_deep}",
            "pagination",
            fp_all,
            {"source_type": "zeek", "offset": effective_fo_deep, "limit": 50},
        )

    if is_combined:
        _add(
            "corr_count_correlations_domain",
            "correlation",
            CYPHER_COUNT_ALERT_FLOW_CORRELATIONS,
            {
                "event_id": None,
                "observation_id": None,
                "routing_domain_id": primary_domain,
                "verification_status": None,
                "include_unverified": False,
            },
        )
        _add(
            "corr_list_correlations_domain_page",
            "correlation",
            CYPHER_LIST_ALERT_FLOW_CORRELATIONS,
            {
                "event_id": None,
                "observation_id": None,
                "routing_domain_id": primary_domain,
                "verification_status": None,
                "include_unverified": False,
                "offset": 0,
                "limit": 50,
            },
        )
        if bundle.sample_strong_event_id:
            _add(
                "inv_graph_fetch_correlations",
                "investigation_graph",
                """
                MATCH (ae:AlertEvent {event_id: $event_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
                WHERE ae.source_type = 'suricata'
                  AND ae.routing_domain_id = $ae_domain
                  AND fo.source_type = 'zeek'
                  AND fo.routing_domain_id = ae.routing_domain_id
                  AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
                  AND coalesce(r.verification_status, 'verified') IN $allowed_statuses
                ORDER BY CASE WHEN coalesce(r.verification_status, 'verified') = 'verified' THEN 0 ELSE 1 END ASC,
                         CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                         fo.start_epoch_ns ASC,
                         fo.observation_id ASC
                LIMIT $fetch_limit
                RETURN fo.observation_id AS observation_id, r.evidence_digest AS evidence_digest
                """,
                {
                    "event_id": bundle.sample_strong_event_id,
                    "ae_domain": primary_domain,
                    "allowed_statuses": ["verified"],
                    "fetch_limit": 26,
                },
            )

    return queries


def measure_single_query(
    driver,
    *,
    name: str,
    category: str,
    cypher: str,
    params: Dict[str, Any],
    warm_samples: int = DEFAULT_WARM_SAMPLES,
) -> Dict[str, Any]:
    """Measure cold latency (after clearQueryCaches), N warm latencies, and EXPLAIN/PROFILE."""
    with driver.session() as session:
        # 1. Cold measurement: clear query caches immediately before execution
        cache_cleared = True
        try:
            session.run("CALL db.clearQueryCaches()").consume()
        except Exception:
            cache_cleared = False

        t0 = time.perf_counter()
        cold_res = session.run(cypher, **params)
        cold_rows = list(cold_res)
        cold_res.consume()
        cold_ms = (time.perf_counter() - t0) * 1000.0

        # 2. Warm measurements: N back-to-back runs without clearing query caches
        warm_ms_list: List[float] = []
        for _ in range(warm_samples):
            tw = time.perf_counter()
            w_res = session.run(cypher, **params)
            list(w_res)
            w_res.consume()
            warm_ms_list.append((time.perf_counter() - tw) * 1000.0)

        # 3. EXPLAIN + PROFILE for exact access operators and dbHits
        explain_res = session.run(f"CYPHER replan=force EXPLAIN {cypher}", **params)
        explain_summary = explain_res.consume()
        explain_info = summarize_plan_tree(explain_summary.plan)

        profile_res = session.run(f"CYPHER replan=force PROFILE {cypher}", **params)
        profile_rows = list(profile_res)
        profile_summary = profile_res.consume()
        profile_info = summarize_plan_tree(profile_summary.profile)

    first_row_total = None
    if len(cold_rows) == 1 and "total" in cold_rows[0].keys():
        first_row_total = int(cold_rows[0]["total"])

    latency = summarize_latencies(cold_ms, warm_ms_list)
    return {
        "name": name,
        "category": category,
        "cache_cleared_before_cold": cache_cleared,
        "rows_returned": len(profile_rows),
        "count_total": first_row_total,
        **latency,
        "db_hits": profile_info["total_db_hits"],
        "explain_access_operators": explain_info["access_operators"],
        "profile_access_operators": profile_info["access_operators"],
    }


def collect_neo4j_telemetry(driver) -> Dict[str, Any]:
    """Collect real Neo4j node/relationship counts and best-effort JMX/store size telemetry."""
    node_counts: Dict[str, int] = {}
    rel_counts: Dict[str, int] = {}
    total_nodes = 0
    total_rels = 0

    with driver.session() as session:
        rec_n = session.run("MATCH (n) RETURN count(n) AS c").single()
        total_nodes = int(rec_n["c"]) if rec_n else 0
        rec_r = session.run("MATCH ()-[r]->() RETURN count(r) AS c").single()
        total_rels = int(rec_r["c"]) if rec_r else 0

        for row in session.run(
            "MATCH (n) UNWIND labels(n) AS lbl RETURN lbl, count(*) AS c ORDER BY lbl ASC"
        ).data():
            node_counts[str(row["lbl"])] = int(row["c"])

        for row in session.run(
            "MATCH ()-[r]->() RETURN type(r) AS rel, count(*) AS c ORDER BY rel ASC"
        ).data():
            rel_counts[str(row["rel"])] = int(row["c"])

        def _try_jmx(query_pattern: str) -> Dict[str, Any]:
            try:
                rows = session.run(
                    "CALL dbms.queryJmx($pat) YIELD name, attributes RETURN name, attributes",
                    pat=query_pattern,
                ).data()
                if not rows:
                    return {"status": "unavailable", "reason": "no_jmx_mbeans_returned"}
                extracted: Dict[str, Any] = {}
                for row in rows:
                    attrs = row.get("attributes") or {}
                    clean_attrs: Dict[str, Any] = {}
                    for k, v in attrs.items():
                        val = v.get("value") if isinstance(v, dict) and "value" in v else v
                        if isinstance(val, (int, float, str, bool)) or val is None:
                            clean_attrs[str(k)] = val
                        elif isinstance(val, dict):
                            clean_attrs[str(k)] = {
                                str(sk): sv
                                for sk, sv in val.items()
                                if isinstance(sv, (int, float, str, bool)) or sv is None
                            }
                    extracted[str(row.get("name") or query_pattern)] = clean_attrs
                return {"status": "ok", "data": extracted}
            except Exception as exc:
                return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"}

        jvm_memory = _try_jmx("java.lang:type=Memory")
        store_sizes = _try_jmx("org.neo4j:instance=kernel#0,name=Store sizes")
        page_cache = _try_jmx("org.neo4j:instance=kernel#0,name=Page cache")

        db_status: Dict[str, Any]
        try:
            db_rows = session.run(
                "SHOW DATABASES YIELD name, currentStatus, store WHERE name = 'neo4j' "
                "RETURN name, currentStatus, store"
            ).data()
            db_status = {"status": "ok", "rows": db_rows} if db_rows else {"status": "unavailable"}
        except Exception as exc:
            db_status = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"}

    return {
        "total_nodes": total_nodes,
        "total_relationships": total_rels,
        "node_counts_by_label": node_counts,
        "relationship_counts_by_type": rel_counts,
        "neo4j_jvm_memory": jvm_memory,
        "neo4j_store_sizes": store_sizes,
        "neo4j_page_cache": page_cache,
        "neo4j_database_info": db_status,
    }


def collect_client_memory(tracemalloc_peak_bytes: int) -> Dict[str, Any]:
    """Collect Python client tracemalloc peak and OS max RSS (Linux/macOS)."""
    ru_maxrss_kb: Optional[float] = None
    if _posix_resource is not None:
        try:
            raw_rss = float(_posix_resource.getrusage(_posix_resource.RUSAGE_SELF).ru_maxrss)
            # Linux reports KiB; macOS reports bytes.
            if sys.platform == "darwin":
                ru_maxrss_kb = raw_rss / 1024.0
            else:
                ru_maxrss_kb = raw_rss
        except Exception:
            ru_maxrss_kb = None

    return {
        "python_tracemalloc_peak_bytes": int(tracemalloc_peak_bytes),
        "python_tracemalloc_peak_mb": round(tracemalloc_peak_bytes / (1024.0 * 1024.0), 2),
        "process_ru_maxrss_mb": round(ru_maxrss_kb / 1024.0, 2) if ru_maxrss_kb is not None else "unavailable",
    }


def cleanup_benchmark_dataset(
    driver,
    bundle: BenchmarkDatasetBundle,
    *,
    chunk_size: int = 2000,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> int:
    """Delete ONLY synthetic entities strictly owned by this benchmark bundle (ZERO DETACH DELETE).

    Safety invariants:
    - Verifies database provenance before deleting.
    - ZERO `DETACH DELETE` across all node labels.
    - Every deletion requires `size(labels(n)) = 1`, exact current-run IDs, and
      strict current-run `domain_prefix` / `ruleset_namespace`.
    - Explicitly deletes ONLY owned V2 relationships targeting current-run
      entities, then deletes nodes via ordinary `DELETE` ONLY when unattached
      (`NOT (n)--()`), or for `:IPAddress` ONLY when its sole relationship(s)
      are verified outgoing `IN_DOMAIN` edges to current-run `:RoutingDomain`.
    - Returns honest post-cleanup count of remaining current-run synthetic nodes.
    """
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    target_db = provenance["target_database"] or "neo4j"

    domain_prefix = bundle.domain_prefix
    ruleset_namespace = bundle.ruleset_namespace
    all_alert_ids = list(bundle.alert_ids)
    all_flow_ids = list(bundle.flow_ids)
    all_scoped_ids = list(bundle.scoped_ids)
    all_def_ids = list(bundle.definition_ids)
    all_domains = list(bundle.domains)

    with driver.session(database=target_db) as session:
        # 1a. Explicitly delete ONLY owned CORRELATED_WITH edges between current-run alerts & flows
        if all_alert_ids and all_flow_ids:
            session.run(
                """
                MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $alert_ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(fo)) = 1
                  AND fo.observation_id IN $flow_ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                DELETE r
                """,
                alert_ids=all_alert_ids,
                flow_ids=all_flow_ids,
                domain_prefix=domain_prefix,
            ).consume()

        # 1b. Explicitly delete owned outgoing AlertEvent V2 edges, then DELETE unattached AlertEvents
        for i in range(0, len(all_alert_ids), chunk_size):
            chunk = all_alert_ids[i : i + chunk_size]
            session.run(
                """
                MATCH (ae:AlertEvent)-[r]->(other)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(other)) = 1
                  AND (
                      (type(r) IN ['HAS_SOURCE', 'HAS_DESTINATION']
                       AND other:IPAddress
                       AND other.scoped_id IN $scoped_ids
                       AND other.routing_domain_id IS NOT NULL
                       AND other.routing_domain_id IS :: STRING NOT NULL
                       AND other.routing_domain_id STARTS WITH $domain_prefix)
                      OR (type(r) = 'TRIGGERED_RULE'
                          AND other:AlertDefinition
                          AND other.definition_id IN $definition_ids
                          AND other.ruleset_namespace IS NOT NULL
                          AND other.ruleset_namespace IS :: STRING NOT NULL
                          AND other.ruleset_namespace = $ruleset_namespace)
                  )
                DELETE r
                """,
                ids=chunk,
                scoped_ids=all_scoped_ids,
                definition_ids=all_def_ids,
                domain_prefix=domain_prefix,
                ruleset_namespace=ruleset_namespace,
            ).consume()
            session.run(
                """
                MATCH (ae:AlertEvent)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT (ae)--()
                DELETE ae
                """,
                ids=chunk,
                domain_prefix=domain_prefix,
            ).consume()

        # 2. Explicitly delete owned outgoing FlowObservation V2 edges, then DELETE unattached FlowObservations
        for i in range(0, len(all_flow_ids), chunk_size):
            chunk = all_flow_ids[i : i + chunk_size]
            session.run(
                """
                MATCH (fo:FlowObservation)-[r]->(other)
                WHERE size(labels(fo)) = 1
                  AND fo.observation_id IN $ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(other)) = 1
                  AND type(r) IN ['HAS_ORIGINATOR', 'HAS_RESPONDER']
                  AND other:IPAddress
                  AND other.scoped_id IN $scoped_ids
                  AND other.routing_domain_id IS NOT NULL
                  AND other.routing_domain_id IS :: STRING NOT NULL
                  AND other.routing_domain_id STARTS WITH $domain_prefix
                DELETE r
                """,
                ids=chunk,
                scoped_ids=all_scoped_ids,
                domain_prefix=domain_prefix,
            ).consume()
            session.run(
                """
                MATCH (fo:FlowObservation)
                WHERE size(labels(fo)) = 1
                  AND fo.observation_id IN $ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT (fo)--()
                DELETE fo
                """,
                ids=chunk,
                domain_prefix=domain_prefix,
            ).consume()

        # 3. Generalized allowlist guard on IPAddress: delete ONLY verified IN_DOMAIN edge + ordinary DELETE ip
        for i in range(0, len(all_scoped_ids), chunk_size):
            chunk = all_scoped_ids[i : i + chunk_size]
            session.run(
                """
                MATCH (ip:IPAddress)
                WHERE size(labels(ip)) = 1
                  AND ip.scoped_id IN $ids
                  AND ip.routing_domain_id IS NOT NULL
                  AND ip.routing_domain_id IS :: STRING NOT NULL
                  AND ip.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT EXISTS {
                      MATCH (ip)-[r]-(other)
                      WHERE NOT coalesce(
                          startNode(r) = ip
                          AND type(r) = 'IN_DOMAIN'
                          AND size(labels(other)) = 1
                          AND other:RoutingDomain
                          AND other.domain_id IS NOT NULL
                          AND other.domain_id IS :: STRING NOT NULL
                          AND other.domain_id IN $domains
                          AND other.domain_id STARTS WITH $domain_prefix,
                          false
                      )
                  }
                OPTIONAL MATCH (ip)-[rd_rel:IN_DOMAIN]->(rd:RoutingDomain)
                WHERE size(labels(rd)) = 1
                  AND rd.domain_id IS NOT NULL
                  AND rd.domain_id IS :: STRING NOT NULL
                  AND rd.domain_id IN $domains
                  AND rd.domain_id STARTS WITH $domain_prefix
                DELETE rd_rel, ip
                """,
                ids=chunk,
                domains=all_domains,
                domain_prefix=domain_prefix,
            ).consume()

        # 4. Delete AlertDefinitions ONLY when strictly unattached (zero relationships of any kind)
        if all_def_ids:
            session.run(
                """
                MATCH (ad:AlertDefinition)
                WHERE size(labels(ad)) = 1
                  AND ad.definition_id IN $ids
                  AND ad.ruleset_namespace IS NOT NULL
                  AND ad.ruleset_namespace IS :: STRING NOT NULL
                  AND ad.ruleset_namespace = $ruleset_namespace
                  AND NOT (ad)--()
                DELETE ad
                """,
                ids=all_def_ids,
                ruleset_namespace=ruleset_namespace,
            ).consume()

        # 5. Delete RoutingDomains ONLY when strictly unattached (zero relationships of any kind)
        if all_domains:
            session.run(
                """
                MATCH (rd:RoutingDomain)
                WHERE size(labels(rd)) = 1
                  AND rd.domain_id IN $ids
                  AND rd.domain_id IS NOT NULL
                  AND rd.domain_id IS :: STRING NOT NULL
                  AND rd.domain_id STARTS WITH $domain_prefix
                  AND NOT (rd)--()
                DELETE rd
                """,
                ids=all_domains,
                domain_prefix=domain_prefix,
            ).consume()

        # 6. Post-cleanup residual verification scoped to current-run synthetic entities
        rec = session.run(
            """
            RETURN
                COUNT {
                    MATCH (ae:AlertEvent)
                    WHERE size(labels(ae)) = 1
                      AND ae.event_id IN $alert_ids
                      AND ae.routing_domain_id IS NOT NULL
                      AND ae.routing_domain_id IS :: STRING NOT NULL
                      AND ae.routing_domain_id STARTS WITH $domain_prefix
                }
                + COUNT {
                    MATCH (fo:FlowObservation)
                    WHERE size(labels(fo)) = 1
                      AND fo.observation_id IN $flow_ids
                      AND fo.routing_domain_id IS NOT NULL
                      AND fo.routing_domain_id IS :: STRING NOT NULL
                      AND fo.routing_domain_id STARTS WITH $domain_prefix
                }
                + COUNT {
                    MATCH (ip:IPAddress)
                    WHERE size(labels(ip)) = 1
                      AND ip.scoped_id IN $scoped_ids
                      AND ip.routing_domain_id IS NOT NULL
                      AND ip.routing_domain_id IS :: STRING NOT NULL
                      AND ip.routing_domain_id STARTS WITH $domain_prefix
                }
                + COUNT {
                    MATCH (ad:AlertDefinition)
                    WHERE size(labels(ad)) = 1
                      AND ad.definition_id IN $definition_ids
                      AND ad.ruleset_namespace IS NOT NULL
                      AND ad.ruleset_namespace IS :: STRING NOT NULL
                      AND ad.ruleset_namespace = $ruleset_namespace
                }
                + COUNT {
                    MATCH (rd:RoutingDomain)
                    WHERE size(labels(rd)) = 1
                      AND rd.domain_id IN $domains
                      AND rd.domain_id IS NOT NULL
                      AND rd.domain_id IS :: STRING NOT NULL
                      AND rd.domain_id STARTS WITH $domain_prefix
                } AS remaining
            """,
            alert_ids=all_alert_ids,
            flow_ids=all_flow_ids,
            scoped_ids=all_scoped_ids,
            definition_ids=all_def_ids,
            domains=all_domains,
            domain_prefix=domain_prefix,
            ruleset_namespace=ruleset_namespace,
        ).single()
        if rec is None:
            return 0
        raw_rem = rec["remaining"] if isinstance(rec, dict) else rec.get("remaining")
        return int(raw_rem) if raw_rem is not None else 0


# ---------------------------------------------------------------------------
# Scenario & Full Benchmark Orchestration
# ---------------------------------------------------------------------------


def run_benchmark_scenario(
    driver,
    spec: ScenarioSpec,
    *,
    seed: int = DEFAULT_SEED,
    batch_size: int = DEFAULT_BATCH_SIZE,
    warm_samples: int = DEFAULT_WARM_SAMPLES,
    candidate_cap: int = DEFAULT_CANDIDATE_CAP,
    execution_id: Optional[str] = None,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute one complete isolated benchmark scenario with guaranteed teardown."""
    # Fail-closed provenance & empty-DB verification BEFORE every scenario write!
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    target_db = provenance["target_database"] or "neo4j"
    assert_benchmark_database_is_empty(driver, database=target_db)

    tracemalloc_was_running = tracemalloc.is_tracing()
    if not tracemalloc_was_running:
        tracemalloc.start()
    else:
        tracemalloc.reset_peak()

    t_gen0 = time.perf_counter()
    bundle = build_benchmark_dataset(
        scenario_name=spec.name,
        total_flows=spec.total_flows,
        total_alerts=spec.total_alerts,
        seed=seed,
        candidate_cap=candidate_cap,
        correlation_sample_target=spec.correlation_sample_target,
        execution_id=execution_id,
    )
    dataset_gen_ms = round((time.perf_counter() - t_gen0) * 1000.0, 2)

    remaining_after_cleanup = -1
    try:
        ingest_report = ingest_benchmark_dataset(
            driver,
            bundle,
            batch_size=batch_size,
            database=target_db,
            expected_db_id=provenance["db_id"],
        )

        # Ensure indexes are ONLINE and resample statistics synchronously before correlation/queries
        with driver.session(database=target_db) as session:
            session.run("CALL db.awaitIndexes(60)").consume()
        resampled_indexes = resample_online_range_indexes(driver)

        correlation_report = benchmark_correlation(
            driver,
            bundle,
            candidate_cap=candidate_cap,
        )

        # Resample again after correlation edges are written before query latency suite
        if correlation_report is not None:
            resample_online_range_indexes(driver)

        query_suite = build_benchmark_query_suite(bundle, deep_offset=spec.deep_offset)
        query_results: List[Dict[str, Any]] = []
        for q in query_suite:
            q_res = measure_single_query(
                driver,
                name=q["name"],
                category=q["category"],
                cypher=q["cypher"],
                params=q["params"],
                warm_samples=warm_samples,
            )
            query_results.append(q_res)

        neo4j_telemetry = collect_neo4j_telemetry(driver)
        _, peak_bytes = tracemalloc.get_traced_memory()
        client_mem = collect_client_memory(peak_bytes)
    finally:
        remaining_after_cleanup = cleanup_benchmark_dataset(
            driver,
            bundle,
            database=target_db,
            expected_db_id=provenance["db_id"],
        )
        if not tracemalloc_was_running and tracemalloc.is_tracing():
            tracemalloc.stop()

    return {
        "scenario": spec.name,
        "tier": spec.tier,
        "workload_kind": spec.workload_kind,
        "seed": seed,
        "dataset_generation_ms": dataset_gen_ms,
        "dataset": bundle.stats,
        "resampled_range_indexes": resampled_indexes,
        "ingestion": ingest_report,
        "correlation": correlation_report,
        "queries": query_results,
        "telemetry": {
            "client_memory": client_mem,
            "neo4j": neo4j_telemetry,
        },
        "post_cleanup_remaining_synthetic_nodes": remaining_after_cleanup,
    }


def run_benchmark_suite(
    driver,
    *,
    execution_id: str,
    mode: str,
    tiers: Sequence[int],
    allow_large_tier: bool = False,
    seed: int = DEFAULT_SEED,
    batch_size: int = DEFAULT_BATCH_SIZE,
    warm_samples: int = DEFAULT_WARM_SAMPLES,
    candidate_cap: int = DEFAULT_CANDIDATE_CAP,
    docker_meta: Optional[Dict[str, Any]] = None,
    database: str = "neo4j",
) -> Dict[str, Any]:
    """Run all scenarios in the requested tier plan against an empty disposable Neo4j DB."""
    if not (1 <= warm_samples <= MAX_WARM_SAMPLES):
        raise ValueError(f"warm_samples must be in 1..{MAX_WARM_SAMPLES}, got {warm_samples}")
    if not (MIN_BATCH_SIZE <= batch_size <= MAX_BATCH_SIZE):
        raise ValueError(f"batch_size must be in {MIN_BATCH_SIZE}..{MAX_BATCH_SIZE}, got {batch_size}")

    exec_id = validate_benchmark_execution_id(execution_id)
    scenarios = build_scenario_plan(tiers, allow_large_tier=allow_large_tier)
    started_at = datetime.now(timezone.utc).isoformat()

    # Fail-closed provenance & empty DB guard BEFORE any DDL or write!
    provenance = verify_database_provenance(driver, database=database)
    target_db = provenance["target_database"] or "neo4j"
    assert_benchmark_database_is_empty(driver, database=target_db)
    ensure_schema(driver)
    with driver.session(database=target_db) as session:
        session.run("CALL db.awaitIndexes(60)").consume()
        comp = session.run(
            "CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition"
        ).single()
        neo4j_info = (
            {
                "name": comp["name"],
                "versions": list(comp["versions"]),
                "edition": comp["edition"],
            }
            if comp
            else {}
        )

    scenario_reports: List[Dict[str, Any]] = []
    for spec in scenarios:
        res = run_benchmark_scenario(
            driver,
            spec,
            seed=seed,
            batch_size=batch_size,
            warm_samples=warm_samples,
            candidate_cap=candidate_cap,
            execution_id=exec_id,
            database=target_db,
            expected_db_id=provenance["db_id"],
        )
        scenario_reports.append(res)

    completed_at = datetime.now(timezone.utc).isoformat()
    return {
        "benchmark_version": "phase5d4-v1",
        "execution_id": exec_id,
        "mode": mode,
        "database_identity": provenance,
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "config": {
            "tiers": list(validate_tier_plan(tiers, allow_large_tier=allow_large_tier)),
            "allow_large_tier": allow_large_tier,
            "seed": seed,
            "batch_size": batch_size,
            "warm_samples": warm_samples,
            "candidate_cap": candidate_cap,
        },
        "environment": {
            "python_version": platform.python_version(),
            "neo4j_driver_version": getattr(neo4j, "__version__", "unknown"),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "neo4j_server": neo4j_info,
            "docker": docker_meta,
        },
        "scenarios": scenario_reports,
    }


def format_compact_report(report: Dict[str, Any]) -> str:
    """Format a compact, readable stdout summary of measured benchmark results."""
    env = report["environment"]
    srv = env.get("neo4j_server") or {}
    lines: List[str] = [
        "=" * 92,
        f"Phase 5D.4 Realistic-Volume Neo4j V2 Benchmark Report ({report['execution_id']})",
        f"Neo4j: {srv.get('name', 'unknown')} {srv.get('versions', [])} ({srv.get('edition', 'unknown')}) | "
        f"Python {env['python_version']} | neo4j-driver {env['neo4j_driver_version']} | "
        f"seed={report['config']['seed']} | warm_samples={report['config']['warm_samples']} | "
        f"batch_size={report['config']['batch_size']}",
        "=" * 92,
    ]
    for sc in report["scenarios"]:
        ing = sc["ingestion"]
        zf = ing["zeek_flows"]
        sa = ing["suricata_alerts"]
        mem = sc["telemetry"]["client_memory"]
        n4j = sc["telemetry"]["neo4j"]
        lines.append("")
        lines.append(
            f"Scenario: {sc['scenario']} (tier={sc['tier']:,}, flows={sc['dataset']['total_flows']:,}, "
            f"alerts={sc['dataset']['total_alerts']:,}, gen={sc['dataset_generation_ms']}ms)"
        )
        lines.append(
            f"  Ingestion: flows={zf['flows_created']:,} ({zf['elapsed_ms']}ms, {zf['obs_per_sec']} obs/s) | "
            f"alerts={sa['alerts_created']:,} ({sa['elapsed_ms']}ms, {sa['obs_per_sec']} obs/s) | "
            f"combined={ing['combined_obs_per_sec']} obs/s"
        )
        corr = sc.get("correlation")
        if corr:
            out = corr["outcomes"]
            pers = corr["persistence"]
            lines.append(
                f"  Correlation ({corr['alerts_evaluated']} alerts, {corr['elapsed_ms']}ms, "
                f"{corr['alerts_per_sec']} alerts/s): "
                f"STRONG={out['strong']} AMBIG={out['ambiguous']} INSUFF={out['insufficient']} "
                f"REJ={out['rejected']} CAP_EXCEEDED={out['candidate_cap_exceeded']} "
                f"INCOMPLETE={out['incomplete_evaluations']} CREATED={pers['correlations_created']}"
            )
            for pr in corr.get("path_a_b_probes", []):
                lines.append(
                    f"    Probe {pr['probe']:<30}: rows={pr['rows_returned']:>4} "
                    f"truncated={str(pr['truncated']):<5} ms={pr['elapsed_ms']:>7.2f} dbHits={pr['db_hits']}"
                )
        lines.append(
            f"  Graph & Mem: nodes={n4j['total_nodes']:,} rels={n4j['total_relationships']:,} | "
            f"py_peak={mem['python_tracemalloc_peak_mb']}MB | rss={mem['process_ru_maxrss_mb']}MB | "
            f"post_cleanup_leftover={sc['post_cleanup_remaining_synthetic_nodes']}"
        )
        lines.append(
            f"  {'Query':<36} | {'Cold':>7} | {'p50':>7} | {'p95':>7} | {'p99':>7} | "
            f"{'dbHits':>8} | {'Rows':>5} | Access Op"
        )
        lines.append("  " + "-" * 106)
        for q in sc["queries"]:
            ops = ",".join(
                a["operator"].replace("Node", "").replace("ByLabel", "Label")
                for a in q["profile_access_operators"][:2]
            )
            lines.append(
                f"  {q['name']:<36} | {q['cold_ms']:>6.2f}m | {q['warm_p50_ms']:>6.2f}m | "
                f"{q['warm_p95_ms']:>6.2f}m | {q['warm_p99_ms']:>6.2f}m | "
                f"{q['db_hits']:>8,} | {q['rows_returned']:>5} | {ops}"
            )
    lines.append("=" * 92)
    return "\n".join(lines)


def _parse_tiers_arg(raw: str) -> List[int]:
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("tiers must be a comma-separated list of integers (e.g. 10000,50000)")
    tiers: List[int] = []
    for p in parts:
        try:
            tiers.append(int(p))
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"Invalid tier integer: {p!r}") from exc
    return tiers


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Phase 5D.4 reproducible realistic-volume Neo4j V2 benchmarks."
    )
    parser.add_argument(
        "--mode",
        choices=["docker", "disposable-uri"],
        default="disposable-uri",
        help="Execution target mode: isolated Docker container or explicit disposable loopback URI.",
    )
    parser.add_argument(
        "--tiers",
        type=_parse_tiers_arg,
        default=[10_000, 50_000],
        help="Comma-separated total observation tiers to run (default: 10000,50000; 100000 requires --allow-large-tier).",
    )
    parser.add_argument(
        "--allow-large-tier",
        action="store_true",
        default=False,
        help="Explicitly enable the resource-gated 100,000-observation tier.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic RNG seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--warm-samples",
        type=int,
        default=DEFAULT_WARM_SAMPLES,
        help=f"Warm query timing samples per query (1..{MAX_WARM_SAMPLES}, default: {DEFAULT_WARM_SAMPLES}).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=f"UNWIND batch size for ingestion ({MIN_BATCH_SIZE}..{MAX_BATCH_SIZE}, default: {DEFAULT_BATCH_SIZE}).",
    )
    parser.add_argument(
        "--candidate-cap",
        type=int,
        default=DEFAULT_CANDIDATE_CAP,
        help=f"Correlation candidate_cap (default: {DEFAULT_CANDIDATE_CAP}).",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional path to write full structured JSON benchmark report.",
    )
    parser.add_argument(
        "--docker-image",
        type=str,
        default=DEFAULT_DOCKER_IMAGE,
        help=f"Docker image for --mode docker (default: {DEFAULT_DOCKER_IMAGE}).",
    )
    parser.add_argument(
        "--docker-memory",
        type=str,
        default=DEFAULT_DOCKER_MEMORY,
        help=f"Docker container memory limit for --mode docker (default: {DEFAULT_DOCKER_MEMORY}).",
    )
    parser.add_argument(
        "--docker-cpus",
        type=str,
        default=DEFAULT_DOCKER_CPUS,
        help=f"Docker container CPU limit for --mode docker (default: {DEFAULT_DOCKER_CPUS}).",
    )
    parser.add_argument(
        "--docker-port",
        type=int,
        default=None,
        help="Optional loopback Bolt port for --mode docker (default: auto-selected free port).",
    )
    parser.add_argument(
        "--docker-startup-timeout",
        type=int,
        default=DEFAULT_DOCKER_STARTUP_TIMEOUT_SEC,
        help=f"Bolt readiness timeout in seconds for --mode docker (default: {DEFAULT_DOCKER_STARTUP_TIMEOUT_SEC}).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Validate tier plan early before touching Docker or Neo4j
    validate_tier_plan(args.tiers, allow_large_tier=args.allow_large_tier)

    execution_id = generate_execution_id()

    if args.mode == "docker":
        with ManagedDockerNeo4j(
            execution_id=execution_id,
            image=args.docker_image,
            memory=args.docker_memory,
            cpus=args.docker_cpus,
            port=args.docker_port,
            startup_timeout_sec=args.docker_startup_timeout,
        ) as container:
            driver = GraphDatabase.driver(
                container.uri,
                auth=(container.username, container.password),
                **get_neo4j_driver_kwargs(profile="cli"),
            )
            try:
                driver.verify_connectivity()
                report = run_benchmark_suite(
                    driver,
                    execution_id=execution_id,
                    mode="docker",
                    tiers=args.tiers,
                    allow_large_tier=args.allow_large_tier,
                    seed=args.seed,
                    batch_size=args.batch_size,
                    warm_samples=args.warm_samples,
                    candidate_cap=args.candidate_cap,
                    docker_meta={
                        "image": container.image,
                        "container_name": container.container_name,
                        "volume_name": container.volume_name,
                        "memory": container.memory,
                        "cpus": container.cpus,
                        "uri": container.uri,
                    },
                )
            finally:
                driver.close()
    else:
        env = require_disposable_benchmark_env()
        driver = GraphDatabase.driver(
            env["uri"],
            auth=(env["username"], env["password"]),
            **get_neo4j_driver_kwargs(profile="cli"),
        )
        try:
            driver.verify_connectivity()
            report = run_benchmark_suite(
                driver,
                execution_id=execution_id,
                mode="disposable-uri",
                tiers=args.tiers,
                allow_large_tier=args.allow_large_tier,
                seed=args.seed,
                batch_size=args.batch_size,
                warm_samples=args.warm_samples,
                candidate_cap=args.candidate_cap,
                docker_meta=None,
            )
        finally:
            driver.close()

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(format_compact_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
