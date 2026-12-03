"""
Configuration module for the Network Traffic Analysis project.

Loads settings from environment variables (with .env file support).
Provides lazy access functions so that importing the module does not eagerly
require environment variables to be set, supporting independent execution of
the API and CLI components.
"""

from decimal import Decimal, InvalidOperation
import ipaddress
import math
import os
import logging
import re
from typing import Any, Dict, Iterable, List, Optional
import unicodedata
from dotenv import load_dotenv

# Load .env file if present (does not override existing env vars)
load_dotenv()

logger = logging.getLogger(__name__)

# Application metadata constant
APP_NAME = "Network Traffic Analysis"

# Accepted strict boolean string grammar (case-insensitive after ASCII space/tab trim)
_STRICT_BOOL_TRUE = frozenset({"true", "1", "yes"})
_STRICT_BOOL_FALSE = frozenset({"false", "0", "no"})

# Strict CORS origin validation patterns
_ORIGIN_SCHEME_RE = re.compile(r"^(https?)://(.+)$", re.IGNORECASE)
_STRICT_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_IPV4_DOTTED_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALL_DIGITS_RE = re.compile(r"^[0-9]+$")
_HEX_NUMERIC_LABEL_RE = re.compile(r"^0x[0-9a-f]*$")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_PROHIBITED_PUNYCODE_CHARS = frozenset("./:\\/?#@%*\u3002\uff0e\uff61")
_PROHIBITED_UNICODE_CATEGORIES = frozenset({"Cc", "Cs", "Co", "Cn", "Zl", "Zp"})

# Strict Neo4j timeout numeric grammar (positive finite decimal, no sign/exponent/underscores)
_POSITIVE_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
MIN_TIMEOUT_SEC = Decimal("0.001")  # 1 ms floor prevents rounding to 0 ms (infinite in Neo4j Bolt)
MAX_TIMEOUT_SEC = Decimal("86400")  # 24 hour ceiling prevents numeric / int64 ms overflow

NEO4J_TIMEOUT_DEFAULTS_API: Dict[str, float] = {
    "connection_timeout_sec": 5.0,
    "connection_acquisition_timeout_sec": 10.0,
    "read_query_timeout_sec": 15.0,
    "write_transaction_timeout_sec": 60.0,
    "max_transaction_retry_time_sec": 10.0,
}

NEO4J_TIMEOUT_DEFAULTS_CLI: Dict[str, float] = {
    "connection_timeout_sec": 5.0,
    "connection_acquisition_timeout_sec": 10.0,
    "read_query_timeout_sec": 15.0,
    "write_transaction_timeout_sec": 60.0,
    "max_transaction_retry_time_sec": 30.0,
}

_NEO4J_TIMEOUT_PROFILES: Dict[str, Dict[str, float]] = {
    "api": NEO4J_TIMEOUT_DEFAULTS_API,
    "cli": NEO4J_TIMEOUT_DEFAULTS_CLI,
}


def _has_control_chars(value: str) -> bool:
    """Return True if value contains any ASCII C0/DEL or Unicode C1 control character."""
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _has_non_tab_control_chars(value: str) -> bool:
    """Return True if value contains control chars other than horizontal tab (0x09)."""
    return any((ord(ch) < 0x20 and ch != "\t") or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _require_env(name: str) -> str:
    """Return the value of an environment variable or raise EnvironmentError with a clear message."""
    value = os.getenv(name)
    if not value or not value.strip():
        raise EnvironmentError(
            f"Required environment variable '{name}' is not set. "
            f"Copy .env.example to .env and fill in the values."
        )
    return value.strip()


def get_neo4j_config() -> Dict[str, str]:
    """Retrieve and validate required Neo4j database configuration.

    Preserves the exact 3-key dictionary contract: ``{"uri", "username", "password"}``.

    Raises:
        EnvironmentError: If NEO4J_URI, NEO4J_USERNAME, or NEO4J_PASSWORD is not set.
    """
    return {
        "uri": _require_env("NEO4J_URI"),
        "username": _require_env("NEO4J_USERNAME"),
        "password": _require_env("NEO4J_PASSWORD"),
    }


def get_optional_neo4j_config() -> Optional[Dict[str, str]]:
    """Retrieve Neo4j configuration if all required variables are set, otherwise return None.

    Preserves the exact 3-key dictionary contract: ``{"uri", "username", "password"}`` or None.
    Enables API server startup without crashing when Neo4j is temporarily unconfigured.
    """
    uri = os.getenv("NEO4J_URI")
    username = os.getenv("NEO4J_USERNAME")
    password = os.getenv("NEO4J_PASSWORD")

    if uri and username and password and uri.strip() and username.strip() and password.strip():
        return {
            "uri": uri.strip(),
            "username": username.strip(),
            "password": password.strip(),
        }
    return None


def get_ingestion_config() -> Dict[str, str]:
    """Retrieve and validate configuration required strictly for file ingestion.

    Raises:
        EnvironmentError: If TRAFFIC_CSV_PATH or ALERTS_JSON_PATH is not set.
    """
    return {
        "traffic_csv_path": _require_env("TRAFFIC_CSV_PATH"),
        "alerts_json_path": _require_env("ALERTS_JSON_PATH"),
    }


def _validate_punycode_label(label: str, entry_label: str) -> None:
    """Validate an ASCII punycode A-label (``xn--...``) deterministically (IDNA 2008 / UTS #46 compatible)."""
    encoded_part = label[4:]
    if not encoded_part:
        raise EnvironmentError(
            f"Invalid {entry_label}: empty punycode label ('xn--') is not allowed."
        )
    try:
        decoded = encoded_part.encode("ascii").decode("punycode")
    except UnicodeError as exc:
        raise EnvironmentError(
            f"Invalid {entry_label}: malformed punycode hostname label."
        ) from exc

    if not decoded or not any(ord(ch) > 127 for ch in decoded):
        raise EnvironmentError(
            f"Invalid {entry_label}: punycode label must represent a valid internationalized label."
        )

    if any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or ch.isspace()
        or ch in _PROHIBITED_PUNYCODE_CHARS
        or unicodedata.category(ch) in _PROHIBITED_UNICODE_CATEGORIES
        for ch in decoded
    ):
        raise EnvironmentError(
            f"Invalid {entry_label}: punycode label decodes to prohibited characters."
        )

    if decoded != unicodedata.normalize("NFC", decoded):
        raise EnvironmentError(
            f"Invalid {entry_label}: punycode label must be NFC-normalized."
        )

    if decoded != decoded.lower():
        raise EnvironmentError(
            f"Invalid {entry_label}: punycode label must decode to lowercase characters."
        )

    try:
        roundtripped = "xn--" + decoded.encode("punycode").decode("ascii")
    except UnicodeError as exc:
        raise EnvironmentError(
            f"Invalid {entry_label}: punycode label failed round-trip validation."
        ) from exc

    if roundtripped != label:
        raise EnvironmentError(
            f"Invalid {entry_label}: non-canonical punycode hostname label."
        )


def _serialize_whatwg_ipv6(addr: ipaddress.IPv6Address) -> str:
    """Serialize an IPv6 address per WHATWG URL / RFC 5952 pure-hex browser Origin rules.

    Unlike Python's ``IPv6Address.compressed`` (whose formatting of IPv4-mapped addresses
    such as ``::ffff:127.0.0.1`` varies across Python versions), browsers always serialize
    IPv6 origins as compressed lowercase 16-bit hex groups (e.g. ``[::ffff:7f00:1]``).
    """
    packed = addr.packed
    groups = [int.from_bytes(packed[i : i + 2], "big") for i in range(0, 16, 2)]

    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for idx, val in enumerate(groups):
        if val == 0:
            if cur_start == -1:
                cur_start = idx
                cur_len = 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1
            cur_len = 0

    if best_len < 2:
        return ":".join(f"{g:x}" for g in groups)

    left = ":".join(f"{g:x}" for g in groups[:best_start])
    right = ":".join(f"{g:x}" for g in groups[best_start + best_len :])
    return f"{left}::{right}"


def _validate_and_normalize_host(raw_host: str, entry_label: str) -> str:
    """Validate and normalize an origin host (IPv4 literal or strict ASCII/punycode hostname)."""
    if not raw_host:
        raise EnvironmentError(f"Invalid {entry_label}: missing hostname.")

    host_lower = raw_host.lower()

    if host_lower.startswith(".") or host_lower.endswith(".") or ".." in host_lower:
        raise EnvironmentError(
            f"Invalid {entry_label}: malformed hostname with empty or trailing dot label."
        )

    # Strict dotted-quad IPv4 check (rejects leading zeros and out-of-range octets)
    if _IPV4_DOTTED_RE.fullmatch(host_lower):
        octets = host_lower.split(".")
        for octet in octets:
            if len(octet) > 1 and octet.startswith("0"):
                raise EnvironmentError(
                    f"Invalid {entry_label}: ambiguous IPv4 octet with leading zero is not allowed."
                )
        try:
            ipv4 = ipaddress.IPv4Address(host_lower)
        except ValueError as exc:
            raise EnvironmentError(
                f"Invalid {entry_label}: malformed IPv4 address."
            ) from exc
        return str(ipv4)

    if len(host_lower) > 253:
        raise EnvironmentError(f"Invalid {entry_label}: hostname exceeds 253-character limit.")

    labels = host_lower.split(".")

    # Reject ambiguous numeric/hex IPv4 shorthand forms (e.g. 127.1, 2130706433, 0x7f000001, 127.0.0.1.5)
    last_label = labels[-1]
    if _ALL_DIGITS_RE.fullmatch(last_label) or _HEX_NUMERIC_LABEL_RE.fullmatch(last_label):
        raise EnvironmentError(
            f"Invalid {entry_label}: ambiguous numeric or malformed IPv4 hostname."
        )

    for label in labels:
        if not _HOSTNAME_LABEL_RE.fullmatch(label):
            raise EnvironmentError(
                f"Invalid {entry_label}: malformed hostname label."
            )
        if label.startswith("xn--"):
            _validate_punycode_label(label, entry_label)

    return host_lower


def normalize_and_validate_cors_origin(raw_origin: str, *, entry_label: str = "CORS_ORIGINS") -> str:
    """Validate a single CORS origin string and return its browser-canonical serialized form.

    Accepted grammar:
    - Scheme: ``http`` or ``https`` (normalized to lowercase).
    - Host: ASCII RFC 1123 hostname (raw Unicode rejected; internationalized domains must
      use canonical lowercase ASCII punycode A-labels ``xn--...``), strict dotted-quad IPv4,
      or bracketed canonical IPv6 literal without zone/scope identifier.
    - Optional port: explicit ``1..65535`` without leading zeros; default ports (``:80`` for
      ``http``, ``:443`` for ``https``) are stripped to match browser ``Origin`` serialization.
    - Strictly rejects wildcards (``*``, subdomain wildcards), literal ``null``, empty entries,
      userinfo (``@``), paths (including trailing ``/``), query strings (``?``), fragments
      (``#``), backslashes (``\\``), percent-encoding (``%``), control characters, embedded
      whitespace, and raw non-ASCII Unicode characters.

    Error messages intentionally avoid echoing raw input values to prevent accidental secret
    leakage (for example, if credentials were mistakenly embedded in userinfo).
    """
    if not isinstance(raw_origin, str):
        raise EnvironmentError(f"Invalid {entry_label}: origin must be a string.")

    if _has_non_tab_control_chars(raw_origin):
        raise EnvironmentError(
            f"Invalid {entry_label}: control characters are not permitted in origins."
        )

    origin = raw_origin.strip(" \t")
    if not origin:
        raise EnvironmentError(f"Invalid {entry_label}: empty origin entry is not permitted.")

    if _has_control_chars(origin) or any(ch.isspace() for ch in origin):
        raise EnvironmentError(
            f"Invalid {entry_label}: whitespace or control characters are not permitted inside an origin."
        )

    if not origin.isascii():
        raise EnvironmentError(
            f"Invalid {entry_label}: non-ASCII characters are not permitted; "
            "use canonical ASCII punycode (xn--...) for internationalized hostnames."
        )

    if origin.lower() == "null":
        raise EnvironmentError(f"Invalid {entry_label}: literal 'null' origin is not permitted.")

    if "*" in origin:
        raise EnvironmentError(f"Invalid {entry_label}: wildcard origins ('*') are not permitted.")

    if "@" in origin:
        raise EnvironmentError(
            f"Invalid {entry_label}: embedded userinfo ('@') is not permitted in an origin."
        )

    if "\\" in origin:
        raise EnvironmentError(
            f"Invalid {entry_label}: backslashes are not permitted in an origin."
        )

    if "%" in origin:
        raise EnvironmentError(
            f"Invalid {entry_label}: percent-encoding or IPv6 zone identifiers ('%') are not permitted."
        )

    if "?" in origin or "#" in origin:
        raise EnvironmentError(
            f"Invalid {entry_label}: query strings and fragments are not permitted in an origin."
        )

    scheme_match = _ORIGIN_SCHEME_RE.fullmatch(origin)
    if not scheme_match:
        raise EnvironmentError(
            f"Invalid {entry_label}: origin must use explicit 'http://' or 'https://' scheme."
        )

    scheme = scheme_match.group(1).lower()
    authority = scheme_match.group(2)

    if "/" in authority:
        raise EnvironmentError(
            f"Invalid {entry_label}: paths (including trailing '/') are not permitted in an origin."
        )

    raw_port: Optional[str] = None
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            raise EnvironmentError(f"Invalid {entry_label}: unclosed IPv6 bracket in origin.")
        ipv6_inner = authority[1:close_idx]
        remainder = authority[close_idx + 1 :]
        if "[" in ipv6_inner or "]" in ipv6_inner or not ipv6_inner:
            raise EnvironmentError(f"Invalid {entry_label}: malformed bracketed IPv6 literal.")
        if remainder:
            if not remainder.startswith(":"):
                raise EnvironmentError(
                    f"Invalid {entry_label}: unexpected characters following IPv6 literal."
                )
            raw_port = remainder[1:]
            if not raw_port:
                raise EnvironmentError(
                    f"Invalid {entry_label}: trailing colon without port number is not permitted."
                )
        try:
            ipv6_obj = ipaddress.IPv6Address(ipv6_inner)
        except ValueError as exc:
            raise EnvironmentError(
                f"Invalid {entry_label}: malformed IPv6 literal."
            ) from exc
        normalized_host = f"[{_serialize_whatwg_ipv6(ipv6_obj)}]"
    else:
        if "[" in authority or "]" in authority:
            raise EnvironmentError(
                f"Invalid {entry_label}: unexpected bracket in non-IPv6 hostname."
            )
        colon_count = authority.count(":")
        if colon_count > 1:
            raise EnvironmentError(
                f"Invalid {entry_label}: unbracketed IPv6 literal or malformed authority."
            )
        if colon_count == 1:
            raw_host, raw_port = authority.split(":", 1)
            if not raw_port:
                raise EnvironmentError(
                    f"Invalid {entry_label}: trailing colon without port number is not permitted."
                )
        else:
            raw_host = authority
        normalized_host = _validate_and_normalize_host(raw_host, entry_label)

    port_int: Optional[int] = None
    if raw_port is not None:
        if not _STRICT_PORT_RE.fullmatch(raw_port):
            raise EnvironmentError(
                f"Invalid {entry_label}: port must be an integer between 1 and 65535 without leading zeros."
            )
        port_int = int(raw_port)
        if not (1 <= port_int <= 65535):
            raise EnvironmentError(
                f"Invalid {entry_label}: port out of valid range (1..65535)."
            )

    if port_int is None or port_int == _DEFAULT_PORTS[scheme]:
        return f"{scheme}://{normalized_host}"
    return f"{scheme}://{normalized_host}:{port_int}"


def validate_cors_origins_list(
    origins: Iterable[str],
    *,
    entry_label_prefix: str = "CORS_ORIGINS",
) -> List[str]:
    """Validate, normalize, and deduplicate an iterable of browser origins preserving order.

    Provides defense-in-depth validation at the application construction boundary even if
    configuration helpers are bypassed or mocked.
    """
    if isinstance(origins, (str, bytes)):
        raise EnvironmentError(
            f"Invalid {entry_label_prefix} configuration: expected a sequence of origin strings."
        )

    normalized: List[str] = []
    seen = set()
    for idx, raw_entry in enumerate(origins, start=1):
        norm = normalize_and_validate_cors_origin(
            raw_entry,
            entry_label=f"{entry_label_prefix} entry #{idx}",
        )
        if norm == "*" or "*" in norm:
            raise EnvironmentError("Wildcard CORS origins are strictly prohibited.")
        if norm not in seen:
            seen.add(norm)
            normalized.append(norm)
    return normalized


def _parse_origin_list_env(env_name: str) -> List[str]:
    """Parse and strictly validate a comma-separated origin list environment variable."""
    raw_origins = os.getenv(env_name)
    if raw_origins is None:
        return []

    if _has_non_tab_control_chars(raw_origins):
        raise EnvironmentError(
            f"Invalid {env_name}: control characters are not permitted."
        )

    if not raw_origins.strip(" \t"):
        return []

    raw_entries = raw_origins.split(",")
    return validate_cors_origins_list(raw_entries, entry_label_prefix=env_name)


def get_cors_origins() -> List[str]:
    """Retrieve, strictly validate, normalize, and deduplicate configured CORS origins.

    Returns an empty list when ``CORS_ORIGINS`` is unset or consists solely of ASCII spaces/tabs
    (CORS middleware disabled, preserving same-origin and Vite proxy defaults).

    Raises:
        EnvironmentError: If ``CORS_ORIGINS`` contains any invalid, ambiguous, wildcard, or
            empty comma-separated origin entry.
    """
    return _parse_origin_list_env("CORS_ORIGINS")


def get_import_trusted_origins() -> List[str]:
    """Retrieve and strictly validate optional trusted external origins for browser data import.

    Intended for same-origin reverse-proxy deployments (for example, TLS-terminating nginx/Caddy
    forwarding ``https://app.internal`` to local FastAPI) without enabling cross-origin CORS
    middleware. Uses the exact same strict origin validation rules as ``CORS_ORIGINS``.

    Returns an empty list when ``DATA_IMPORT_TRUSTED_ORIGINS`` is unset or blank.
    """
    return _parse_origin_list_env("DATA_IMPORT_TRUSTED_ORIGINS")


def sanitize_uri_for_logging(uri: str) -> str:
    """Strip any embedded userinfo (credentials) from a URI before writing to server logs."""
    if not isinstance(uri, str):
        return "<invalid-uri>"
    scheme_sep = uri.find("://")
    if scheme_sep == -1:
        return "<redacted-uri>" if "@" in uri else uri
    prefix = uri[: scheme_sep + 3]
    rest = uri[scheme_sep + 3 :]
    slash_idx = rest.find("/")
    authority = rest if slash_idx == -1 else rest[:slash_idx]
    suffix = "" if slash_idx == -1 else rest[slash_idx:]
    if "@" in authority:
        host_part = authority.rsplit("@", 1)[1]
        return f"{prefix}***@{host_part}{suffix}"
    return uri


def get_cors_allow_credentials() -> bool:
    """Retrieve and strictly parse ``CORS_ALLOW_CREDENTIALS`` (default: ``False``).

    Accepted grammar (case-insensitive after trimming ASCII spaces/tabs):
    - Unset or blank (``""`` / ASCII spaces/tabs): ``False``
    - Truthy: ``true``, ``1``, ``yes``
    - Falsy: ``false``, ``0``, ``no``

    Raises:
        EnvironmentError: If set to any value outside the accepted boolean grammar.
    """
    raw = os.getenv("CORS_ALLOW_CREDENTIALS")
    if raw is None:
        return False

    if _has_non_tab_control_chars(raw):
        raise EnvironmentError(
            "Invalid CORS_ALLOW_CREDENTIALS: control characters are not permitted. "
            "Expected one of: true, false, 1, 0, yes, no."
        )

    cleaned = raw.strip(" \t").lower()
    if not cleaned:
        return False
    if cleaned in _STRICT_BOOL_TRUE:
        return True
    if cleaned in _STRICT_BOOL_FALSE:
        return False

    raise EnvironmentError(
        "Invalid CORS_ALLOW_CREDENTIALS value. "
        "Expected one of: true, false, 1, 0, yes, no."
    )


def validate_timeout_seconds(value: Any, *, field_name: str) -> float:
    """Validate a programmatic timeout value in seconds.

    Requires a finite positive number in ``[0.001, 86400]`` seconds (never ``bool``,
    ``0``, negative, ``NaN``, ``Infinity``, or sub-millisecond values that could round
    to 0 ms and disable Neo4j server-side transaction timeouts).
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError(
            f"Invalid {field_name}: expected a positive finite number in seconds."
        )
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise ValueError(f"Invalid {field_name}: must be finite (NaN/Infinity rejected).")
    try:
        dec = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid {field_name}: could not parse numeric timeout.") from exc

    if not dec.is_finite() or dec < MIN_TIMEOUT_SEC or dec > MAX_TIMEOUT_SEC:
        raise ValueError(
            f"Invalid {field_name}: must be within [{MIN_TIMEOUT_SEC}, {MAX_TIMEOUT_SEC}] seconds."
        )
    return float(dec)


def _parse_timeout_env(env_name: str, default_sec: float) -> float:
    """Parse and strictly validate a positive finite decimal timeout environment variable.

    Accepted grammar:
    - Variable unset in environment: returns ``default_sec``.
    - Explicit value (trimmed of ASCII spaces/tabs): strict unsigned decimal matching
      ``^[0-9]+(?:\\.[0-9]+)?$`` within ``[0.001, 86400]`` seconds.
    - Explicitly rejects empty/blank set values, negative values, zero, ``NaN``, ``Infinity``,
      scientific notation, numeric underscores, control characters, sub-millisecond values
      (``< 0.001``), and values exceeding ``86400`` seconds.
    """
    raw = os.getenv(env_name)
    if raw is None:
        return float(default_sec)

    if _has_non_tab_control_chars(raw):
        raise EnvironmentError(
            f"Invalid {env_name}: control characters are not permitted. "
            f"Expected a positive decimal number in seconds ({MIN_TIMEOUT_SEC}..{MAX_TIMEOUT_SEC})."
        )

    cleaned = raw.strip(" \t")
    if not cleaned:
        raise EnvironmentError(
            f"Invalid {env_name}: empty value is not permitted. "
            f"Unset {env_name} to use the default ({default_sec}s) or provide a positive number."
        )

    if not cleaned.isascii() or not _POSITIVE_DECIMAL_RE.fullmatch(cleaned):
        raise EnvironmentError(
            f"Invalid {env_name}: expected a positive finite decimal number in seconds "
            f"(grammar: digits with optional decimal point, range {MIN_TIMEOUT_SEC}..{MAX_TIMEOUT_SEC})."
        )

    try:
        dec = Decimal(cleaned)
    except InvalidOperation as exc:
        raise EnvironmentError(
            f"Invalid {env_name}: could not parse numeric value."
        ) from exc

    if not dec.is_finite():
        raise EnvironmentError(f"Invalid {env_name}: timeout must be finite.")

    if dec <= 0:
        raise EnvironmentError(
            f"Invalid {env_name}: timeout must be strictly greater than 0 "
            "(zero is rejected to prevent disabling Neo4j server-side transaction timeouts)."
        )

    if dec < MIN_TIMEOUT_SEC:
        raise EnvironmentError(
            f"Invalid {env_name}: timeout must be at least {MIN_TIMEOUT_SEC}s (1 ms) "
            "to avoid sub-millisecond rounding to 0 ms."
        )

    if dec > MAX_TIMEOUT_SEC:
        raise EnvironmentError(
            f"Invalid {env_name}: timeout exceeds maximum allowed bound of {MAX_TIMEOUT_SEC}s."
        )

    result = float(dec)
    if not math.isfinite(result) or result <= 0:
        raise EnvironmentError(f"Invalid {env_name}: timeout overflowed finite float bounds.")

    return result


def get_neo4j_timeout_config(profile: str = "api") -> Dict[str, float]:
    """Retrieve and validate Neo4j driver and managed transaction timeout settings.

    Profiles:
    - ``"api"`` (default): Interactive API profile. Uses ``max_transaction_retry_time_sec``
      default of ``10.0`` seconds when ``NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC`` is unset.
    - ``"cli"``: Batch/CLI/demo profile. Preserves the Neo4j driver default
      ``max_transaction_retry_time_sec`` of ``30.0`` seconds when
      ``NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC`` is unset.

    Precedence:
    - When an environment variable is explicitly set, its validated value overrides the
      profile default.
    - When unset, the selected profile's documented default applies.

    Relationship invariants:
    - ``NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC >= NEO4J_CONNECTION_TIMEOUT_SEC`` (a pool
      acquisition budget smaller than the TCP connection establishment timeout is rejected).

    Raises:
        ValueError: If ``profile`` is not ``"api"`` or ``"cli"``.
        EnvironmentError: If any configured timeout is invalid or violates timeout invariants.
    """
    if profile not in _NEO4J_TIMEOUT_PROFILES:
        raise ValueError(
            f"Unknown Neo4j timeout profile {profile!r}; expected one of {sorted(_NEO4J_TIMEOUT_PROFILES)}."
        )

    defaults = _NEO4J_TIMEOUT_PROFILES[profile]

    connection_timeout = _parse_timeout_env(
        "NEO4J_CONNECTION_TIMEOUT_SEC",
        defaults["connection_timeout_sec"],
    )
    connection_acquisition_timeout = _parse_timeout_env(
        "NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC",
        defaults["connection_acquisition_timeout_sec"],
    )
    read_query_timeout = _parse_timeout_env(
        "NEO4J_READ_QUERY_TIMEOUT_SEC",
        defaults["read_query_timeout_sec"],
    )
    write_transaction_timeout = _parse_timeout_env(
        "NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC",
        defaults["write_transaction_timeout_sec"],
    )
    max_transaction_retry_time = _parse_timeout_env(
        "NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC",
        defaults["max_transaction_retry_time_sec"],
    )

    if connection_acquisition_timeout < connection_timeout:
        raise EnvironmentError(
            "Invalid Neo4j timeout relationship: "
            f"NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC ({connection_acquisition_timeout}s) "
            f"must be greater than or equal to NEO4J_CONNECTION_TIMEOUT_SEC ({connection_timeout}s)."
        )

    return {
        "connection_timeout_sec": connection_timeout,
        "connection_acquisition_timeout_sec": connection_acquisition_timeout,
        "read_query_timeout_sec": read_query_timeout,
        "write_transaction_timeout_sec": write_transaction_timeout,
        "max_transaction_retry_time_sec": max_transaction_retry_time,
    }


def get_neo4j_driver_kwargs(
    profile: str = "api",
    timeout_config: Optional[Dict[str, float]] = None,
) -> Dict[str, float]:
    """Return validated Neo4j 5.x ``GraphDatabase.driver`` timeout/retry keyword arguments."""
    if timeout_config is None:
        cfg = get_neo4j_timeout_config(profile=profile)
        return {
            "connection_timeout": cfg["connection_timeout_sec"],
            "connection_acquisition_timeout": cfg["connection_acquisition_timeout_sec"],
            "max_transaction_retry_time": cfg["max_transaction_retry_time_sec"],
        }

    connection_timeout = validate_timeout_seconds(
        timeout_config["connection_timeout_sec"],
        field_name="connection_timeout_sec",
    )
    connection_acquisition_timeout = validate_timeout_seconds(
        timeout_config["connection_acquisition_timeout_sec"],
        field_name="connection_acquisition_timeout_sec",
    )
    max_transaction_retry_time = validate_timeout_seconds(
        timeout_config["max_transaction_retry_time_sec"],
        field_name="max_transaction_retry_time_sec",
    )
    if connection_acquisition_timeout < connection_timeout:
        raise ValueError(
            "Invalid Neo4j timeout relationship: "
            f"connection_acquisition_timeout_sec ({connection_acquisition_timeout}s) "
            f"must be greater than or equal to connection_timeout_sec ({connection_timeout}s)."
        )
    return {
        "connection_timeout": connection_timeout,
        "connection_acquisition_timeout": connection_acquisition_timeout,
        "max_transaction_retry_time": max_transaction_retry_time,
    }


def get_data_import_config() -> Dict[str, Any]:
    """Retrieve configuration for browser data import and workspace replacement.

    Defaults to disabled (DATA_IMPORT_ENABLED=false) with a conservative 10 MiB limit.

    Raises:
        EnvironmentError: If DATA_IMPORT_MAX_FILE_SIZE_MB is not a valid positive integer.
    """
    raw_enabled = os.getenv("DATA_IMPORT_ENABLED", "false").strip().lower()
    enabled = raw_enabled in ("true", "1", "yes", "t")

    raw_max_mb = os.getenv("DATA_IMPORT_MAX_FILE_SIZE_MB", "10").strip()
    try:
        max_file_size_mb = int(raw_max_mb)
        if max_file_size_mb <= 0:
            raise ValueError()
    except (ValueError, TypeError):
        raise EnvironmentError(
            f"Invalid DATA_IMPORT_MAX_FILE_SIZE_MB value '{raw_max_mb}'. "
            f"Expected a positive integer (e.g. 10)."
        )

    return {
        "enabled": enabled,
        "max_file_size_mb": max_file_size_mb,
        "max_file_size_bytes": max_file_size_mb * 1024 * 1024,
    }
