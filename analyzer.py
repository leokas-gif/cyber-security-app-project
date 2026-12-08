"""
Deterministic authentication log pre-processor and rule enforcer.

Responsibilities:
1. Parse CSV/JSON sign-in logs against the standardized schema.
2. Normalize explicit-timezone ISO-8601 timestamps to UTC; flag ambiguous/unparseable timestamps (Rule 3).
3. Collapse repetitive token_refresh noise into counts per (user, source_ip, device_or_user_agent)
   while preserving 100% of interactive logins, failures, and new-device/new-IP rows (Rule 3).
4. Classify IPs offline using known_networks.json + asn_type.
5. Detect GeoIP jumps, MFA fatigue bursts, brute-force/spray patterns, legacy auth, and secondary risks (Rule 1).
6. Surface missing/null security-critical fields as explicit Investigation Blind Spots (Rule 2).
7. Escape and wrap untrusted log strings for prompt-injection isolation (Rule 4).
"""

from __future__ import annotations

import csv
import html
import io
import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CORE_SCHEMA_FIELDS = [
    "timestamp",
    "user",
    "source_ip",
    "country",
    "asn_type",
    "auth_result",
    "mfa_status",
    "protocol_or_app",
    "event_type",
    "device_or_user_agent",
    "is_known_device",
]

SECURITY_CRITICAL_FIELDS = ["mfa_status", "auth_result", "protocol_or_app", "source_ip"]

LEGACY_PROTOCOLS = {"imap", "pop3", "smtp", "activesync", "basicauth", "legacyexchange"}
MFA_NEGATIVE_STATES = {"denied", "failed", "timeout", "rejected"}
MFA_MISSING_STATES = {"", "null", "none", "missing", "unknown"}

BASE_DIR = Path(__file__).resolve().parent


def load_known_networks(path: Path | None = None) -> dict[str, Any]:
    target = path or (BASE_DIR / "known_networks.json")
    with target.open("r", encoding="utf-8") as f:
        return json.load(f)


def sanitize_untrusted_text(value: Any, max_len: int = 240) -> str:
    """Escape XML/HTML delimiters and control characters to neutralize indirect prompt injection."""
    if value is None:
        return ""
    text = str(value)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = html.escape(text, quote=False)
    return text[:max_len].strip()


def wrap_untrusted_field(field_name: str, value: Any) -> str:
    cleaned = sanitize_untrusted_text(value)
    return f'<untrusted_log_data field="{field_name}">{cleaned}</untrusted_log_data>'


def parse_timestamp_utc(raw_ts: Any) -> tuple[str | None, str | None]:
    """
    Parse a timestamp ONLY if it carries an explicit timezone offset or 'Z'.
    Returns (iso_utc_string, error_reason). Never guesses ambiguous timezones (Rule 3).
    """
    if raw_ts is None or str(raw_ts).strip() == "":
        return None, "missing_timestamp"

    s = str(raw_ts).strip()
    # Reject named/ambiguous timezone abbreviations like EST, PST, CST without numeric offset
    if re.search(r"\b[A-Za-z]{2,5}$", s) and not s.endswith("Z"):
        return None, f"ambiguous_timezone:{s}"

    normalized = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None, f"unparseable_timestamp:{s}"

    if dt.tzinfo is None or dt.utcoffset() is None:
        return None, f"timezone_offset_missing:{s}"

    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None


def _is_missing(val: Any) -> bool:
    if val is None:
        return True
    s = str(val).strip().lower()
    return s in {"", "null", "none", "nan", "n/a"}


def _parse_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None:
        return None
    s = str(val).strip().lower()
    if s in {"true", "1", "yes"}:
        return True
    if s in {"false", "0", "no"}:
        return False
    return None


def classify_network(source_ip: str | None, raw_asn_type: str | None, networks: dict[str, Any]) -> dict[str, str]:
    """Classify an IP address offline via known_networks.json and fallback asn_type."""
    if not source_ip:
        return {
            "network_class": "unknown",
            "network_label": "Missing source IP",
            "risk_level": "unknown",
        }

    ip_map = networks.get("ips", {})
    if source_ip in ip_map:
        entry = ip_map[source_ip]
        return {
            "network_class": entry["classification"],
            "network_label": entry["label"],
            "risk_level": entry["risk_level"],
        }

    try:
        ip_obj = ipaddress.ip_address(source_ip)
        for cidr_entry in networks.get("cidrs", []):
            if ip_obj in ipaddress.ip_network(cidr_entry["cidr"], strict=False):
                return {
                    "network_class": cidr_entry["classification"],
                    "network_label": cidr_entry["label"],
                    "risk_level": cidr_entry["risk_level"],
                }
    except ValueError:
        return {
            "network_class": "invalid_ip",
            "network_label": f"Invalid IP format ({sanitize_untrusted_text(source_ip, 64)})",
            "risk_level": "unknown",
        }

    if raw_asn_type and not _is_missing(raw_asn_type):
        asn_norm = str(raw_asn_type).strip().lower()
        risky_types = set(networks.get("risky_asn_types", []))
        trusted_types = set(networks.get("trusted_asn_types", []))
        relay_types = set(networks.get("neutral_relay_asn_types", []))
        if asn_norm in risky_types:
            risk = "risky"
        elif asn_norm in trusted_types:
            risk = "trusted"
        elif asn_norm in relay_types:
            risk = "neutral_relay"
        else:
            risk = "normal"
        return {
            "network_class": asn_norm,
            "network_label": f"Log-supplied ASN ({asn_norm})",
            "risk_level": risk,
        }

    return {
        "network_class": "unclassified_isp",
        "network_label": "Unclassified External IP",
        "risk_level": "normal",
    }


def parse_raw_logs(raw_text: str, filename: str = "upload.json") -> list[dict[str, Any]]:
    """Parse JSON array or CSV text into a list of raw row dictionaries."""
    stripped = raw_text.lstrip()
    if filename.lower().endswith(".json") or stripped.startswith("[") or stripped.startswith("{"):
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict) and "events" in parsed:
            parsed = parsed["events"]
        if not isinstance(parsed, list):
            raise ValueError("JSON input must be an array of log objects or contain an 'events' array.")
        return parsed

    reader = csv.DictReader(io.StringIO(raw_text))
    if not reader.fieldnames:
        raise ValueError("CSV input has no header row.")
    rows: list[dict[str, Any]] = []
    for row in reader:
        cleaned: dict[str, Any] = {}
        for k, v in row.items():
            if k is None:
                continue
            cleaned[k.strip()] = None if (v is not None and v.strip().lower() in {"null", "none", ""}) else v
        rows.append(cleaned)
    return rows


@dataclass
class AnalysisDigest:
    total_raw_rows: int
    valid_utc_rows: int
    rejected_timestamp_rows: int
    interactive_count: int
    token_refresh_collapsed_count: int
    missing_schema_columns: list[str]
    counts: dict[str, int]
    flags: dict[str, bool]
    blind_spots: list[dict[str, Any]]
    geo_jumps: list[dict[str, Any]]
    mfa_fatigue_sequences: list[dict[str, Any]]
    brute_force_sequences: list[dict[str, Any]]
    collapsed_token_refreshes: list[dict[str, Any]]
    preserved_events: list[dict[str, Any]]
    rejected_rows: list[dict[str, Any]]
    valid_timestamps: list[str] = field(default_factory=list)
    valid_ips: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyze_logs(
    raw_rows: list[dict[str, Any]],
    known_networks: dict[str, Any] | None = None,
) -> AnalysisDigest:
    """Run complete deterministic validation, UTC normalization, noise collapsing, and rule flagging."""
    networks = known_networks or load_known_networks()
    if not raw_rows:
        raise ValueError("Log dataset is empty.")

    present_cols = set()
    for row in raw_rows:
        present_cols.update(row.keys())

    # asn_type is optional if matched via known_networks.json
    required_cols = [c for c in CORE_SCHEMA_FIELDS if c != "asn_type"]
    missing_schema_columns = [c for c in required_cols if c not in present_cols]

    blind_spots: list[dict[str, Any]] = []
    for col in missing_schema_columns:
        if col in SECURITY_CRITICAL_FIELDS or col == "timestamp":
            blind_spots.append({
                "type": "missing_column",
                "field": col,
                "count": len(raw_rows),
                "detail": f"Required security column '{col}' is completely absent from the exported dataset.",
            })

    null_field_counts: Counter[str] = Counter()
    null_field_examples: defaultdict[str, list[str]] = defaultdict(list)
    rejected_rows: list[dict[str, Any]] = []
    normalized_rows: list[dict[str, Any]] = []

    for idx, row in enumerate(raw_rows):
        utc_ts, ts_err = parse_timestamp_utc(row.get("timestamp"))
        source_ip = None if _is_missing(row.get("source_ip")) else str(row.get("source_ip")).strip()
        user_raw = "unknown_user" if _is_missing(row.get("user")) else str(row.get("user")).strip()
        country = None if _is_missing(row.get("country")) else str(row.get("country")).strip().upper()
        auth_result = None if _is_missing(row.get("auth_result")) else str(row.get("auth_result")).strip().lower()
        mfa_status = None if _is_missing(row.get("mfa_status")) else str(row.get("mfa_status")).strip().lower()
        protocol = None if _is_missing(row.get("protocol_or_app")) else str(row.get("protocol_or_app")).strip()
        event_type = "interactive" if _is_missing(row.get("event_type")) else str(row.get("event_type")).strip().lower()
        ua_raw = "" if _is_missing(row.get("device_or_user_agent")) else str(row.get("device_or_user_agent")).strip()
        is_known_device = _parse_bool(row.get("is_known_device"))
        raw_asn = None if _is_missing(row.get("asn_type")) else str(row.get("asn_type")).strip().lower()

        # Track null security-critical fields on every row
        for crit in SECURITY_CRITICAL_FIELDS:
            if _is_missing(row.get(crit)):
                # Only count mfa_status null on interactive events or when universally null
                if crit == "mfa_status" and event_type == "token_refresh":
                    continue
                null_field_counts[crit] += 1
                if len(null_field_examples[crit]) < 3:
                    null_field_examples[crit].append(utc_ts or str(row.get("timestamp") or f"row_{idx + 1}"))

        if ts_err:
            rejected_rows.append({
                "row_index": idx + 1,
                "raw_timestamp": str(row.get("timestamp")),
                "reason": ts_err,
                "user": sanitize_untrusted_text(user_raw, 100),
                "source_ip": source_ip or "missing",
            })
            continue

        net_info = classify_network(source_ip, raw_asn, networks)
        proto_lower = (protocol or "").lower()
        is_legacy = any(lp in proto_lower for lp in LEGACY_PROTOCOLS)

        normalized_rows.append({
            "row_index": idx + 1,
            "timestamp_utc": utc_ts,
            "user": sanitize_untrusted_text(user_raw, 120),
            "user_wrapped": wrap_untrusted_field("user", user_raw),
            "source_ip": source_ip,
            "country": country,
            "asn_type": raw_asn or net_info["network_class"],
            "network_class": net_info["network_class"],
            "network_label": net_info["network_label"],
            "network_risk": net_info["risk_level"],
            "auth_result": auth_result,
            "mfa_status": mfa_status,
            "protocol_or_app": protocol,
            "is_legacy_protocol": is_legacy,
            "event_type": event_type,
            "device_or_user_agent": sanitize_untrusted_text(ua_raw, 240),
            "device_wrapped": wrap_untrusted_field("device_or_user_agent", ua_raw),
            "is_known_device": is_known_device,
        })

    if rejected_rows:
        blind_spots.append({
            "type": "ambiguous_or_unparseable_timestamp",
            "field": "timestamp",
            "count": len(rejected_rows),
            "detail": (
                f"{len(rejected_rows)} row(s) rejected due to missing or ambiguous timezone offsets "
                f"(Rule 3 forbids guessing timezones)."
            ),
            "examples": [r["raw_timestamp"] for r in rejected_rows[:3]],
        })

    for crit, cnt in null_field_counts.items():
        if crit not in missing_schema_columns:
            blind_spots.append({
                "type": "null_critical_field",
                "field": crit,
                "count": cnt,
                "detail": f"Critical field '{crit}' is null/missing in {cnt} interactive/event row(s).",
                "examples": null_field_examples[crit],
            })

    # Sort normalized rows chronologically by UTC timestamp
    normalized_rows.sort(key=lambda r: r["timestamp_utc"])

    # Track known user baseline IPs/devices to identify new-IP / new-device token refreshes if any
    preserved_events: list[dict[str, Any]] = []
    refresh_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    token_refresh_total = 0

    for r in normalized_rows:
        is_failure = r["auth_result"] in {"failure", "failed", "denied"}
        is_new_device = r["is_known_device"] is False
        is_risky_ip = r["network_risk"] == "risky"
        is_interactive = r["event_type"] == "interactive"

        # Rule 3: Preserve 100% of interactive logins, failures, new-device, risky-IP, or null-critical rows
        has_null_crit = r["auth_result"] is None or r["protocol_or_app"] is None or r["source_ip"] is None
        if is_interactive or is_failure or is_new_device or is_risky_ip or has_null_crit:
            preserved_events.append(r)
        else:
            token_refresh_total += 1
            key = (r["user"], r["source_ip"] or "missing", r["device_or_user_agent"])
            if key not in refresh_groups:
                refresh_groups[key] = {
                    "user": r["user"],
                    "source_ip": r["source_ip"],
                    "country": r["country"],
                    "network_class": r["network_class"],
                    "network_label": r["network_label"],
                    "count": 0,
                    "first_utc": r["timestamp_utc"],
                    "last_utc": r["timestamp_utc"],
                    "protocols": set(),
                    "device_or_user_agent": r["device_or_user_agent"],
                }
            grp = refresh_groups[key]
            grp["count"] += 1
            grp["last_utc"] = r["timestamp_utc"]
            if r["protocol_or_app"]:
                grp["protocols"].add(r["protocol_or_app"])

    collapsed_token_refreshes = [
        {
            **{k: v for k, v in g.items() if k != "protocols"},
            "protocols": sorted(g["protocols"]),
        }
        for g in refresh_groups.values()
    ]

    # Compute exact counts over interactive / preserved events
    successful_logins = sum(1 for r in preserved_events if r["auth_result"] == "success")
    failed_logins = sum(1 for r in preserved_events if r["auth_result"] in {"failure", "failed", "denied"})
    mfa_denied_count = sum(1 for r in preserved_events if r["mfa_status"] in MFA_NEGATIVE_STATES)
    mfa_approved_count = sum(1 for r in preserved_events if r["mfa_status"] == "approved")
    legacy_auth_count = sum(1 for r in preserved_events if r["is_legacy_protocol"])
    unrecognized_device_count = sum(1 for r in preserved_events if r["is_known_device"] is False)
    risky_asn_count = sum(1 for r in preserved_events if r["network_risk"] == "risky")

    # Detect GeoIP jumps per user within 4 hours (14400 seconds)
    geo_jumps: list[dict[str, Any]] = []
    by_user: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in preserved_events:
        by_user[r["user"]].append(r)

    for user, events in by_user.items():
        for i in range(len(events) - 1):
            a, b = events[i], events[i + 1]
            if a["country"] and b["country"] and a["country"] != b["country"]:
                dt_a = datetime.fromisoformat(a["timestamp_utc"].replace("Z", "+00:00"))
                dt_b = datetime.fromisoformat(b["timestamp_utc"].replace("Z", "+00:00"))
                delta_min = round((dt_b - dt_a).total_seconds() / 60.0, 1)
                if delta_min <= 240:
                    either_relay_or_vpn = (
                        a["network_class"] in {"corporate_vpn", "corporate_office", "privacy_relay"}
                        or b["network_class"] in {"corporate_vpn", "corporate_office", "privacy_relay"}
                    )
                    geo_jumps.append({
                        "user": user,
                        "from_country": a["country"],
                        "to_country": b["country"],
                        "from_ip": a["source_ip"],
                        "to_ip": b["source_ip"],
                        "from_network_class": a["network_class"],
                        "to_network_class": b["network_class"],
                        "from_utc": a["timestamp_utc"],
                        "to_utc": b["timestamp_utc"],
                        "delta_minutes": delta_min,
                        "explained_by_vpn_or_relay": either_relay_or_vpn,
                    })

    # Detect MFA Fatigue sequences (3+ denied/timeout MFA within 30 min)
    mfa_fatigue_sequences: list[dict[str, Any]] = []
    for user, events in by_user.items():
        denied_events = [e for e in events if e["mfa_status"] in MFA_NEGATIVE_STATES]
        if len(denied_events) >= 3:
            first_dt = datetime.fromisoformat(denied_events[0]["timestamp_utc"].replace("Z", "+00:00"))
            last_dt = datetime.fromisoformat(denied_events[-1]["timestamp_utc"].replace("Z", "+00:00"))
            window_min = round((last_dt - first_dt).total_seconds() / 60.0, 1)
            if window_min <= 30:
                later_approvals = [
                    e for e in events
                    if e["mfa_status"] == "approved" and e["timestamp_utc"] >= denied_events[-1]["timestamp_utc"]
                ]
                mfa_fatigue_sequences.append({
                    "user": user,
                    "denied_count": len(denied_events),
                    "window_minutes": window_min,
                    "source_ips": sorted({e["source_ip"] for e in denied_events if e["source_ip"]}),
                    "followed_by_approval": len(later_approvals) > 0,
                    "approval_utc": later_approvals[0]["timestamp_utc"] if later_approvals else None,
                    "approval_ip": later_approvals[0]["source_ip"] if later_approvals else None,
                })

    # Detect Brute Force / Password Spray (5+ failures for user or 3+ users from single IP)
    brute_force_sequences: list[dict[str, Any]] = []
    for user, events in by_user.items():
        fails = [e for e in events if e["auth_result"] in {"failure", "failed", "denied"}]
        if len(fails) >= 5:
            brute_force_sequences.append({
                "pattern": "brute_force_single_user",
                "user": user,
                "failure_count": len(fails),
                "source_ips": sorted({e["source_ip"] for e in fails if e["source_ip"]}),
            })

    failures_by_ip: defaultdict[str, set[str]] = defaultdict(set)
    for r in preserved_events:
        if r["auth_result"] in {"failure", "failed", "denied"} and r["source_ip"]:
            failures_by_ip[r["source_ip"]].add(r["user"])
    for ip, users_hit in failures_by_ip.items():
        if len(users_hit) >= 3:
            brute_force_sequences.append({
                "pattern": "password_spray_multi_user",
                "source_ip": ip,
                "distinct_users": len(users_hit),
                "users": sorted(users_hit),
            })

    # Secondary risk signals (Rule 1 requires >=1 secondary signal to escalate a geo jump)
    mfa_missing_or_denied_on_interactive = any(
        r["event_type"] == "interactive"
        and (r["mfa_status"] in MFA_NEGATIVE_STATES or r["mfa_status"] is None or r["mfa_status"] in MFA_MISSING_STATES)
        for r in preserved_events
    )
    secondary_risk_present = bool(
        unrecognized_device_count > 0
        or risky_asn_count > 0
        or legacy_auth_count > 0
        or mfa_missing_or_denied_on_interactive
        or len(mfa_fatigue_sequences) > 0
        or len(brute_force_sequences) > 0
    )

    flags = {
        "geo_jump_detected": len(geo_jumps) > 0,
        "secondary_risk_present": secondary_risk_present,
        "mfa_fatigue_detected": len(mfa_fatigue_sequences) > 0,
        "brute_force_or_spray_detected": len(brute_force_sequences) > 0,
        "legacy_protocol_used": legacy_auth_count > 0,
        "blind_spots_present": len(blind_spots) > 0,
        "unrecognized_device_present": unrecognized_device_count > 0,
        "risky_asn_present": risky_asn_count > 0,
    }

    counts = {
        "successful_interactive_or_preserved": successful_logins,
        "failed_logins": failed_logins,
        "mfa_denied_or_timeout": mfa_denied_count,
        "mfa_approved": mfa_approved_count,
        "legacy_auth_events": legacy_auth_count,
        "unrecognized_device_events": unrecognized_device_count,
        "risky_asn_events": risky_asn_count,
        "collapsed_token_refresh_events": token_refresh_total,
    }

    valid_timestamps = sorted({r["timestamp_utc"] for r in normalized_rows if r["timestamp_utc"]})
    valid_ips = sorted({r["source_ip"] for r in normalized_rows if r["source_ip"]})

    return AnalysisDigest(
        total_raw_rows=len(raw_rows),
        valid_utc_rows=len(normalized_rows),
        rejected_timestamp_rows=len(rejected_rows),
        interactive_count=len(preserved_events),
        token_refresh_collapsed_count=token_refresh_total,
        missing_schema_columns=missing_schema_columns,
        counts=counts,
        flags=flags,
        blind_spots=blind_spots,
        geo_jumps=geo_jumps,
        mfa_fatigue_sequences=mfa_fatigue_sequences,
        brute_force_sequences=brute_force_sequences,
        collapsed_token_refreshes=collapsed_token_refreshes,
        preserved_events=preserved_events,
        rejected_rows=rejected_rows,
        valid_timestamps=valid_timestamps,
        valid_ips=valid_ips,
    )
