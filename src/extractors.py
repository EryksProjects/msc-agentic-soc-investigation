"""Baseline evidence extraction utilities for Windows event datasets.

This module provides the early, deterministic extraction layer used by the
project. It normalises common Windows event fields, handles both top-level and
nested event data, and produces bounded summaries that are easy to inspect.
It does not call an LLM, external API, or threat intelligence service.
"""

from __future__ import annotations

from collections import Counter
from typing import Any


MAX_TOP_ITEMS = 20
MAX_UNIQUE_VALUES = 50
MAX_EVENT_SAMPLES = 5
MAX_TEXT_LENGTH = 300

EVENT_ID_FIELDS = ("EventID", "event_id", "EventId")
HOST_FIELDS = ("Hostname", "ComputerName", "computer_name", "host", "Host")
USER_FIELDS = (
    "AccountName",
    "UserName",
    "TargetUserName",
    "SubjectUserName",
    "User",
    "user",
    "UserID",
)
PROCESS_FIELDS = (
    "Image",
    "ProcessName",
    "NewProcessName",
    "SourceImage",
    "TargetImage",
    "ParentImage",
    "Application",
)
COMMAND_LINE_FIELDS = (
    "CommandLine",
    "ProcessCommandLine",
    "ParentCommandLine",
    "HostApplication",
    "param1",
)
NETWORK_FIELDS = (
    "SourceIp",
    "SourceIP",
    "SourceAddress",
    "DestinationIp",
    "DestinationIP",
    "DestinationAddress",
    "DestinationPort",
    "SourcePort",
    "Image",
    "Application",
    "Protocol",
)
REGISTRY_FIELDS = ("TargetObject", "Details")
POWERSHELL_EVENT_IDS = {400, 600, 800, 4103, 4104}
SERVICE_OR_TASK_EVENT_IDS = {106, 129, 4697, 4698, 7045}
SERVICE_OR_TASK_FIELDS = ("ServiceName", "TaskName", "CommandLine")
SUSPICIOUS_KEYWORDS = (
    "powershell",
    "encodedcommand",
    "-enc",
    "lsass",
    "mimikatz",
    "wsmprovhost",
    "schtasks",
    "wevtutil",
    "svcctl",
    "grunthttp",
    "cobalt",
    "microphone",
    "consentstore",
    "runas",
    "net user",
)


def _nested_event_data(event: dict[str, Any]) -> dict[str, Any]:
    """Return nested event data if the dataset stores Windows fields there."""

    event_data = event.get("event_data")
    return event_data if isinstance(event_data, dict) else {}


def _get_value(event: dict[str, Any], field_names: tuple[str, ...]) -> Any | None:
    """Find the first available value in top-level or nested event fields."""

    nested = _nested_event_data(event)

    for field_name in field_names:
        if event.get(field_name) not in (None, ""):
            return event[field_name]

        if nested.get(field_name) not in (None, ""):
            return nested[field_name]

    return None


def _stringify(value: Any) -> str:
    """Convert field values into compact strings for readable summaries."""

    if value is None:
        return ""

    text = str(value).strip()
    if len(text) > MAX_TEXT_LENGTH:
        return f"{text[:MAX_TEXT_LENGTH]}..."

    return text


def _event_id(event: dict[str, Any]) -> int | str | None:
    """Extract an event ID while preserving non-integer IDs if present."""

    value = _get_value(event, EVENT_ID_FIELDS)

    if value is None:
        return None

    try:
        return int(value)
    except (TypeError, ValueError):
        return str(value)


def _field_values(event: dict[str, Any], field_names: tuple[str, ...]) -> dict[str, str]:
    """Extract non-empty fields from top-level and nested event structures."""

    values: dict[str, str] = {}
    nested = _nested_event_data(event)

    for field_name in field_names:
        value = event.get(field_name)

        if value in (None, ""):
            value = nested.get(field_name)

        text = _stringify(value)
        if text:
            values[field_name] = text

    return values


def _flatten_event_text(event: dict[str, Any]) -> str:
    """Create lower-case searchable text from all event values."""

    values: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            for nested_value in value.values():
                collect(nested_value)
        elif isinstance(value, list):
            for item in value:
                collect(item)
        elif value is not None:
            values.append(str(value))

    collect(event)
    return " ".join(values).lower()


def _counter_to_summary(counter: Counter[Any], limit: int = MAX_TOP_ITEMS) -> list[dict[str, Any]]:
    """Convert a Counter into a stable list of count dictionaries."""

    return [
        {"value": value, "count": count}
        for value, count in counter.most_common(limit)
    ]


def _sorted_limited(values: set[str], limit: int = MAX_UNIQUE_VALUES) -> list[str]:
    """Return sorted unique values with a predictable output size."""

    return sorted(values)[:limit]


def _sample_fingerprint(sample: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Create a stable fingerprint for deduplicating representative samples."""

    return tuple(
        sorted(
            (key, _stringify(value))
            for key, value in sample.items()
            if key != "event_index"
        )
    )


def _append_unique_sample(
    samples: list[dict[str, Any]],
    sample: dict[str, Any],
    seen_fingerprints: set[tuple[tuple[str, str], ...]],
) -> None:
    """Append a representative sample if it is new and the section has space."""

    if len(samples) >= MAX_EVENT_SAMPLES:
        return

    fingerprint = _sample_fingerprint(sample)
    if fingerprint in seen_fingerprints:
        return

    seen_fingerprints.add(fingerprint)
    samples.append(sample)


def extract_evidence(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract a structured evidence summary from Windows event dictionaries.

    This is a broad triage summary rather than a full investigation. It gives a
    marker or analyst a quick view of hosts, users, processes, commands, and
    notable event samples before the more focused tools perform deeper checks.

    Args:
        events: A list of parsed Windows event dictionaries.

    Returns:
        A dictionary containing bounded counts, unique values, and event samples
        useful for early-stage SOC triage and dissertation experimentation.
    """

    event_id_counts: Counter[Any] = Counter()
    hostnames: set[str] = set()
    users: set[str] = set()
    processes: set[str] = set()
    command_lines: set[str] = set()
    network_connections: list[dict[str, Any]] = []
    registry_activity: list[dict[str, Any]] = []
    powershell_events: list[dict[str, Any]] = []
    service_or_task_activity: list[dict[str, Any]] = []
    suspicious_keyword_counts: Counter[str] = Counter()
    suspicious_keyword_samples: list[dict[str, Any]] = []
    network_fingerprints: set[tuple[tuple[str, str], ...]] = set()
    registry_fingerprints: set[tuple[tuple[str, str], ...]] = set()
    powershell_fingerprints: set[tuple[tuple[str, str], ...]] = set()
    service_or_task_fingerprints: set[tuple[tuple[str, str], ...]] = set()
    suspicious_keyword_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for index, event in enumerate(events, start=1):
        event_id = _event_id(event)

        if event_id is not None:
            event_id_counts[event_id] += 1

        hostname = _get_value(event, HOST_FIELDS)
        if hostname:
            hostnames.add(_stringify(hostname))

        user = _get_value(event, USER_FIELDS)
        if user:
            users.add(_stringify(user))

        for process in _field_values(event, PROCESS_FIELDS).values():
            processes.add(process)

        for command_line in _field_values(event, COMMAND_LINE_FIELDS).values():
            command_lines.add(command_line)

        network_fields = _field_values(event, NETWORK_FIELDS)
        if any(field in network_fields for field in ("SourceIp", "SourceIP", "SourceAddress", "DestinationIp", "DestinationIP", "DestinationAddress", "DestinationPort")):
            _append_unique_sample(
                network_connections,
                {"event_index": index, "event_id": event_id, **network_fields},
                network_fingerprints,
            )

        registry_fields = _field_values(event, REGISTRY_FIELDS)
        if registry_fields:
            _append_unique_sample(
                registry_activity,
                {"event_index": index, "event_id": event_id, **registry_fields},
                registry_fingerprints,
            )

        searchable_text = _flatten_event_text(event)
        powershell_fields = _field_values(
            event,
            ("ScriptBlockText", "HostApplication", "CommandLine", "Image", "param1", "param2"),
        )
        if event_id in POWERSHELL_EVENT_IDS or "powershell.exe" in searchable_text:
            _append_unique_sample(
                powershell_events,
                {"event_index": index, "event_id": event_id, **powershell_fields},
                powershell_fingerprints,
            )

        service_fields = _field_values(event, SERVICE_OR_TASK_FIELDS)
        if event_id in SERVICE_OR_TASK_EVENT_IDS or service_fields:
            _append_unique_sample(
                service_or_task_activity,
                {"event_index": index, "event_id": event_id, **service_fields},
                service_or_task_fingerprints,
            )

        matched_keywords = [
            keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in searchable_text
        ]
        if matched_keywords:
            suspicious_keyword_counts.update(matched_keywords)
            _append_unique_sample(
                suspicious_keyword_samples,
                {
                    "event_index": index,
                    "event_id": event_id,
                    "matched_keywords": matched_keywords,
                    "hostname": _stringify(hostname),
                    "user": _stringify(user),
                },
                suspicious_keyword_fingerprints,
            )

    return {
        "total_event_count": len(events),
        "top_event_ids": _counter_to_summary(event_id_counts),
        "unique_hostnames": _sorted_limited(hostnames),
        "unique_users": _sorted_limited(users),
        "processes_observed": _sorted_limited(processes),
        "command_lines_observed": _sorted_limited(command_lines),
        "network_connections": network_connections,
        "registry_activity": registry_activity,
        "powershell_events": powershell_events,
        "service_or_scheduled_task_activity": service_or_task_activity,
        "suspicious_keyword_matches": {
            "counts": _counter_to_summary(suspicious_keyword_counts),
            "samples": suspicious_keyword_samples,
        },
    }
