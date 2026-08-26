"""Markdown report generation for baseline evidence summaries.

This writer belongs to the simple deterministic analysis path rather than the
LLM-generated SOC report. It turns extracted evidence into a readable Markdown
file, which is useful for checking datasets and showing early project outputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def _project_root() -> Path:
    """Return the repository root based on this module location."""

    return Path(__file__).resolve().parent.parent


def _report_filename(dataset_filename: str) -> str:
    """Build a report filename from the dataset name without its extension."""

    dataset_stem = Path(dataset_filename).stem
    return f"{dataset_stem}_evidence_summary.md"


def _markdown_list(values: list[Any]) -> list[str]:
    """Render a simple Markdown bullet list."""

    if not values:
        return ["- None observed."]

    return [f"- `{value}`" for value in values]


def _markdown_counts(values: list[dict[str, Any]]) -> list[str]:
    """Render count dictionaries as Markdown bullets."""

    if not values:
        return ["- None observed."]

    return [f"- `{item['value']}`: {item['count']}" for item in values]


def _markdown_records(records: list[dict[str, Any]]) -> list[str]:
    """Render event sample dictionaries as compact Markdown bullets."""

    if not records:
        return ["- None observed."]

    lines: list[str] = []

    for record in records:
        details = ", ".join(f"**{key}**: `{value}`" for key, value in record.items())
        lines.append(f"- {details}")

    return lines


def _add_section(lines: list[str], title: str, content: list[str]) -> None:
    """Append a Markdown heading and section content."""

    lines.append(f"## {title}")
    lines.extend(content)
    lines.append("")


def save_evidence_summary(dataset_filename: str, evidence: dict[str, Any]) -> Path:
    """Write a readable Markdown evidence summary to the output folder.

    The output is intentionally plain: it preserves the extracted values without
    adding interpretation, so it can be compared with the later agent report.

    Args:
        dataset_filename: Name of the dataset file that was analysed.
        evidence: Structured evidence dictionary returned by extract_evidence.

    Returns:
        The path to the generated Markdown report.
    """

    output_dir = _project_root() / "output"
    output_dir.mkdir(exist_ok=True)
    report_path = output_dir / _report_filename(dataset_filename)

    keyword_matches = evidence["suspicious_keyword_matches"]
    lines = [
        f"# Evidence Summary: {dataset_filename}",
        "",
        f"- **Total event count:** {evidence['total_event_count']}",
        "",
    ]

    _add_section(lines, "Top Event IDs", _markdown_counts(evidence["top_event_ids"]))
    _add_section(lines, "Unique Hostnames", _markdown_list(evidence["unique_hostnames"]))
    _add_section(lines, "Unique Users/Accounts", _markdown_list(evidence["unique_users"]))
    _add_section(
        lines,
        "Processes/Images Observed",
        _markdown_list(evidence["processes_observed"]),
    )
    _add_section(
        lines,
        "Command Lines Observed",
        _markdown_list(evidence["command_lines_observed"]),
    )
    _add_section(
        lines,
        "Network Connections",
        _markdown_records(evidence["network_connections"]),
    )
    _add_section(
        lines,
        "Registry Activity",
        _markdown_records(evidence["registry_activity"]),
    )
    _add_section(
        lines,
        "PowerShell-Related Events",
        _markdown_records(evidence["powershell_events"]),
    )
    _add_section(
        lines,
        "Service or Scheduled Task Activity",
        _markdown_records(evidence["service_or_scheduled_task_activity"]),
    )
    _add_section(
        lines,
        "Suspicious Keyword Counts",
        _markdown_counts(keyword_matches["counts"]),
    )
    _add_section(
        lines,
        "Suspicious Keyword Event Samples",
        _markdown_records(keyword_matches["samples"]),
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path
