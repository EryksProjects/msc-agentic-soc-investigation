"""LLM-assisted reasoning helpers for choosing the next investigation tool.

The agent still uses deterministic tools to collect evidence. The LLM's role
here is narrower: look at what has already been collected and choose the next
useful tool, while a small amount of rule-based guarding prevents important
registry evidence from being closed too early.
"""

from __future__ import annotations

from src.agent_state import InvestigationState
from src.llm import get_llm


AVAILABLE_INVESTIGATION_TOOLS = (
    "find_powershell_events",
    "find_command_lines",
    "find_process_events",
    "find_network_events",
    "find_registry_events",
    "find_service_task_events",
    "get_users",
    "get_hosts",
)
REGISTRY_CORRELATION_TOOLS = (
    "find_process_events",
    "find_powershell_events",
    "find_command_lines",
    "get_users",
)
REGISTRY_SECURITY_PATH_MARKERS = (
    "\\run",
    "\\runonce",
    "\\winlogon",
    "\\image file execution options",
    "\\appinit_dlls",
    "\\wmi",
    "\\policies\\",
    "\\terminal server\\",
    "\\windows defender",
    "\\security center",
    "\\lsa",
    "\\sam",
    "\\consentstore",
)
REGISTRY_SECURITY_VALUE_MARKERS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "schtasks",
    "service",
    "encodedcommand",
    "-enc",
    ".exe",
    ".dll",
    ".ps1",
    "http://",
    "https://",
)


def parse_tool_choice(response_text: str) -> tuple[str, str]:
    """Parse the selected tool and short reason from the LLM response."""

    selected_tool = ""
    reason = ""

    for line in response_text.splitlines():
        key, separator, value = line.partition(":")

        if not separator:
            continue

        normalized_key = key.strip().lower()
        if normalized_key == "tool":
            selected_tool = value.strip()
        elif normalized_key == "reason":
            reason = value.strip()

    if not selected_tool:
        selected_tool = response_text.strip()

    return selected_tool, reason


def _registry_entries(state: InvestigationState) -> list[object]:
    """Return registry evidence from memory first, then raw outputs if needed."""

    evidence_memory = state.get("evidence_memory", {})
    tool_outputs = state.get("tool_outputs", {})
    registry_entries = evidence_memory.get("registry")

    if registry_entries is None:
        registry_entries = tool_outputs.get("registry_events", [])

    return registry_entries if isinstance(registry_entries, list) else []


def _registry_entry_text(entry: object) -> str:
    """Flatten one registry record so simple marker checks can inspect it."""

    if isinstance(entry, dict):
        return " ".join(str(value) for value in entry.values()).lower()

    return str(entry).lower()


def _is_security_relevant_service_registry_entry(entry: object) -> bool:
    """Identify service registry writes that affect executable configuration.

    Service registry activity is common, so this check focuses on values that
    change how a service runs, such as image paths, accounts, start settings, or
    executable details.
    """

    if not isinstance(entry, dict):
        return False

    target = str(entry.get("TargetObject", "")).lower()
    details = str(entry.get("Details", "")).lower()

    if "\\services\\" not in target:
        return False

    return any(
        marker in target
        for marker in (
            "\\imagepath",
            "\\objectname",
            "\\start",
            "\\type",
            "\\displayname",
        )
    ) or any(
        marker in details
        for marker in (
            ".exe",
            ".dll",
            "localsystem",
            "powershell",
            "cmd.exe",
        )
    )


def _has_security_relevant_registry_evidence(state: InvestigationState) -> bool:
    """Identify registry evidence that deserves process and user correlation."""

    # A registry hit is not enough on its own. This gate looks for settings
    # where process and user context could materially change the conclusion.
    for entry in _registry_entries(state):
        text = _registry_entry_text(entry)

        if _is_security_relevant_service_registry_entry(entry):
            return True

        if any(marker in text for marker in REGISTRY_SECURITY_PATH_MARKERS):
            return True

        if any(marker in text for marker in REGISTRY_SECURITY_VALUE_MARKERS):
            return True

    return False


def _registry_correlation_tool(state: InvestigationState) -> tuple[str, str] | None:
    """Select missing follow-up context for unexplained registry evidence.

    This prevents the agent from treating a sensitive registry change as either
    benign or malicious before it has checked the nearby process, command, and
    user context that would make the conclusion defensible.
    """

    completed_tools = state.get("completed_tools", [])

    # If registry evidence is security-relevant but unexplained, force a small
    # amount of correlation before the LLM is allowed to close the investigation.
    if "find_registry_events" not in completed_tools:
        return None

    if not _has_security_relevant_registry_evidence(state):
        return None

    for tool in REGISTRY_CORRELATION_TOOLS:
        if tool not in completed_tools:
            return (
                tool,
                "Registry modifications include security-relevant paths or "
                "values whose purpose is not clear yet, so additional "
                "process, PowerShell, command-line, and user-context "
                "correlation is needed before concluding.",
            )

    return None


def choose_next_tool(state: InvestigationState) -> tuple[str, str]:
    """Choose the next tool or COMPLETE, returning the reason as well."""

    completed_tools = state.get("completed_tools", [])
    remaining_tools = [
        tool for tool in AVAILABLE_INVESTIGATION_TOOLS if tool not in completed_tools
    ]

    registry_follow_up = _registry_correlation_tool(state)
    if registry_follow_up and registry_follow_up[0] in remaining_tools:
        return registry_follow_up

    # Once deterministic safeguards are satisfied, the LLM chooses the next
    # step from the remaining tools using the evidence gathered so far.
    tool_outputs = state.get("tool_outputs", {})
    event_summary = tool_outputs.get("event_summary", [])
    evidence_memory = state.get("evidence_memory", {})

    prompt = (
        "You are selecting the next deterministic investigation tool for a SOC "
        "event investigation. Reason primarily over Evidence memory because it "
        "contains concise reviewed evidence from prior tool runs. Use the raw "
        "Collected tool outputs only as supporting context if Evidence memory "
        "is missing or insufficient.\n\n"
        f"Remaining tools: {remaining_tools}\n"
        f"Completed tools: {completed_tools}\n"
        f"Evidence memory: {evidence_memory}\n"
        f"Event summary: {event_summary}\n"
        f"Collected tool outputs: {tool_outputs}\n\n"
        "Choose only the single most useful next tool from the remaining tools. "
        "If registry modifications are present and their purpose is unclear, "
        "do not return COMPLETE until justified follow-up evidence has been "
        "collected from related processes, PowerShell activity, command lines, "
        "and user context. Only request those additional checks when the "
        "registry paths or values are security-relevant; avoid unnecessary "
        "tool calls for clearly routine registry noise. "
        "Return COMPLETE when the collected evidence is sufficient and no "
        "further tool should be run. Reply in exactly this format:\n"
        "TOOL: <one remaining tool name or COMPLETE>\n"
        "REASON: <short reason for the choice>"
    )

    response = get_llm().invoke(prompt)
    return parse_tool_choice(str(response.content).strip())
