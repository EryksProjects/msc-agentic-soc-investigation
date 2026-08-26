"""LLM-assisted node for writing investigation updates.

After each deterministic tool runs, this node turns the latest evidence into a
short SOC-style note. The prompt is intentionally strict so the agent separates
observed facts from suspicious behaviour and avoids claiming more than the
evidence supports.
"""

from __future__ import annotations

from typing import Any

from src.agent_state import InvestigationState
from src.llm import get_llm


TOOL_OUTPUT_KEYS = {
    "find_powershell_events": "powershell",
    "find_command_lines": "command_lines",
    "find_process_events": "process_events",
    "find_network_events": "network_events",
    "find_registry_events": "registry_events",
    "find_service_task_events": "service_task_events",
    "get_users": "users",
    "get_hosts": "hosts",
}


def get_latest_tool_output(state: InvestigationState) -> Any:
    """Return the raw output from the most recently completed tool."""

    completed_tools = state.get("completed_tools", [])
    tool_outputs = state.get("tool_outputs", {})

    if not completed_tools:
        return None

    latest_tool = completed_tools[-1]
    output_key = TOOL_OUTPUT_KEYS.get(latest_tool)

    if output_key is None:
        return None

    return tool_outputs.get(output_key)


def investigation_update_node(state: InvestigationState) -> InvestigationState:
    """Append one evidence-bound SOC reasoning paragraph to the notes."""

    # When the reasoning node has decided the investigation is complete, there
    # is no new tool output to explain, so this node simply passes state along.
    if state.get("investigation_complete") or not state.get("next_tool"):
        return state

    tool_outputs = state.get("tool_outputs", {})
    event_summary = tool_outputs.get("event_summary", [])
    latest_tool_output = get_latest_tool_output(state)
    investigation_notes = state.get("investigation_notes", [])

    prompt = (
        "You are updating a SOC investigation after a deterministic tool ran.\n\n"
        f"Current investigation notes: {investigation_notes}\n"
        f"Event summary: {event_summary}\n"
        f"Latest tool output: {latest_tool_output}\n\n"
        "Write one short SOC investigation update paragraph covering: "
        "what new evidence was discovered, what hypotheses are now supported "
        "or weakened, and what evidence is still missing. Enforce strict SOC "
        "analyst reasoning: distinguish observed facts, suspicious behaviour, "
        "and confirmed malicious activity. Never describe an attack, "
        "compromise, privilege escalation, command-and-control, persistence, "
        "credential access, or lateral movement unless the collected evidence "
        "directly supports that conclusion. Suspicious activity may be "
        "described as consistent with attacker tradecraft, but not as proof of "
        "compromise. Tie every conclusion explicitly to collected evidence. "
        "Benign background activity should influence the assessment only when "
        "it directly explains the suspicious process chain; otherwise treat it "
        "as unrelated. Give greater weight to combinations such as encoded or "
        "hidden PowerShell, SYSTEM execution, discovery commands, unusual "
        "parent-child processes, and direct network connections. Confidence "
        "should separately reflect confidence that the observed activity "
        "occurred and confidence that it was malicious. Prefer precise SOC "
        "language such as confirmed, supported, suspicious, inconclusive, and "
        "unsupported. Avoid speculative phrases such as possible compromise or "
        "likely attack unless immediately justified by specific evidence. "
        "When multiple ATT&CK techniques are plausible, determine the primary "
        "technique by considering the complete sequence of events rather than "
        "individual indicators. Distinguish execution, persistence, privilege "
        "escalation, and lateral movement by identifying the apparent attacker "
        "objective and supporting process, network, authentication, service, "
        "and host evidence. Do not classify activity solely because a specific "
        "event type occurred; explain why the surrounding evidence supports "
        "the chosen behaviour over other plausible techniques. When evaluating "
        "Windows service activity, distinguish persistence from lateral "
        "movement using surrounding evidence. Service installation can "
        "indicate remote service creation when it occurs on another host or is "
        "associated with remote administration, remote execution, "
        "authentication, or cross-host activity. Do not assume persistence "
        "solely because a service was installed; determine the primary "
        "attacker objective from the complete attack chain. When reviewing "
        "registry evidence, interpret security-relevant paths according to "
        "what the affected setting, permission, capability, policy, or service "
        "configuration represents. If correlated registry events show a "
        "specific capability or security setting being enabled, used, or "
        "modified by a process, treat that behaviour as a potential primary "
        "investigation finding rather than reducing it to benign system "
        "activity. Tie the assessment to the affected registry path, value, "
        "process image, user context, host, timestamp, and any related "
        "PowerShell, command-line, process, or network evidence. Do not assume "
        "malicious intent from a registry write alone; state when intent is "
        "supported, suspicious, or inconclusive. "
        "Return only the new reasoning paragraph."
    )

    response = get_llm().invoke(prompt)
    update = str(response.content).strip()
    notes = [*investigation_notes, update]

    return {**state, "investigation_notes": notes}
