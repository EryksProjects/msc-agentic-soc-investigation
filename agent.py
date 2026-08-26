"""Top-level investigation agent and final SOC report generation.

The LangGraph workflow collects evidence first. This file handles the final
stage: assess the main hypotheses from evidence_memory and ask the LLM to write
a concise SOC report that stays tied to the collected evidence.
"""

from __future__ import annotations

import json
from typing import Any

from src.agent_state import InvestigationState
from src.llm import get_llm


HYPOTHESES = (
    "Account Discovery",
    "Execution",
    "Privilege Escalation",
    "Persistence",
    "Credential Access",
    "Lateral Movement",
    "Command and Control",
)


def _empty_hypothesis() -> dict[str, str]:
    """Return a safe default when evidence does not support a hypothesis."""

    return {
        "status": "Inconclusive",
        "confidence": "Low",
        "supporting_evidence": "No supporting evidence found in evidence_memory.",
    }


def _strip_json_fence(text: str) -> str:
    """Remove Markdown JSON fences so the hypothesis response can be parsed."""

    cleaned = text.strip()
    if cleaned.startswith("```json"):
        cleaned = cleaned.removeprefix("```json").strip()
    elif cleaned.startswith("```"):
        cleaned = cleaned.removeprefix("```").strip()

    if cleaned.endswith("```"):
        cleaned = cleaned.removesuffix("```").strip()

    return cleaned


def _normalise_hypotheses(value: Any) -> dict[str, dict[str, str]]:
    """Ensure every expected hypothesis has status, confidence, and evidence."""

    hypotheses: dict[str, dict[str, str]] = {}

    source = value if isinstance(value, dict) else {}
    for hypothesis in HYPOTHESES:
        item = source.get(hypothesis, {})
        if not isinstance(item, dict):
            item = {}

        default = _empty_hypothesis()
        hypotheses[hypothesis] = {
            "status": str(item.get("status", default["status"])),
            "confidence": str(item.get("confidence", default["confidence"])),
            "supporting_evidence": str(
                item.get("supporting_evidence", default["supporting_evidence"])
            ),
        }

    return hypotheses


def _build_hypotheses(evidence_memory: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Build evidence-bound hypothesis assessments for the final report.

    The hypotheses give the report a consistent analytical structure. Each one
    must be supported, unsupported, or inconclusive using only evidence that the
    investigation has already collected.
    """

    # Keep the hypothesis step evidence-bound so the report does not upgrade
    # weak signals into confirmed techniques simply because they sound familiar.
    prompt = (
        "Create SOC investigation hypothesis assessments using only the "
        "structured evidence in evidence_memory. Do not use external knowledge "
        "or infer evidence that is not present.\n\n"
        f"Evidence memory: {evidence_memory}\n\n"
        "Assess exactly these hypotheses: Account Discovery, Execution, "
        "Privilege Escalation, Persistence, Credential Access, Lateral Movement, "
        "Command and Control.\n"
        "For each hypothesis, provide status as Supported, Unsupported, or "
        "Inconclusive; confidence as High, Medium, or Low; and brief "
        "supporting_evidence using only evidence_memory. When multiple "
        "ATT&CK techniques are plausible, determine the primary technique by "
        "considering the complete sequence of events rather than isolated "
        "indicators. Distinguish execution, persistence, privilege escalation, "
        "and lateral movement by identifying the apparent objective and tying "
        "it to surrounding process, network, authentication, service, and host "
        "evidence. Do not support a hypothesis solely because a specific event "
        "type occurred. When evaluating Windows service activity, distinguish "
        "persistence from lateral movement using surrounding evidence. Service "
        "installation can indicate remote service creation when it occurs on "
        "another host or is associated with remote administration, remote "
        "execution, authentication, or cross-host activity. Do not assume "
        "persistence solely because a service was installed. When evaluating "
        "registry evidence, interpret security-relevant paths according to "
        "what the affected setting, permission, capability, policy, or service "
        "configuration represents. If evidence_memory shows a capability or "
        "security setting being enabled, used, or modified by a process, treat "
        "that behaviour as a potential primary finding and tie it to the "
        "affected path, value, process, user, host, timestamp, and related "
        "process or command evidence. Do not dismiss such evidence as benign "
        "solely because the modifying process is a Windows component, and do "
        "not claim malicious intent unless the supporting evidence justifies "
        "that conclusion.\n\n"
        "Return only valid JSON in this exact shape:\n"
        "{\n"
        '  "Account Discovery": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Execution": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Privilege Escalation": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Persistence": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Credential Access": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Lateral Movement": {"status": "...", "confidence": "...", "supporting_evidence": "..."},\n'
        '  "Command and Control": {"status": "...", "confidence": "...", "supporting_evidence": "..."}\n'
        "}"
    )
    response = get_llm().invoke(prompt)

    try:
        parsed = json.loads(_strip_json_fence(str(response.content)))
    except json.JSONDecodeError:
        parsed = {}

    return _normalise_hypotheses(parsed)


class InvestigationAgent:
    """Small facade for the agent-facing investigation operations."""

    def plan(self):
        """Reserved for future planning logic."""
        pass

    def select_tools(self):
        """Reserved for future tool-selection logic outside LangGraph."""
        pass

    def collect_evidence(self):
        """Reserved for future evidence-collection orchestration."""
        pass

    def generate_report(self, state: InvestigationState) -> InvestigationState:
        """Generate the final SOC report from collected evidence memory.

        evidence_memory is treated as the primary source because it contains the
        investigation's reviewed findings. Raw tool outputs remain available as
        fallback detail, but the report should not invent facts beyond either
        source.
        """

        evidence_memory = dict(state.get("evidence_memory", {}))
        evidence_memory["hypotheses"] = _build_hypotheses(evidence_memory)

        # The final report prompt is deliberately strict: it should explain what
        # was observed, what is suspicious, and what is actually supported.
        prompt = (
            "Generate a concise SOC investigation report using the structured "
            "evidence memory collected during the investigation as the primary "
            "source of evidence. Use tool_outputs only as fallback context if "
            "a piece of evidence is missing from evidence_memory.\n\n"
            f"Evidence memory: {evidence_memory}\n\n"
            f"Tool outputs fallback context: {state.get('tool_outputs', {})}\n\n"
            "Enforce strict SOC analyst reasoning throughout the report: "
            "distinguish observed facts, suspicious behaviour, and confirmed "
            "malicious activity. Never describe an attack, compromise, "
            "privilege escalation, command-and-control, persistence, credential "
            "access, or lateral movement unless the collected evidence directly "
            "supports that conclusion. Suspicious activity may be described as "
            "consistent with attacker tradecraft, but this must not be "
            "presented as proof of compromise. Tie every conclusion explicitly "
            "to evidence already collected. Benign background activity should "
            "only influence the assessment when it directly explains the "
            "suspicious process chain; otherwise treat it as unrelated. Give "
            "greater weight to combinations such as encoded or hidden "
            "PowerShell, SYSTEM execution, discovery commands, unusual "
            "parent-child processes, and direct network connections. Confidence "
            "should separately reflect confidence that the observed activity "
            "occurred and confidence that it was malicious. Prefer precise SOC "
            "language such as confirmed, supported, suspicious, inconclusive, "
            "and unsupported. Avoid speculative phrases such as possible "
            "compromise or likely attack unless immediately justified by "
            "specific evidence.\n\n"
            "When multiple ATT&CK techniques are plausible, determine the "
            "primary technique by considering the complete event sequence, not "
            "individual indicators in isolation. Distinguish execution, "
            "persistence, privilege escalation, and lateral movement by "
            "identifying the most likely attacker objective and the supporting "
            "process, network, authentication, service, and host evidence. Do "
            "not classify activity solely because a specific event type "
            "occurred; explain why the surrounding evidence supports the "
            "chosen behaviour over other plausible techniques. When evaluating "
            "Windows service activity, distinguish persistence from lateral "
            "movement using surrounding evidence. Service installation can "
            "indicate remote service creation when it occurs on another host "
            "or is associated with remote administration, remote execution, "
            "authentication, or cross-host activity. Do not assume persistence "
            "solely because a service was installed; determine the primary "
            "attacker objective from the complete attack chain.\n\n"
            "When evaluating registry evidence, interpret security-relevant "
            "paths according to what the affected setting, permission, "
            "capability, policy, or service configuration represents. If "
            "correlated registry events show a specific capability or security "
            "setting being enabled, used, or modified by a process, treat that "
            "behaviour as a potential primary investigation finding rather "
            "than reducing it to benign system activity. Tie conclusions to "
            "the affected registry path, value, process image, user context, "
            "host, timestamp, and related PowerShell, command-line, process, "
            "or network evidence. Do not assume malicious intent from a "
            "registry write alone; state whether intent is supported, "
            "suspicious, or inconclusive based on the collected evidence. "
            "The Attack Technique(s), MITRE ATT&CK Mapping, Supporting "
            "Evidence, and Additional Findings sections may include primary "
            "registry-based findings even when they do not fit one of the "
            "predefined hypotheses.\n\n"
            "Return exactly these seven Markdown sections in this order and do "
            "not add any extra sections:\n"
            "1. Attack Summary\n"
            "2. Attack Technique(s)\n"
            "3. MITRE ATT&CK Mapping\n"
            "4. Supporting Evidence\n"
            "5. Investigation Timeline\n"
            "6. Additional Findings\n"
            "7. Confidence"
        )
        response = get_llm().invoke(prompt)

        return {
            **state,
            "evidence_memory": evidence_memory,
            "final_report": str(response.content).strip(),
        }
