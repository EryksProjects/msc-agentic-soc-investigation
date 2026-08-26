"""Small investigation tools for querying loaded Windows event datasets.

These helpers return structured Python data so they can be reused by scripts,
notebooks, tests, or future orchestration layers. They intentionally contain no
AI, API, LangGraph, or OpenAI functionality.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from src.extractors import (
    COMMAND_LINE_FIELDS,
    HOST_FIELDS,
    NETWORK_FIELDS,
    POWERSHELL_EVENT_IDS,
    PROCESS_FIELDS,
    REGISTRY_FIELDS,
    SERVICE_OR_TASK_EVENT_IDS,
    USER_FIELDS,
    _counter_to_summary,
    _event_id,
    _field_values,
    _flatten_event_text,
    _get_value,
    _sample_fingerprint,
    _sorted_limited,
    _stringify,
)


POWERSHELL_FIELDS = (
    "ScriptBlockText",
    "HostApplication",
    "CommandLine",
    "Image",
    "param1",
    "param2",
)
NETWORK_INDICATOR_FIELDS = (
    "SourceIp",
    "SourceIP",
    "SourceAddress",
    "DestinationIp",
    "DestinationIP",
    "DestinationAddress",
    "DestinationPort",
)
NETWORK_SECURITY_EVENT_IDS = {4624, 5140, 5145}
NETWORK_SECURITY_FIELDS = (
    "IpAddress",
    "IpPort",
    "ShareName",
    "RelativeTargetName",
    "AccessMask",
    "AccessList",
    "LogonType",
    "TargetUserName",
    "SubjectUserName",
    "TargetDomainName",
    "WorkstationName",
    "ProcessName",
    "EventTime",
    "UtcTime",
    "@timestamp",
)
NETWORK_SECURITY_INDICATOR_FIELDS = (
    "IpAddress",
    "ShareName",
    "RelativeTargetName",
    "AccessMask",
    "AccessList",
    "LogonType",
)
NETWORK_EVIDENCE_FIELDS = (
    *NETWORK_FIELDS,
    *NETWORK_SECURITY_FIELDS,
)
REMOTE_ADMIN_SHARE_NAMES = (
    "ipc$",
    "admin$",
    "c$",
)
REMOTE_ADMIN_SERVICE_TARGETS = (
    "svcctl",
    "atsvc",
    "samr",
    "lsarpc",
    "winreg",
    "wkssvc",
    "srvsvc",
)
LOCAL_OR_EMPTY_IP_VALUES = (
    "",
    "-",
    "::1",
    "127.0.0.1",
    "0:0:0:0:0:0:0:1",
)
REGISTRY_EVIDENCE_FIELDS = (
    "TargetObject",
    "Details",
    "Image",
    "ProcessName",
    "ProcessId",
    "ProcessGuid",
    "EventType",
    "EventTime",
    "UtcTime",
    "@timestamp",
    "ObjectName",
    "ObjectValueName",
    "NewValue",
    "OldValue",
)
HIGH_VALUE_REGISTRY_PATH_MARKERS = (
    "capabilityaccessmanager",
    "consentstore",
    "\\run",
    "\\runonce",
    "\\winlogon",
    "image file execution options",
    "\\ifeo",
    "\\wmi",
    "\\lsa",
    "\\sam",
    "\\security",
    "\\policies\\",
)
HIGH_VALUE_SERVICE_REGISTRY_VALUE_MARKERS = (
    "\\imagepath",
    "\\objectname",
    "\\start",
    "\\type",
    "\\displayname",
    "\\failureactions",
)
HIGH_VALUE_REGISTRY_DETAIL_MARKERS = (
    "allow",
    "deny",
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "schtasks",
    "encodedcommand",
    "-enc",
    ".exe",
    ".dll",
    ".ps1",
    "http://",
    "https://",
)
REGISTRY_ROUTINE_PATH_MARKERS = (
    "\\search\\",
    "cortana",
    "appsconstraintindex",
    "appindexer",
    "\\w32time\\",
    "\\deliveryoptimization\\",
    "\\v-fu",
    "\\vfuprovider",
)
INVESTIGATION_KEYWORDS = (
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
PROCESS_EVIDENCE_FIELDS = (
    *PROCESS_FIELDS,
    *COMMAND_LINE_FIELDS,
    "GrantedAccess",
    "CallTrace",
)
PROCESS_ACCESS_EVENT_ID = 10
PROCESS_CREATION_EVENT_IDS = {1, 4688}
ENCODED_COMMAND_MARKERS = (
    "encodedcommand",
    "-encodedcommand",
    " -enc ",
    " -e ",
)
SUSPICIOUS_PROCESS_NAMES = (
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wmic.exe",
    "wsmprovhost.exe",
)
HIGH_VALUE_COMMAND_PATTERNS = (
    "mimikatz",
    "sekurlsa",
    "lsass",
    "procdump",
    "comsvcs.dll",
    "minidump",
    "nanodump",
    "pypykatz",
    "rubeus",
    "secretsdump",
    "wevtutil set-log",
    "wevtutil sl",
    "set-log",
    "logfilename",
    "clear-log",
    "clear-eventlog",
    "remove-eventlog",
    "wevtutil cl",
    "sc create",
    "new-service",
    "binpath",
    "schtasks /create",
    "schtasks /change",
    "schtasks /run",
    "at \\\\",
    "psexec",
    "wmic process call create",
    "winrs",
    "invoke-command",
    "enter-pssession",
    "reg add",
    "reg delete",
    "reg.exe add",
    "reg.exe delete",
    "set-itemproperty",
    "new-itemproperty",
)
LOW_VALUE_COMMAND_PATTERNS = (
    "wevtutil get-log",
    "wevtutil gl",
)
SERVICE_TASK_DETAIL_FIELDS = (
    "ServiceName",
    "TaskName",
    "ImagePath",
    "Image",
    "ServiceFileName",
    "ServiceFile",
    "BinaryPathName",
    "PathName",
    "ProcessName",
    "NewProcessName",
    "CommandLine",
    "ProcessCommandLine",
    "ServiceAccount",
    "AccountName",
    "StartType",
    "ServiceStartType",
    "StartName",
    "ServiceType",
    "ServiceDescription",
    "TaskContent",
    "ActionName",
    "Author",
    "EventTime",
    "UtcTime",
    "@timestamp",
    "TimeCreated",
)
SERVICE_INSTALL_OR_CREATE_EVENT_IDS = {4697, 4698, 7045}
SERVICE_CONFIG_EVENT_IDS = {4699, 4700, 4701, 4702, 7040}
SERVICE_START_EVENT_IDS = {7035, 7036}
ROUTINE_SERVICE_STATE_EVENT_IDS = {7036}
AUTHENTICATION_SERVICE_NAME_EVENT_IDS = {4768, 4769, 4770, 4771, 4772, 4773}
SERVICE_INSTALL_OR_CREATE_PATTERNS = (
    "service installed",
    "service was installed",
    "service created",
    "a service was installed",
    "scheduled task was created",
    "task registered",
    "sc create",
    "new-service",
    "create service",
    "schtasks /create",
)
SERVICE_CONFIG_PATTERNS = (
    "service configuration",
    "service config",
    "changed from",
    "start type",
    "imagepath",
    "binpath",
    "failure actions",
    "schtasks /change",
    "task updated",
)
SERVICE_START_PATTERNS = (
    "service started",
    "start service",
    "started successfully",
    "entered the running state",
    "sc start",
    "net start",
    "schtasks /run",
)


def _append_limited_unique(
    results: list[dict[str, Any]],
    record: dict[str, Any],
    seen_fingerprints: set[tuple[tuple[str, str], ...]],
    limit: int,
) -> None:
    """Append a deduplicated record while respecting the caller's limit."""

    if len(results) >= limit:
        return

    fingerprint = _sample_fingerprint(record)
    if fingerprint in seen_fingerprints:
        return

    seen_fingerprints.add(fingerprint)
    results.append(record)


def _event_context(index: int, event: dict[str, Any]) -> dict[str, Any]:
    """Return common fields that make event samples traceable."""

    event_id = _event_id(event)
    hostname = _get_value(event, HOST_FIELDS)
    user = _get_value(event, USER_FIELDS)

    context: dict[str, Any] = {
        "event_index": index,
        "event_id": event_id,
    }

    if hostname:
        context["hostname"] = _stringify(hostname)

    if user:
        context["user"] = _stringify(user)

    return context


def _find_events_with_fields(
    events: list[dict[str, Any]],
    field_names: tuple[str, ...],
    limit: int,
) -> list[dict[str, Any]]:
    """Find events containing any of the requested fields."""

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for index, event in enumerate(events, start=1):
        fields = _field_values(event, field_names)

        if not fields:
            continue

        _append_limited_unique(
            results,
            {**_event_context(index, event), **fields},
            seen_fingerprints,
            limit,
        )

    return results


def _process_event_priority(event: dict[str, Any], fields: dict[str, str]) -> int:
    """Score process events so high-signal security evidence is sampled first."""

    event_id = _event_id(event)
    searchable_text = f" {_flatten_event_text(event)} "
    score = 0

    # Process telemetry can be extremely noisy, so the score pulls process access,
    # LSASS references, and encoded PowerShell above routine Windows activity.
    if event_id == PROCESS_ACCESS_EVENT_ID:
        score += 80

    if event_id in PROCESS_CREATION_EVENT_IDS:
        score += 20

    if fields.get("GrantedAccess"):
        score += 35

    if "lsass.exe" in searchable_text:
        score += 70

    if event_id == PROCESS_ACCESS_EVENT_ID and "lsass.exe" in searchable_text:
        score += 100

    if any(process_name in searchable_text for process_name in SUSPICIOUS_PROCESS_NAMES):
        score += 25

    if "powershell.exe" in searchable_text or "pwsh.exe" in searchable_text:
        score += 25

    if any(marker in searchable_text for marker in ENCODED_COMMAND_MARKERS):
        score += 50

    if (
        ("powershell.exe" in searchable_text or "pwsh.exe" in searchable_text)
        and any(marker in searchable_text for marker in ENCODED_COMMAND_MARKERS)
    ):
        score += 50

    for keyword in INVESTIGATION_KEYWORDS:
        if keyword in searchable_text:
            score += 10

    return score


def _command_line_priority(event: dict[str, Any], fields: dict[str, str]) -> int:
    """Score command lines so attack-relevant commands are sampled first."""

    event_id = _event_id(event)
    command_text = f" {' '.join(fields.values()).lower()} "
    score = 0

    # The aim is not to label every command as malicious, only to make sure
    # commands that often explain attacker intent are not lost behind benign ones.
    if event_id in PROCESS_CREATION_EVENT_IDS:
        score += 20

    if "powershell" in command_text or "pwsh" in command_text:
        score += 25

    if any(marker in command_text for marker in ENCODED_COMMAND_MARKERS):
        score += 60

    if (
        ("powershell" in command_text or "pwsh" in command_text)
        and any(marker in command_text for marker in ENCODED_COMMAND_MARKERS)
    ):
        score += 50

    for pattern in HIGH_VALUE_COMMAND_PATTERNS:
        if pattern in command_text:
            score += 45

    if "wevtutil" in command_text and any(
        pattern in command_text
        for pattern in (
            " set-log ",
            " sl ",
            " cl ",
            " clear-log ",
            " logfilename",
            "/lfn:",
            " /e:",
        )
    ):
        score += 80

    if any(pattern in command_text for pattern in LOW_VALUE_COMMAND_PATTERNS):
        score -= 30

    for keyword in INVESTIGATION_KEYWORDS:
        if keyword in command_text:
            score += 10

    return score


def _service_task_event_priority(event: dict[str, Any], fields: dict[str, str]) -> int:
    """Score service and task events by investigative value."""

    event_id = _event_id(event)
    searchable_text = f" {_flatten_event_text(event)} "
    score = 0

    # Creation and configuration tell us more than simple state changes; they
    # show what was introduced or altered, which is what an investigation needs.
    if event_id in SERVICE_INSTALL_OR_CREATE_EVENT_IDS:
        score += 100

    if event_id in SERVICE_CONFIG_EVENT_IDS:
        score += 80

    if event_id in SERVICE_START_EVENT_IDS:
        score += 45

    if event_id in ROUTINE_SERVICE_STATE_EVENT_IDS:
        score -= 20

    if fields.get("ServiceName") or fields.get("TaskName"):
        score += 35

    if any(
        fields.get(field_name)
        for field_name in (
            "ImagePath",
            "ServiceFileName",
            "BinaryPathName",
            "PathName",
            "CommandLine",
            "ProcessCommandLine",
            "TaskContent",
        )
    ):
        score += 35

    if any(
        fields.get(field_name)
        for field_name in ("ServiceAccount", "StartName", "ServiceStartType", "StartType")
    ):
        score += 20

    for pattern in SERVICE_INSTALL_OR_CREATE_PATTERNS:
        if pattern in searchable_text:
            score += 60

    for pattern in SERVICE_CONFIG_PATTERNS:
        if pattern in searchable_text:
            score += 45

    for pattern in SERVICE_START_PATTERNS:
        if pattern in searchable_text:
            score += 25

    for keyword in INVESTIGATION_KEYWORDS:
        if keyword in searchable_text:
            score += 10

    return score


def _is_remote_ip(value: str | None) -> bool:
    """Return True when an IP-like value appears to be remote/non-empty."""

    if value is None:
        return False

    return value.strip().lower() not in LOCAL_OR_EMPTY_IP_VALUES


def _network_actor(fields: dict[str, str]) -> str:
    """Return the best username field for network security events."""

    return (
        fields.get("TargetUserName")
        or fields.get("SubjectUserName")
        or ""
    ).strip()


def _is_machine_account(value: str) -> bool:
    """Return True for common AD machine-account names."""

    return value.endswith("$")


def _network_event_priority(event: dict[str, Any], fields: dict[str, str]) -> int:
    """Score network evidence, elevating remote administration indicators."""

    event_id = _event_id(event)
    searchable_text = f" {' '.join(fields.values()).lower()} "
    actor = _network_actor(fields)
    score = 0

    # Lateral movement often appears as a sequence of ordinary-looking Windows
    # events, so named-user network logons and admin shares get pulled forward.
    if event_id == 4624:
        score += 70
        if fields.get("LogonType") == "3":
            score += 80
        if _is_remote_ip(fields.get("IpAddress")):
            score += 60
        if actor and not _is_machine_account(actor):
            score += 80
        elif _is_machine_account(actor):
            score -= 30

    if event_id == 5140:
        score += 70
        if _is_remote_ip(fields.get("IpAddress")):
            score += 50
        if actor and not _is_machine_account(actor):
            score += 40
        elif _is_machine_account(actor):
            score -= 20

    if event_id == 5145:
        score += 90
        if _is_remote_ip(fields.get("IpAddress")):
            score += 50
        if actor and not _is_machine_account(actor):
            score += 40
        elif _is_machine_account(actor):
            score -= 20

    if any(share_name in searchable_text for share_name in REMOTE_ADMIN_SHARE_NAMES):
        score += 60

    if any(target in searchable_text for target in REMOTE_ADMIN_SERVICE_TARGETS):
        score += 100

    if fields.get("AccessMask") or fields.get("AccessList"):
        score += 20

    if any(field in fields for field in NETWORK_INDICATOR_FIELDS):
        score += 20

    for keyword in INVESTIGATION_KEYWORDS:
        if keyword in searchable_text:
            score += 10

    return score


def _registry_event_priority(event: dict[str, Any], fields: dict[str, str]) -> int:
    """Score registry events so security-sensitive paths are sampled first."""

    # Registry datasets contain a lot of background churn. These weights keep
    # privacy, policy, startup, service, and security settings visible for review.
    event_id = _event_id(event)
    target_text = " ".join(
        fields.get(field_name, "")
        for field_name in (
            "TargetObject",
            "ObjectName",
            "ObjectValueName",
        )
    ).lower()
    detail_text = " ".join(
        fields.get(field_name, "")
        for field_name in (
            "Details",
            "NewValue",
            "OldValue",
            "Image",
            "ProcessName",
        )
    ).lower()
    combined_text = f" {target_text} {detail_text} "
    score = 0

    if event_id in {12, 13, 14, 4657}:
        score += 20

    for marker in HIGH_VALUE_REGISTRY_PATH_MARKERS:
        if marker in target_text:
            score += 70

    for marker in HIGH_VALUE_REGISTRY_DETAIL_MARKERS:
        if marker in detail_text:
            score += 35

    if "capabilityaccessmanager" in target_text and "consentstore" in target_text:
        score += 90

    if "microphone" in target_text or "webcam" in target_text:
        score += 80

    if "\\services\\" in target_text and any(
        marker in target_text for marker in HIGH_VALUE_SERVICE_REGISTRY_VALUE_MARKERS
    ):
        score += 60

    if any(marker in combined_text for marker in INVESTIGATION_KEYWORDS):
        score += 25

    if any(marker in target_text for marker in REGISTRY_ROUTINE_PATH_MARKERS):
        score -= 40

    return score


def get_event_id_counts(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Give a quick overview of the Windows Event IDs in the dataset.

    This is usually the first tool the agent runs. It counts Event IDs so the
    investigation can quickly see which log sources and behaviours dominate the
    dataset before choosing more detailed tools. The limit keeps that overview
    readable instead of flooding the report with low-value counts.
    """

    event_id_counts: Counter[Any] = Counter()

    for event in events:
        event_id = _event_id(event)

        if event_id is not None:
            event_id_counts[event_id] += 1

    return _counter_to_summary(event_id_counts, limit)


def get_hosts(events: list[dict[str, Any]]) -> list[str]:
    """Identify the unique hosts that appear in the evidence.

    Host context matters because many SOC conclusions depend on where activity
    happened. This tool checks common hostname fields and returns a clean list
    that helps separate local behaviour from cross-host activity such as remote
    administration or lateral movement.
    """

    hosts = {
        _stringify(host)
        for event in events
        if (host := _get_value(event, HOST_FIELDS))
    }
    return _sorted_limited(hosts)


def get_users(events: list[dict[str, Any]]) -> list[str]:
    """Identify the unique users and accounts seen in the evidence.

    User context helps link activity to an account rather than treating events
    as isolated technical records. The tool checks common username fields and
    skips placeholders such as "-" so the agent can fall back to real account
    values when they are available.
    """

    placeholders = {"-"}
    users: set[str] = set()

    for event in events:
        for field_name in USER_FIELDS:
            user = _get_value(event, (field_name,))
            text = _stringify(user)

            if text and text not in placeholders:
                users.add(text)
                break

    return _sorted_limited(users)


def find_process_events(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Find process activity that may explain execution or process access.

    Process evidence is often where an investigation sees how suspicious
    behaviour actually ran. The tool scans image, process, command-line,
    access-mask, and call-trace fields, then ranks high-value indicators such
    as LSASS access, encoded PowerShell, and unusual execution before routine
    process noise.
    """

    # Scan first, limit later. Otherwise an early burst of benign events can
    # hide the one process event that explains the incident.
    candidates: list[tuple[int, int, dict[str, Any]]] = []

    for index, event in enumerate(events, start=1):
        fields = _field_values(event, PROCESS_EVIDENCE_FIELDS)

        if not fields:
            continue

        candidates.append(
            (
                _process_event_priority(event, fields),
                index,
                {**_event_context(index, event), **fields},
            )
        )

    candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for _score, _index, record in candidates:
        _append_limited_unique(results, record, seen_fingerprints, limit)

    return results


def find_command_lines(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Find command lines that help explain operator or system intent.

    Command lines are one of the clearest ways to understand what a process was
    asked to do. This tool scans every command-line field and ranks
    security-relevant actions such as encoded PowerShell, event-log changes,
    service creation, remote execution, credential access, and registry edits
    ahead of routine informational commands.
    """

    # Commands are one of the clearest windows into operator intent, so the
    # whole dataset is ranked before choosing the small evidence sample.
    candidates: list[tuple[int, int, dict[str, Any]]] = []

    for index, event in enumerate(events, start=1):
        fields = _field_values(event, COMMAND_LINE_FIELDS)

        if not fields:
            continue

        candidates.append(
            (
                _command_line_priority(event, fields),
                index,
                {**_event_context(index, event), **fields},
            )
        )

    candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for _score, _index, record in candidates:
        _append_limited_unique(results, record, seen_fingerprints, limit)

    return results


def find_powershell_events(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Find PowerShell activity across classic and script-related logs.

    PowerShell is common in both administration and attacker tradecraft, so the
    tool keeps the evidence grounded in what was actually logged. It looks for
    known PowerShell Event IDs and powershell.exe references, then returns the
    fields most useful for understanding commands, script blocks, and host
    application context.
    """

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for index, event in enumerate(events, start=1):
        event_id = _event_id(event)
        searchable_text = _flatten_event_text(event)

        if event_id not in POWERSHELL_EVENT_IDS and "powershell.exe" not in searchable_text:
            continue

        _append_limited_unique(
            results,
            {
                **_event_context(index, event),
                **_field_values(event, POWERSHELL_FIELDS),
            },
            seen_fingerprints,
            limit,
        )

    return results


def find_network_events(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Find network activity and remote-administration evidence.

    Network evidence helps show whether activity stayed local or involved
    another system. This tool includes both connection telemetry and Windows
    Security records such as network logons and share access, then ranks remote
    administration clues like IPC$, ADMIN$, svcctl, source IPs, users, and
    Logon Type 3 ahead of ordinary connection noise.
    """

    # Include both connection telemetry and Security log records. Windows often
    # records remote administration through logon/share events rather than sockets.
    candidates: list[tuple[int, int, dict[str, Any]]] = []

    for index, event in enumerate(events, start=1):
        event_id = _event_id(event)
        fields = _field_values(event, NETWORK_EVIDENCE_FIELDS)
        has_connection_indicator = any(
            field in fields for field in NETWORK_INDICATOR_FIELDS
        )
        has_security_indicator = event_id in NETWORK_SECURITY_EVENT_IDS and any(
            field in fields for field in NETWORK_SECURITY_INDICATOR_FIELDS
        )

        if not has_connection_indicator and not has_security_indicator:
            continue

        candidates.append(
            (
                _network_event_priority(event, fields),
                index,
                {**_event_context(index, event), **fields},
            )
        )

    candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for _score, _index, record in candidates:
        _append_limited_unique(results, record, seen_fingerprints, limit)

    return results


def find_registry_events(events: list[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Find registry changes that may explain security-relevant behaviour.

    Registry data is noisy, but it can expose persistence, policy changes,
    service configuration, and modified Windows capabilities. This tool scans
    all registry events and ranks sensitive capability, startup, service, LSA,
    SAM, policy, and security paths ahead of routine background entries.
    """

    # Registry evidence is useful only if the affected setting survives sampling,
    # so capability, policy, startup, and service configuration paths are ranked.
    candidates: list[tuple[int, int, dict[str, Any]]] = []

    for index, event in enumerate(events, start=1):
        fields = _field_values(event, REGISTRY_EVIDENCE_FIELDS)

        if not any(field in fields for field in REGISTRY_FIELDS):
            continue

        candidates.append(
            (
                _registry_event_priority(event, fields),
                index,
                {**_event_context(index, event), **fields},
            )
        )

    candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for _score, _index, record in candidates:
        _append_limited_unique(results, record, seen_fingerprints, limit)

    return results


def find_service_task_events(
    events: list[dict[str, Any]],
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Find Windows service and scheduled-task evidence.

    Services and scheduled tasks can represent normal administration,
    persistence, or remote execution depending on the surrounding evidence.
    This tool extracts names, paths, accounts, start types, users, hosts, and
    timestamps where available, then prioritises creation, installation,
    configuration, and start events over routine state changes.
    """

    candidates: list[tuple[int, int, dict[str, Any]]] = []
    relevant_event_ids = (
        SERVICE_OR_TASK_EVENT_IDS
        | SERVICE_INSTALL_OR_CREATE_EVENT_IDS
        | SERVICE_CONFIG_EVENT_IDS
        | SERVICE_START_EVENT_IDS
    )

    for index, event in enumerate(events, start=1):
        event_id = _event_id(event)
        fields = _field_values(event, SERVICE_TASK_DETAIL_FIELDS)
        searchable_text = f" {_flatten_event_text(event)} "
        has_service_or_task_name = any(
            field in fields for field in ("ServiceName", "TaskName")
        )
        has_service_task_context = any(
            pattern in searchable_text
            for pattern in (
                *SERVICE_INSTALL_OR_CREATE_PATTERNS,
                *SERVICE_CONFIG_PATTERNS,
                *SERVICE_START_PATTERNS,
                "scheduled task",
                "service control manager",
            )
        )

        if event_id not in relevant_event_ids and not has_service_or_task_name:
            continue

        if (
            event_id in AUTHENTICATION_SERVICE_NAME_EVENT_IDS
            and not fields.get("TaskName")
            and not has_service_task_context
        ):
            continue

        candidates.append(
            (
                _service_task_event_priority(event, fields),
                index,
                {**_event_context(index, event), **fields},
            )
        )

    candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()

    for _score, _index, record in candidates:
        _append_limited_unique(results, record, seen_fingerprints, limit)

    return results


def search_events_by_keyword(
    events: list[dict[str, Any]],
    keyword: str,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Search for a keyword inside individual event fields.

    This is a focused fallback tool for checking a specific phrase or command
    when the structured tools do not answer a question directly. It only counts
    matches that occur inside a single field value, which avoids creating false
    matches by joining unrelated fields together.
    """

    results: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[tuple[str, str], ...]] = set()
    normalized_keyword = keyword.lower()

    if not normalized_keyword:
        return results

    def value_contains_keyword(value: Any) -> bool:
        if isinstance(value, dict):
            return any(value_contains_keyword(nested) for nested in value.values())

        if isinstance(value, list):
            return any(value_contains_keyword(item) for item in value)

        return value is not None and normalized_keyword in str(value).lower()

    for index, event in enumerate(events, start=1):
        if not value_contains_keyword(event):
            continue

        _append_limited_unique(
            results,
            {
                **_event_context(index, event),
                "keyword": keyword,
            },
            seen_fingerprints,
            limit,
        )

    return results


def run_investigation(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Run a simple fixed-order investigation using the local tools.

    This is a lightweight baseline path rather than the LangGraph agent. It is
    deliberately deterministic: each local tool is called once and its output is
    stored in a dictionary, which makes it useful for tests, debugging, and
    comparing the agent against a predictable investigation flow.
    """

    investigation_results: dict[str, Any] = {}

    investigation_results["event_id_counts"] = get_event_id_counts(events)
    investigation_results["hosts"] = get_hosts(events)
    investigation_results["users"] = get_users(events)
    investigation_results["process_events"] = find_process_events(events)
    investigation_results["command_lines"] = find_command_lines(events)
    investigation_results["powershell_events"] = find_powershell_events(events)
    investigation_results["network_events"] = find_network_events(events)
    investigation_results["registry_events"] = find_registry_events(events)
    investigation_results["service_task_events"] = find_service_task_events(events)
    investigation_results["keyword_searches"] = {
        keyword: search_events_by_keyword(events, keyword)
        for keyword in INVESTIGATION_KEYWORDS
    }

    return investigation_results
