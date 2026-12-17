"""Narrow Azure VM restart profiles for brokered, exact-target ARM requests."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from actenon_scan.authority import classify_http

from .common import AirlockError, canonical, digest, power

AZURE_ARM_ORIGIN = "https://management.azure.com"
AZURE_VM_RESTART_API_VERSION = "2024-07-01"
AZURE_IGNORED_HEADERS = frozenset(
    {"authorization", "accept", "accept-encoding", "connection", "content-length", "user-agent"}
)
ARM_VM_ID = re.compile(
    r"/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"/resourceGroups/[A-Za-z0-9_.()-]{1,90}"
    r"/providers/Microsoft\.Compute/virtualMachines/[A-Za-z0-9_.()-]{1,64}",
    re.IGNORECASE,
)


def validate_vm_restart_profiles(values: list[str]) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise AirlockError("Azure VM restart profiles must be a list of ARM resource IDs")
    if any(not ARM_VM_ID.fullmatch(value) for value in values):
        raise AirlockError("Azure VM restart requires an exact virtual-machine ARM resource ID")
    return sorted({value.casefold() for value in values})


def vm_restart_power(resource_id: str) -> dict:
    url = vm_restart_url(resource_id)
    classified = classify_http("POST", url)
    if not classified.resource or classified.state.value != "RESOLVED":
        raise AirlockError("Azure VM restart endpoint could not be resolved")
    return power(classified.action, classified.resource, url)


def apply_vm_restart_profiles(current: dict, values: list[str]) -> dict:
    profiles = validate_vm_restart_profiles(values)
    current["protected_azure_vm_restarts"] = profiles
    if not profiles:
        return current

    promoted = [
        row
        for row in current["blocked"]
        if row["action"] in {"http.post", "http.request"} and row["state"] == "UNRESOLVED"
    ]
    for row in promoted:
        for resource_id in profiles:
            current["entries"].append(
                {
                    **vm_restart_power(resource_id),
                    "evidence": {
                        key: row[key] for key in ("file", "line", "end_line", "col") if key in row
                    },
                    "via": "airlock.azure_vm_restart_profile",
                    "confidence": "exact-resource-policy",
                }
            )
    promoted_sites = {(row["file"], row["line"], row["col"]) for row in promoted}
    current["blocked"] = [
        row
        for row in current["blocked"]
        if (row["file"], row["line"], row["col"]) not in promoted_sites
    ]
    powers = {
        "airlock." + digest(power(entry["action"], entry["resource"], entry["transport"])): power(
            entry["action"], entry["resource"], entry["transport"]
        )
        for entry in current["entries"]
    }
    current["powers"] = sorted(powers.values(), key=canonical)
    return current


def vm_restart_candidate(method: str, url: str, profiles: tuple[str, ...]) -> dict | None:
    if method.upper() != "POST" or not profiles:
        return None
    try:
        parsed = urlsplit(url)
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or parsed.netloc.casefold() != "management.azure.com"
        or parsed.fragment
        or query != [("api-version", AZURE_VM_RESTART_API_VERSION)]
        or not parsed.path.endswith("/restart")
    ):
        return None
    resource_id = parsed.path[: -len("/restart")].casefold()
    if resource_id not in profiles or url != vm_restart_url(resource_id):
        return None
    return vm_restart_power(resource_id)


def vm_restart_url(resource_id: str) -> str:
    if not ARM_VM_ID.fullmatch(resource_id):
        raise AirlockError("Azure VM restart requires an exact virtual-machine ARM resource ID")
    resource_id = resource_id.casefold()
    return f"{AZURE_ARM_ORIGIN}{resource_id}/restart?api-version={AZURE_VM_RESTART_API_VERSION}"
