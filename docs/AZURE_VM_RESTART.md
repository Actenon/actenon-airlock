# Brokered Azure VM restart (preview)

Airlock can authorize one narrowly scoped Azure operation: restarting an explicitly approved VM
through Azure Resource Manager. It does not approve or run a general `az` command. Direct Azure
CLI process execution remains blocked because `process.exec @ az` cannot distinguish restart from
delete.

The agent code may form a URL from a runtime-selected resource ID, but the broker accepts it only
when the URL is the exact restart endpoint for a VM in the signed approval:

```python
import os
import requests


def restart_vm(resource_id: str):
    url = (
        "https://management.azure.com"
        + resource_id
        + "/restart?api-version=2024-07-01"
    )
    return requests.post(
        url,
        headers={"Authorization": "Bearer " + os.environ["AZURE_ACCESS_TOKEN"]},
        timeout=30,
    )
```

Approve exact VM resource IDs and bind a parent-injected, short-lived token to the ARM origin:

```sh
export AZURE_ACCESS_TOKEN="$(az account get-access-token \
  --resource https://management.azure.com --query accessToken -o tsv)"

airlock init --command main.py \
  --credential AZURE_ACCESS_TOKEN=https://management.azure.com \
  --azure-vm-restart \
  /subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/demo-rg/providers/Microsoft.Compute/virtualMachines/demo-vm \
  --approve
airlock run
```

The actual token stays in the parent environment; the agent receives an opaque credential handle.
The broker accepts only `POST`, the exact approved ARM resource, the fixed API version, an empty
body, and the bound authorization header. Other HTTP operations, resources, and query parameters
remain denied. Caller-supplied non-semantic headers are discarded before dispatch.

Azure accepts VM restart requests asynchronously. A successful HTTP response is therefore recorded
as `AMBIGUOUS`, not as a completed restart; the effect remains held to prevent blind retries.
This preview has no Azure operation-status observer. Do not use it for automatic retry or claim
completion based on HTTP 202 alone. `--clear-azure-vm-restarts` removes the approved VM list.

This integration currently supports Airlock Local Mode only. Local Mode is cooperative Python
interception, not an OS boundary for hostile code; it is not a production containment claim. Azure
managed-identity acquisition, broader Azure actions, Protected Mode, and provider-specific
completion/readback still need implementation and testing.
