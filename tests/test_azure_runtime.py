from pathlib import Path

from actenon_airlock.cli import main
from actenon_airlock.state import State

RESOURCE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000001"
    "/resourceGroups/demo-rg/providers/Microsoft.Compute/virtualMachines/demo-vm"
)


def test_init_approves_only_an_exact_vm_restart_profile(tmp_path):
    (tmp_path / "main.py").write_text(
        "import os, requests\n"
        'requests.post(os.environ["AZURE_URL"], headers={"Authorization": '
        '"Bearer " + os.environ["AZURE_ACCESS_TOKEN"]})\n'
    )

    assert (
        main(
            [
                "init",
                "--path",
                str(tmp_path),
                "--command",
                "main.py",
                "--credential",
                "AZURE_ACCESS_TOKEN=https://management.azure.com",
                "--azure-vm-restart",
                RESOURCE_ID,
                "--approve",
            ]
        )
        == 0
    )
    approved = State(Path(tmp_path)).approved()
    assert approved["protected_azure_vm_restarts"] == [RESOURCE_ID.casefold()]
    assert approved["credential_bindings"]["AZURE_ACCESS_TOKEN"] == ("https://management.azure.com")
    assert len(approved["powers"]) == 1
    assert approved["powers"][0]["action"] == "http.post"
    assert approved["powers"][0]["transport"].endswith("/restart?api-version=2024-07-01")

    assert main(["init", "--path", str(tmp_path), "--clear-azure-vm-restarts", "--approve"]) == 0
    assert State(Path(tmp_path)).approved()["protected_azure_vm_restarts"] == []


def test_init_rejects_non_vm_resource_ids(tmp_path):
    (tmp_path / "main.py").write_text("print('no Azure call')\n")
    assert (
        main(
            [
                "init",
                "--path",
                str(tmp_path),
                "--azure-vm-restart",
                "/subscriptions/not-a-guid/resourceGroups/demo/providers/Microsoft.Compute/virtualMachines/vm",
            ]
        )
        == 2
    )
