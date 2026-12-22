"""Verify airlockd receipts with the Python package's own verifier.

Usage: python tests/cross_verify.py target/debug
Needs actenon-airlock installed. Exits non-zero on any disagreement.
"""

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

from actenon_airlock.state import State


def python_view(root: pathlib.Path, source: pathlib.Path) -> dict:
    """Copy an airlockd log into the layout the Python package reads."""
    shutil.rmtree(root, ignore_errors=True)
    local = root / ".airlock" / "local"
    local.mkdir(parents=True, mode=0o700)
    shutil.copy(source / "public-key.json", root / ".airlock" / "public-key.json")
    for name in ("receipts.jsonl", "key.json"):
        shutil.copy(source / name, local / name)
    return State(root).verify_receipts()


def main() -> None:
    binaries = pathlib.Path(sys.argv[1]).resolve()
    airlockd = str(binaries / "airlockd")
    with tempfile.TemporaryDirectory() as temporary:
        temporary = pathlib.Path(temporary)
        state = temporary / "state"
        call = {"name": "safe_read", "arguments": {"id": "h\u00e9llo \u65e5\u672c \u2028 \U0001f600"}}
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call},
        ]
        text = "".join(json.dumps(message, ensure_ascii=False) + "\n" for message in messages)
        subprocess.run(
            [airlockd, "shadow", "mcp-stdio", "--state-dir", str(state), "--",
             str(binaries / "examples" / "mock_mcp_server")],
            input=text.encode(), check=True, capture_output=True,
        )
        for action in ("pull", "reset"):
            subprocess.run(
                [airlockd, "brake", action, "--reason", "caf\u00e9", "--state-dir", str(state)],
                check=True, capture_output=True,
            )
        runs = [state, *(state / "shadow").iterdir()]
        assert len(runs) == 2, runs
        for run in runs:
            expected = len((run / "receipts.jsonl").read_bytes().splitlines())
            result = python_view(temporary / "view", run)
            assert result["ok"] and result["verified"] == expected > 1, result
            print(f"python verified {expected} receipts from {run.name}")

        # And the Python verifier refuses what airlockd refuses.
        log = temporary / "view" / ".airlock" / "local" / "receipts.jsonl"
        lines = log.read_bytes().splitlines(keepends=True)
        log.write_bytes(b"".join([lines[0], *lines[2:]]))
        result = State(temporary / "view").verify_receipts()
        assert not result["ok"], result
        print("python refused a log with a receipt removed")


if __name__ == "__main__":
    main()
