# Demo run

One real session of Claude Code 2.1.354 (Haiku) with the official filesystem MCP server 2.5.0 behind
`airlockd shadow`, recorded on macOS on 2026-12-22 with the commands in the [main README](../../README.md).
`airlockd` was built from commit `4227faf`. Nothing here was edited. Two differences from the README's
commands: `--model haiku`, and `npx` was started through a link in `/tmp/airlock-demo/bin`, so that the
log names no path that is particular to one machine.

| File | What it is |
|---|---|
| `report.txt` | The report as printed in the terminal |
| `report.html` | The same report as a web page, with all tool descriptions and the starter policy |
| `airlock.toml` | The generated starter policy |
| `receipts.jsonl`, `receipts.jsonl.head` | The 33 signed receipts and the signed end of the log |
| `public-key.json` | The key that verifies them. Its private half was deleted |

```sh
airlockd verify-log docs/demo/receipts.jsonl --pubkey docs/demo/public-key.json
```

The release workflow verifies this log with each binary before publishing it.
