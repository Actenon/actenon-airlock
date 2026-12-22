"""Remove each protection in turn and check that its red-team gate notices.

Usage: python3 tests/mutation_check.py [gate_05 ...]   (from the daemon directory)

Works on a temporary copy. Run by hand; it takes several minutes and is not in CI.
A gate that still passes without the code it is named after proves nothing.
"""

import pathlib
import shutil
import subprocess
import sys
import tempfile

FS = "src/sink/fs.rs"
SERVER = "src/mcp/server.rs"
# gate, what is removed, [(file, code, replacement)]
MUTATIONS = [
    ("gate_01", "blocked addresses are accepted",
     [("src/net.rs", "= blocked(*ip) {", "= blocked(*ip).filter(|_| false) {")]),
    ("gate_02", "redirects are passed on",
     [("src/egress.rs", "if parts.status.is_redirection() {", "if false {")]),
    ("gate_03", "Origin is ignored",
     [("src/listen.rs", "if headers.contains_key(ORIGIN) {", "if false {")]),
    ("gate_03", "Host is ignored",
     [("src/listen.rs", "if named != Some(expected) {", "if named.is_none() {")]),
    ("gate_03", "the session token is ignored",
     [("src/listen.rs", "if bool::from(found) {", "if bool::from(found) || true {")]),
    ("gate_04", "files are written by plain path, following links",
     [(FS, "        let (dir, existing) = self.open_target(&parts, Access::Write)?;",
       "        if true { return std::fs::write(self.canonical.join(path), bytes)"
       ".map_err(|e| denied(e.to_string())); }\n"
       "        let (dir, existing) = self.open_target(&parts, Access::Write)?;")]),
    ("gate_04", "control files are allowed, by name and by inode",
     [(FS, "if is_control_name(part) || workflows {",
       "if false && (is_control_name(part) || workflows) {"),
      (FS, "        if self.policy.allow_control_files {\n            return Ok(());",
       "        if true || self.policy.allow_control_files {\n            return Ok(());")]),
    ("gate_05", "a changed tool definition is accepted",
     [(SERVER, "if !matches || same_name.len() > 1 {", "if same_name.len() > 1 {")]),
    ("gate_05", "list_changed is ignored",
     [(SERVER, 'if method != "notifications/tools/list_changed" {', "if !method.is_empty() {")]),
    ("gate_05", "servers that cannot announce changes are trusted",
     [(SERVER, "recheck || !link.announces_changes()", "recheck")]),
    ("gate_06", "duplicate JSON keys are accepted",
     [("src/strict_json.rs", "if map.contains_key(&key) {", "if false {")]),
    ("gate_06", "requests embedded in results are accepted",
     [(SERVER, '        if !ok {\n            crate::fail!(\n                "SERVER_REQUEST_DENIED"',
       '        if false && !ok {\n            crate::fail!(\n                "SERVER_REQUEST_DENIED"')]),
    ("gate_07", "an ID already in flight is accepted again",
     [("src/mcp/upstream.rs",
       "if waiting.values().any(|other| other.caller == forward.caller) {", "if false {")]),
    ("gate_08", "the spending cap is ignored",
     [("src/budget.rs", "total > i128::from(max)", "false && total > i128::from(max)")]),
    ("gate_08", "check and reservation are two transactions",
     [("src/budget.rs", '            tx.execute(\n                "INSERT INTO reservation',
       "            Ok(())\n        })?;\n        std::thread::yield_now();\n"
       '        self.transaction(|tx| {\n            tx.execute(\n                "INSERT INTO reservation')]),
    ("gate_09", "an uncertain outcome is refunded",
     [("src/core.rs", "let _ = settle(Outcome::Uncertain);",
       "let _ = settle(Outcome::NotDispatched);")]),
    ("gate_10", "responses are not scrubbed",
     [("src/core.rs", "let (value, hits) = value.scrub(&self.scrubber);",
       "let (value, hits) = (value, Vec::<Hit>::new());")]),
    ("gate_11", "stacked statements are accepted",
     [("src/sink/sql.rs", "if statements.len() != 1 {", "if false {")]),
    ("gate_11", "SQL write verbs are ignored",
     [("src/sink/sql.rs", 'if verb != "SELECT" && !self.write_verbs.contains(verb) {',
       "if false {")]),
    ("gate_12", "child processes are not killed",
     [("src/brake.rs", "match kill_process_group(group, Signal::KILL) {",
       "match Some((group, Signal::KILL)).map(|_| ()).ok_or(Errno::PERM) {")]),
    ("gate_12", "requests in flight are not aborted",
     [("src/brake.rs", "task.abort();", "let _ = &task;")]),
    ("gate_12", "the halt is not saved",
     [("src/brake.rs", "let persisted = self.persist(true, reason);",
       "let persisted: Result<()> = Ok(());")]),
    ("gate_13", "a child may share the vault's user",
     [("src/policy.rs", "uid.is_none_or(|uid| uid == own || uid == 0)", "uid == Some(0)")]),
]


def main():
    source = pathlib.Path(__file__).resolve().parents[1]
    chosen = [m for m in MUTATIONS if not sys.argv[1:] or m[0] in sys.argv[1:]]
    for gate, what, edits in MUTATIONS:
        for name, code, _ in edits:
            assert code in (source / name).read_text(), f"{gate}: {what}: not found in {name}"
    missed = []
    with tempfile.TemporaryDirectory(prefix="airlockd-mutation-") as temporary:
        copy = pathlib.Path(temporary) / "daemon"
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns("target"))
        build = ["cargo", "test", "--locked", "--test", "redteam_hostile_agent"]
        subprocess.run([*build, "--no-run"], cwd=copy, check=True, capture_output=True)
        for gate, what, edits in chosen:
            for name, code, replacement in edits:
                text = (copy / name).read_text()
                (copy / name).write_text(text.replace(code, replacement))
            result = subprocess.run([*build, gate], cwd=copy, capture_output=True, text=True,
                                    timeout=300)
            output = result.stdout + result.stderr
            assert "could not compile" not in output, f"{gate}: {what}\n{output}"
            caught = "test result: FAILED. 0 passed; 1 failed" in output
            print(f"{'caught' if caught else 'MISSED'}  {gate}  {what}", flush=True)
            if not caught:
                missed.append(what)
            for name, _, _ in edits:
                (copy / name).write_text((source / name).read_text())
    print(f"{len(chosen) - len(missed)} of {len(chosen)} caught")
    sys.exit(bool(missed))


if __name__ == "__main__":
    main()
