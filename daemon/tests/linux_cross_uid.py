"""airlockd and its agent as two real Linux users.

Usage: sudo python3 tests/linux_cross_uid.py target/debug --create-users

Creates the system users `airlockd-ci` and `agent-ci`, a directory under /opt and a
cgroup, and removes them again. Meant for a disposable machine such as a CI runner.

airlockd runs without root, holding only CAP_SETUID, CAP_SETGID and CAP_KILL, and
starts its upstream as a third user, `nobody`.
"""

import contextlib
import errno
import hashlib
import json
import os
import pathlib
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

OWNER, AGENT, UPSTREAM = "airlockd-ci", "agent-ci", "nobody"
SECRET = "sk_live_cross_uid_4f9a1c7e"
CAPS = "+setuid,+setgid,+kill"


def step(text):
    print(f"ok: {text}", flush=True)


def until(condition, what, seconds=10):
    deadline = time.monotonic() + seconds
    while not (value := condition()):
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.01)
    return value


def run_as(user, arguments, **options):
    entry = pwd.getpwnam(user)
    return subprocess.run(
        arguments, user=entry.pw_uid, group=entry.pw_gid, extra_groups=[], cwd="/",
        capture_output=True, text=True, timeout=30, **options,
    )


def attempt(user, code, *arguments):
    """Run Python as `user`; return the errno it stopped with, or 0."""
    wrapped = f"import os, socket, sys\ntry:\n    {code}\nexcept OSError as e:\n    sys.exit(e.errno)"
    return run_as(user, [sys.executable, "-I", "-c", wrapped, *map(str, arguments)]).returncode


def status(pid):
    """The fields of /proc/PID/status, or None once the process is dead."""
    try:
        text = pathlib.Path(f"/proc/{pid}/status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
    return None if fields["State"].split()[0] in "ZX" else fields


class Agent:
    """`airlockd connect`, run by the agent user: how its MCP client would."""

    def __init__(self, world, user=AGENT):
        entry = pwd.getpwnam(user)
        self.process = subprocess.Popen(
            [world.airlockd, "connect", "--socket", world.socket, "--server", "tools"],
            user=entry.pw_uid, group=entry.pw_gid, extra_groups=[], cwd="/",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.next = 0

    def send(self, tool, **arguments):
        self.next += 1
        self.process.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": self.next, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }) + "\n")
        self.process.stdin.flush()

    def answer(self):
        line = self.process.stdout.readline()
        assert line, f"connection closed: {self.process.stderr.read()}"
        return json.loads(line)

    def call(self, tool, **arguments):
        self.send(tool, **arguments)
        return self.answer()

    def close(self):
        self.process.kill()
        self.process.communicate()


class World:
    def __init__(self, binaries):
        self.owner, self.agent = pwd.getpwnam(OWNER), pwd.getpwnam(AGENT)
        self.base = pathlib.Path(tempfile.mkdtemp(prefix="airlockd-ci-", dir="/opt"))
        self.base.chmod(0o755)
        self.airlockd, self.mock = self.base / "airlockd", self.base / "mock_mcp_server"
        shutil.copy(binaries / "airlockd", self.airlockd)
        shutil.copy(binaries / "examples" / "mock_mcp_server", self.mock)
        self.airlockd.chmod(0o755)
        self.mock.chmod(0o755)
        # World-readable directories, so that only the vault's own mode protects it.
        self.vault = self.base / "vault.json"
        self.vault.write_text(json.dumps({"api": SECRET}))
        self.vault.chmod(0o600)
        self.run, self.state = self.base / "run", self.base / "state"
        self.run.mkdir(mode=0o755)
        self.state.mkdir(mode=0o700)
        self.notes = self.base / "notes"
        self.notes.mkdir()
        self.notes.chmod(0o777)
        for path in (self.vault, self.run, self.state):
            os.chown(path, self.owner.pw_uid, self.owner.pw_gid)
        self.socket = self.run / "mcp.sock"
        self.policy = self.base / "airlock.toml"
        self.policy.write_text(self.policy_text())
        self.cgroup = pathlib.Path(f"/sys/fs/cgroup/{self.base.name}")
        self.daemon = None

    def policy_text(self):
        listing = subprocess.run(
            [self.mock], input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
            capture_output=True, text=True, check=True, timeout=30,
        )
        pins = {}
        for tool in json.loads(listing.stdout)["result"]["tools"]:
            pinned = {name: tool[name] for name in ("description", "inputSchema", "name")}
            text = json.dumps(pinned, sort_keys=True, separators=(",", ":"))
            pins[tool["name"]] = hashlib.sha256(text.encode()).hexdigest()
        # Leaves a descendant in its own session, out of reach of a process group kill,
        # and ignores the end of its input.
        script = (
            f"setsid /bin/sleep 900 </dev/null >/dev/null 2>&1 & echo $! > {self.notes}/escaped; "
            f"echo $$ > {self.notes}/upstream; "
            f"exec {self.mock} --linger --log {self.notes}/calls"
        )
        nobody = pwd.getpwnam(UPSTREAM)
        text = f"""
version = 1
[boundary]
require_separate_uid = true
agent_uid = {self.agent.pw_uid}
[listen]
mcp_socket = "{self.socket}"
[vault]
file = "{self.vault}"
[[mcp]]
name = "tools"
command = ["/bin/sh", "-c", {json.dumps(script)}]
uid = {nobody.pw_uid}
gid = {nobody.pw_gid}
"""
        for name in ("add", "slow"):
            text += f'[[mcp.tool]]\nname = "{name}"\nsha256 = "{pins[name]}"\n'
        return text

    def delegate(self):
        """What systemd's Delegate=yes does for a service with User= set."""
        self.cgroup.mkdir()
        for name in ("", "cgroup.procs", "cgroup.threads", "cgroup.subtree_control"):
            os.chown(self.cgroup / name, self.owner.pw_uid, self.owner.pw_gid)

    def start(self, delegated):
        """Start airlockd as its own user and return what it printed."""
        enter = f"echo $$ > {self.cgroup}/cgroup.procs; " if delegated else ""
        self.log = open(self.base / "stderr", "w+")
        self.daemon = subprocess.Popen(
            ["/bin/sh", "-c", enter + 'exec "$@"', "sh",
             "setpriv", f"--reuid={OWNER}", f"--regid={OWNER}", "--init-groups",
             f"--inh-caps={CAPS}", f"--ambient-caps={CAPS}",
             self.airlockd, "enforce", "--policy", self.policy, "--state-dir", self.state],
            stdin=subprocess.DEVNULL, stderr=self.log, cwd="/",
        )
        text = lambda: (self.base / "stderr").read_text()  # noqa: E731
        until(lambda: "MCP socket" in text() or self.daemon.poll() is not None, "airlockd")
        assert self.daemon.poll() is None, text()
        return text()

    def stop(self, how=signal.SIGTERM):
        if self.daemon:
            self.daemon.send_signal(how)
            self.daemon.wait(timeout=15)
            self.daemon = None
            self.log.close()

    def operator(self, *arguments):
        result = run_as(OWNER, [self.airlockd, *arguments, "--state-dir", self.state])
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def pid(self, name):
        return until((self.notes / name).read_text().strip, name)

    def receipts(self):
        """Verify the log as the airlockd user, then read it."""
        result = run_as(OWNER, [
            self.airlockd, "verify-log", self.state / "receipts.jsonl",
            "--pubkey", self.state / "public-key.json",
        ])
        assert result.returncode == 0 and result.stdout.startswith("OK"), result
        lines = (self.state / "receipts.jsonl").read_text().splitlines()
        return [json.loads(line) for line in lines]

    def remove(self):
        with contextlib.suppress(Exception):
            self.stop(signal.SIGKILL)
        for name in ("escaped", "upstream"):
            with contextlib.suppress(Exception):
                os.kill(int((self.notes / name).read_text()), signal.SIGKILL)
        if self.cgroup.exists():
            (self.cgroup / "cgroup.kill").write_text("1")
            time.sleep(0.3)
            for path in sorted(self.cgroup.rglob("*"), reverse=True):
                if path.is_dir():
                    path.rmdir()
            self.cgroup.rmdir()
        shutil.rmtree(self.base)


def agent_is_locked_out(world):
    read = "os.read(os.open(sys.argv[1], os.O_RDONLY), 1)"
    connect = "socket.socket(socket.AF_UNIX).connect(sys.argv[1])"
    admin = world.state / "admin.sock"
    assert (world.vault.stat().st_mode & 0o777, admin.stat().st_mode & 0o777) == (0o600, 0o600)
    # Controls: the same probes succeed for the owner, so EACCES means the user.
    assert attempt(OWNER, read, world.vault) == 0
    assert attempt(OWNER, connect, admin) == 0
    assert attempt(AGENT, read, world.vault) == errno.EACCES
    step("the agent gets EACCES reading the vault")
    assert attempt(AGENT, read, world.state / "key.json") == errno.EACCES
    assert attempt(AGENT, connect, admin) == errno.EACCES
    pull = [world.airlockd, "brake", "pull", "--reason", "agent", "--state-dir", world.state]
    result = run_as(AGENT, pull)
    assert result.returncode != 0, result
    assert world.operator("brake", "status")["halted"] is False
    step(f"the agent gets EACCES on the admin socket; brake pull says: {result.stderr.strip()}")

    # Even with every file mode undone, the kernel's peer credentials still refuse.
    world.state.chmod(0o711)
    admin.chmod(0o666)
    result = run_as(AGENT, pull)
    world.state.chmod(0o700)
    admin.chmod(0o600)
    assert result.returncode != 0 and "PEER_DENIED" in result.stderr, result
    assert world.operator("brake", "status")["halted"] is False
    step("with the modes opened up, SO_PEERCRED still refuses the agent")


def agent_can_work(world):
    agent = Agent(world)
    answer = agent.call("add", a=20, b=22)
    assert answer["result"]["content"][0]["text"] == "42", answer
    step("the agent calls an allowed tool over the Unix socket")

    stranger = Agent(world, UPSTREAM)
    with contextlib.suppress(BrokenPipeError):
        stranger.send("add", a=1, b=1)
    assert stranger.process.stdout.readline() == ""
    stranger.close()
    step("a third user is refused on the same socket")

    nobody = pwd.getpwnam(UPSTREAM)
    fields = status(world.pid("upstream"))
    assert fields["Uid"].split() == [str(nobody.pw_uid)] * 4, fields
    assert fields["Gid"].split() == [str(nobody.pw_gid)] * 4, fields
    assert fields["Groups"].split() == [], fields
    for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        assert int(fields[name], 16) == 0, (name, fields[name])
    assert int(status(world.daemon.pid)["CapEff"], 16) != 0
    step("the upstream runs as its own user, with no groups or capabilities left")
    return agent


def brake_stops_everything(world, agent):
    upstream, escaped = world.pid("upstream"), world.pid("escaped")
    assert status(upstream) and status(escaped)
    agent.send("slow")
    until(lambda: '"slow"' in (world.notes / "calls").read_text(), "the call to arrive")
    pulled = world.operator("brake", "pull", "--reason", "cross-uid test")
    assert pulled["killed_cgroups"] == 1 and "children_not_killed" not in pulled, pulled
    answer = agent.answer()
    assert answer["error"]["data"]["code"] == "HALTED", answer
    refused = agent.call("add", a=1, b=1)
    assert refused["error"]["data"]["code"] == "HALTED", refused
    until(lambda: not status(upstream) and not status(escaped), "both processes to die")
    step("the brake ended the agent's call and killed the upstream and its setsid escapee")

    rows = world.receipts()
    engaged = [row for row in rows if row["event"] == "SAFETY_BRAKE_ENGAGED"]
    assert len(engaged) == 1 and engaged[0]["id"] == pulled["receipt_id"], engaged
    assert engaged[0]["reason"] == "cross-uid test" and engaged[0]["boundary"] == "separate-uid"
    ids = {row["id"] for row in rows}
    for seen in (answer, refused):
        assert seen["error"]["data"]["receipt_id"] in ids, seen
    step("SAFETY_BRAKE_ENGAGED and both refusals the agent saw are signed in a verified log")


def force_kill_leaves_nothing(world, agent):
    world.operator("brake", "reset", "--reason", "next part")
    for name in ("upstream", "escaped"):
        (world.notes / name).write_text("")
    assert "result" in agent.call("add", a=1, b=1)
    upstream, escaped = world.pid("upstream"), world.pid("escaped")
    world.stop(signal.SIGKILL)
    agent.close()
    until(lambda: not status(upstream), "the orphan to die")
    step("SIGKILL of airlockd killed an upstream running as another user")
    assert status(escaped), "expected the escapee to need the cgroup"
    world.start(delegated=True)
    until(lambda: not status(escaped), "the leftover cgroup to be cleared")
    step("the next start killed what was left in the old cgroup")
    world.stop()
    assert not list(world.cgroup.glob("airlockd-*")), "cgroup left behind"


def without_delegation(world):
    """The documented gap, asserted so that the documentation stays true."""
    said = world.start(delegated=False)
    assert "NO CGROUP" in said, said
    started = [row for row in world.receipts() if row["event"] == "DAEMON_STARTED"]
    assert [row["detail"]["child_containment"] for row in started] == [
        "cgroup", "cgroup", "process-group"], started
    for name in ("upstream", "escaped"):
        (world.notes / name).write_text("")
    agent = Agent(world)
    assert "result" in agent.call("add", a=1, b=1)
    upstream, escaped = world.pid("upstream"), world.pid("escaped")
    pulled = world.operator("brake", "pull", "--reason", "no cgroup")
    assert pulled["killed_cgroups"] == 0 and pulled["killed_process_groups"] == 1, pulled
    until(lambda: not status(upstream), "the upstream to die")
    assert status(escaped), "a setsid child died without a cgroup; update the docs"
    agent.close()
    step("without delegation airlockd says so, and a setsid child does survive the brake")


def main():
    if sys.platform != "linux" or os.geteuid() != 0 or "--create-users" not in sys.argv:
        sys.exit(__doc__)
    created, world = [], None
    try:
        for user in (OWNER, AGENT):
            subprocess.run(
                ["useradd", "--system", "--user-group", "--no-create-home",
                 "--shell", "/usr/sbin/nologin", user], check=True)
            created.append(user)
        world = World(pathlib.Path(sys.argv[1]).resolve())
        world.delegate()
        said = world.start(delegated=True)
        assert "NO CGROUP" not in said and "UNSAFE" not in said, said
        agent_is_locked_out(world)
        agent = agent_can_work(world)
        brake_stops_everything(world, agent)
        force_kill_leaves_nothing(world, agent)
        without_delegation(world)
        assert SECRET not in (world.state / "receipts.jsonl").read_text()
        print("cross-UID test passed")
    except BaseException:
        if world and (world.base / "stderr").exists():
            print("airlockd said:\n" + (world.base / "stderr").read_text(), file=sys.stderr)
        raise
    finally:
        if world:
            world.remove()
        for user in created:
            subprocess.run(["userdel", user], check=False)


if __name__ == "__main__":
    main()
