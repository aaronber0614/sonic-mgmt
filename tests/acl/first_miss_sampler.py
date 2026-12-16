import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import zlib


MAX_SECONDS = 5400
MAX_BYTES = 16 * 1024 * 1024
INTERVAL = 10
FAST_COMMANDS = [
    ["ip", "-j", "link", "show"],
    ["vtysh", "-c", "show bgp summary json"],
    ["docker", "exec", "syncd", "vppctl", "show", "errors"],
    ["docker", "exec", "syncd", "vppctl", "show", "lacp"],
    ["docker", "exec", "syncd", "vppctl", "show", "bond"],
]


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def collect(commands, timeout=3):
    results = []
    for argv in commands:
        result = {"argv": argv, "started_at": utcnow()}
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
            result.update(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        except subprocess.TimeoutExpired as exc:
            result.update(error="command_timeout", timeout=exc.timeout)
        except OSError as exc:
            result.update(error=type(exc).__name__, detail=str(exc))
        result["ended_at"] = utcnow()
        results.append(result)
    return results


def snapshot(destination):
    destination = str(ipaddress.IPv4Address(destination))
    prefix = str(ipaddress.ip_network(destination + "/25", strict=False))
    commands = [
        ["ip", "-j", "-s", "link", "show"],
        ["ip", "-j", "route", "get", destination],
        ["vtysh", "-c", "show bgp summary json"],
        ["vtysh", "-c", "show ip route {} json".format(destination)],
        ["show", "interfaces", "portchannel"],
        ["show", "acl", "table"],
        ["show", "acl", "rule"],
        ["aclshow", "-a"],
    ]
    for suffix in (
        ["show", "acl-plugin", "acl"],
        ["show", "acl-plugin", "interface"],
        ["show", "errors"],
        ["show", "interface"],
        ["show", "lacp", "details"],
        ["show", "bond", "details"],
        ["show", "ip", "fib", prefix],
        ["show", "ip", "fib", "0.0.0.0/0"],
    ):
        commands.append(["docker", "exec", "syncd", "vppctl"] + suffix)
    return {"started_at": utcnow(), "commands": collect(commands, timeout=4), "ended_at": utcnow()}


def sample(directory):
    deadline = time.monotonic() + MAX_SECONDS
    with (directory / "samples.jsonl").open("w") as stream:
        while not (directory / "stop").exists() and time.monotonic() < deadline:
            started = time.monotonic()
            record = {"started_at": utcnow(), "commands": collect(FAST_COMMANDS), "ended_at": utcnow()}
            stream.write(json.dumps(record) + "\n")
            stream.flush()
            (directory / "ready").touch()
            if stream.tell() >= MAX_BYTES:
                raise RuntimeError("ACL diagnostic sampler reached its byte limit")
            while time.monotonic() < min(started + INTERVAL, deadline):
                if (directory / "stop").exists():
                    break
                time.sleep(0.1)
    if not (directory / "stop").exists():
        raise RuntimeError("ACL diagnostic sampler reached its time limit")


def start(directory):
    with (directory / "launcher.log").open("w") as log:
        child = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "sample", str(directory)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
    (directory / "pid").write_text(str(child.pid))
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError("ACL diagnostic sampler exited during startup: {}".format(child.returncode))
        if (directory / "ready").exists():
            first = json.loads((directory / "samples.jsonl").read_text().splitlines()[0])
            if any(command.get("rc") != 0 for command in first["commands"]):
                stop(directory)
                raise RuntimeError("ACL diagnostic sampler baseline commands failed: {}".format(first))
            return {"pid": child.pid, "ready_at": utcnow(), "first_sample": first}
        time.sleep(0.1)
    stop(directory)
    raise RuntimeError("ACL diagnostic sampler did not become ready")


def owned_process(pid, directory):
    try:
        args = Path("/proc/{}/cmdline".format(pid)).read_bytes().split(b"\0")
    except FileNotFoundError:
        return False
    if not any(args):
        return False
    expected = [
        str(Path(__file__).resolve()).encode(),
        b"sample",
        str(directory).encode(),
    ]
    if args[1:4] != expected:
        raise RuntimeError("Refusing to stop a PID not owned by this ACL diagnostic")
    return True


def stop(directory):
    (directory / "stop").touch()
    pid_file = directory / "pid"
    if not pid_file.exists():
        return {"stopped_at": utcnow(), "started": False}
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if not owned_process(pid, directory):
            return {"pid": pid, "stopped_at": utcnow(), "forced": False}
        time.sleep(0.1)
    if owned_process(pid, directory):
        os.killpg(pid, signal.SIGKILL)
    deadline = time.monotonic() + 3
    while owned_process(pid, directory) and time.monotonic() < deadline:
        time.sleep(0.1)
    if owned_process(pid, directory):
        raise RuntimeError("ACL diagnostic sampler did not terminate")
    raise RuntimeError("ACL diagnostic sampler required forced termination")


def report(directory):
    path = directory / "samples.jsonl"
    if not path.exists():
        launcher = directory / "launcher.log"
        return {"error": "sampler_produced_no_samples",
                "launcher": launcher.read_text() if launcher.exists() else "sampler_was_not_started"}
    if path.stat().st_size > MAX_BYTES + 1024 * 1024:
        raise RuntimeError("Refusing to export an oversized ACL diagnostic")
    data = path.read_bytes()
    records = [json.loads(line) for line in data.splitlines()]
    errors = [
        {"sample": index, "command": command}
        for index, record in enumerate(records)
        for command in record["commands"]
        if command.get("rc") != 0
    ]
    return {
        "records": len(records), "raw_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "samples_zlib_base64": base64.b64encode(zlib.compress(data)).decode(),
        "first": records[:1], "last": records[-6:], "command_errors": errors,
        "launcher": (directory / "launcher.log").read_text(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("start", "sample", "stop", "report", "snapshot"))
    parser.add_argument("argument")
    args = parser.parse_args()
    if args.operation == "snapshot":
        result = snapshot(args.argument)
    else:
        directory = Path(args.argument).resolve()
        if directory.parent != Path("/tmp") or not directory.name.startswith("acl-first-miss-"):
            raise ValueError("ACL diagnostic directory must be its own /tmp/acl-first-miss-* directory")
        result = {"start": start, "sample": sample, "stop": stop, "report": report}[args.operation](directory)
    if result is not None:
        print(json.dumps(result))


if __name__ == "__main__":
    main()
