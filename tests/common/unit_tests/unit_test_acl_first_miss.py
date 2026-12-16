import base64
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock
import zlib

import pytest

from tests.acl import first_miss_observer as observer
from tests.acl import first_miss_sampler as sampler
from tests.common.helpers import parallel as parallel_helpers


pytest_plugins = ["pytester"]


def healthy_inputs():
    graph = {
        "minigraph_portchannels": {"PortChannel0001": {"members": ["Ethernet0"]}},
        "minigraph_bgp": [{"addr": "10.0.0.1"}, {"addr": "fc00::1"}],
    }
    physical = {"Ethernet0": {"oper_state": "up"}}
    interfaces = {"PortChannel0001": {"oper_state": "up"}}
    bgp = [{"ansible_facts": {"bgp_neighbors": {
        "10.0.0.1": {"state": "established"}, "fc00::1": {"state": "established"},
    }}}]
    return graph, physical, interfaces, bgp


def test_baseline_requires_expected_members_and_both_bgp_families():
    graph, physical, interfaces, bgp = healthy_inputs()
    assert len(observer.assert_healthy_baseline(graph, physical, interfaces, bgp)["expected_bgp_peers"]) == 2
    with pytest.raises(AssertionError, match="Ethernet0.*MISSING"):
        observer.assert_healthy_baseline(graph, {}, interfaces, bgp)
    bgp[0]["ansible_facts"]["bgp_neighbors"]["fc00::1"]["state"] = "idle"
    with pytest.raises(AssertionError, match="fc00::1.*idle"):
        observer.assert_healthy_baseline(graph, physical, interfaces, bgp)


def test_context_excludes_fixtures_keys_and_packet_payloads():
    entry = SimpleNamespace(frame=SimpleNamespace(
        code=SimpleNamespace(path="/repo/tests/acl/test_stress_acl.py"),
        f_locals={
            "loop": 7, "rule_name": "STRESS_ACL_MANY|RULE_85", "duthost": "PRIVATE", "pkt": "PAYLOAD",
            "rule": {"DST_IP": "192.172.0.85", "PACKET_ACTION": "FORWARD", "CAK": "PRIVATE"},
        },
    ))
    result = observer.failure_context(SimpleNamespace(excinfo=SimpleNamespace(traceback=[entry])))
    assert result == {
        "loop": 7, "rule_name": "STRESS_ACL_MANY|RULE_85",
        "rule": {"DST_IP": "192.172.0.85", "PACKET_ACTION": "FORWARD"},
    }


def test_failure_hook_preserves_report_even_if_collection_fails(monkeypatch):
    log = Mock()
    monkeypatch.setattr(observer, "logger", log)
    probe = Mock(closed=False, failure_captured=False)
    probe.capture.side_effect = AssertionError("collector timeout")
    report = SimpleNamespace(failed=True, when="call", longrepr="ORIGINAL PACKET FAILURE")
    item = SimpleNamespace(
        getparent=lambda _: SimpleNamespace(_acl_first_miss_observer=probe), nodeid="acl/test_stress_acl.py::scale",
    )
    call = SimpleNamespace(excinfo=None)
    hook = observer.pytest_runtest_makereport(item, call)
    next(hook)
    with pytest.raises(StopIteration):
        hook.send(SimpleNamespace(get_result=lambda: report))
    assert report.longrepr == "ORIGINAL PACKET FAILURE"
    assert probe.failure_captured is True
    log.exception.assert_called_once_with("ACL_DIAG_COLLECTION_ERROR: original pytest failure remains unchanged")
    hook = observer.pytest_runtest_makereport(item, call)
    next(hook)
    with pytest.raises(StopIteration):
        hook.send(SimpleNamespace(get_result=lambda: report))
    probe.capture.assert_called_once()


def test_actual_pytest_captures_failure_before_fixture_cleanup(pytester, monkeypatch):
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    pytester.makeconftest("""
import json
from pathlib import Path
import pytest
pytest_plugins = ["tests.acl.first_miss_observer"]

class Probe:
    closed = False
    failure_captured = False
    def capture(self, phase, context):
        Path("captured.json").write_text(json.dumps(context))
        with Path("order.txt").open("a") as stream:
            stream.write("capture\\n")

@pytest.fixture(scope="module", autouse=True)
def acl_first_miss_observer(request):
    request.node._acl_first_miss_observer = Probe()
    yield
    with Path("order.txt").open("a") as stream:
        stream.write("cleanup\\n")
""")
    target = pytester.path / "acl"
    target.mkdir()
    (target / "test_stress_acl.py").write_text(
        'def test_scale_acl_rules():\n'
        '    loop = 7\n'
        '    rule = {"DST_IP": "192.172.0.85", "PACKET_ACTION": "FORWARD"}\n'
        '    raise AssertionError("ORIGINAL MISSING PACKET")\n'
    )
    result = pytester.runpytest_subprocess(
        "-q", str(target / "test_stress_acl.py"), "--confcutdir=" + str(pytester.path),
    )
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(["*AssertionError: ORIGINAL MISSING PACKET*"])
    assert (pytester.path / "order.txt").read_text().splitlines() == ["capture", "cleanup"]
    assert json.loads((pytester.path / "captured.json").read_text())["loop"] == 7


def test_sampler_records_timeouts_and_missing_commands(monkeypatch):
    runner = Mock(side_effect=[subprocess.TimeoutExpired(["vppctl"], 3), FileNotFoundError("missing vtysh")])
    monkeypatch.setattr(sampler.subprocess, "run", runner)
    results = sampler.collect([["vppctl"], ["vtysh"]])
    assert results[0]["error"] == "command_timeout"
    assert results[1]["error"] == "FileNotFoundError"
    assert all(result["started_at"] <= result["ended_at"] for result in results)


def test_peer_snapshot_queries_each_logical_lag_member_once(monkeypatch):
    monkeypatch.setattr(parallel_helpers, "logger", Mock())
    peer = Mock()
    peer.eos_command.return_value = {"stdout": ["peer state"]}
    graph = {"minigraph_neighbors": {
        "Ethernet0": {"name": "ARISTA01T2", "port": "Ethernet1"},
        "Ethernet4": {"name": "ARISTA01T2", "port": "Ethernet2"},
    }}
    probe = observer.Observer(SimpleNamespace(hostname="dut"), graph, {"ARISTA01T2": {"host": peer}})
    results = {}
    observer.snapshot_worker(node=probe.nodes[1], results=results, remote_script="unused", destination="192.172.0.85")
    commands = peer.eos_command.call_args.kwargs["commands"]
    assert [command for command in commands if command.startswith("show lacp")] == [
        "show lacp interface Ethernet1 | json", "show lacp interface Ethernet2 | json",
    ]
    assert results["ARISTA01T2"]["response"] == {"stdout": ["peer state"]}


def test_sampler_rejects_reused_pid(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "read_bytes", lambda _: b"python3\0unrelated.py\0sample\0")
    with pytest.raises(RuntimeError, match="not owned"):
        sampler.owned_process(123, tmp_path)


def test_sampler_readiness_errors_stop_owned_process(monkeypatch, tmp_path):
    child = Mock(pid=123)
    child.poll.return_value = None
    monkeypatch.setattr(sampler.subprocess, "Popen", Mock(return_value=child))
    stop = Mock()
    monkeypatch.setattr(sampler, "stop", stop)
    (tmp_path / "ready").touch()
    (tmp_path / "samples.jsonl").write_text(json.dumps({"commands": [{"rc": 1}]}) + "\n")
    with pytest.raises(RuntimeError, match="baseline commands failed"):
        sampler.start(tmp_path)
    stop.assert_called_once_with(tmp_path)


def test_sampler_export_preserves_records_and_errors(tmp_path):
    data = (json.dumps({"commands": [{"rc": 0}, {"error": "command_timeout"}]}) + "\n").encode()
    (tmp_path / "samples.jsonl").write_bytes(data)
    (tmp_path / "launcher.log").write_text("")
    exported = sampler.report(tmp_path)
    assert zlib.decompress(base64.b64decode(exported["samples_zlib_base64"])) == data
    assert exported["command_errors"] == [{"sample": 0, "command": {"error": "command_timeout"}}]


def test_sampler_lifetime_is_bounded(monkeypatch, tmp_path):
    clock = iter((0, 0, 0, 5401, 5401))
    monkeypatch.setattr(sampler.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(sampler, "collect", lambda _: [{"rc": 0}])
    with pytest.raises(RuntimeError, match="time limit"):
        sampler.sample(tmp_path)
    assert len((tmp_path / "samples.jsonl").read_text().splitlines()) == 1
