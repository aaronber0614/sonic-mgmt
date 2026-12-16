import datetime
import ipaddress
import json
import logging
from pathlib import Path

import pytest

from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.parallel import parallel_run, reset_ansible_local_tmp


logger = logging.getLogger(__name__)
TARGET_SUFFIX = "/acl/test_stress_acl.py"
SAFE_LOCALS = ("loop", "loop_times", "rule_name", "ptf_src_port", "ptf_dst_ports", "dut_port", "dst_ip_addr")
SAFE_RULE_FIELDS = ("SRC_IP", "DST_IP", "IP_PROTOCOL", "L4_DST_PORT", "PACKET_ACTION", "PRIORITY")
COLLECTION_ERRORS = (RunAnsibleModuleFail, AssertionError, OSError, ValueError, KeyError, TypeError)


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def failure_context(call):
    context = {}
    if call.excinfo is None:
        return context
    for entry in call.excinfo.traceback:
        if not str(entry.frame.code.path).endswith(TARGET_SUFFIX):
            continue
        values = entry.frame.f_locals
        for key in SAFE_LOCALS:
            value = values.get(key)
            if isinstance(value, (str, int, float, list, tuple)):
                context[key] = value
        if isinstance(values.get("rule"), dict):
            context["rule"] = {key: values["rule"][key] for key in SAFE_RULE_FIELDS if key in values["rule"]}
    return context


def assert_healthy_baseline(minigraph, physical_status, ip_status, bgp_results):
    actual_links = dict(physical_status, **ip_status)
    expected_links = set(minigraph["minigraph_portchannels"])
    for channel in minigraph["minigraph_portchannels"].values():
        expected_links.update(channel["members"])
    assert expected_links, "ACL diagnostic requires an expected LAG baseline"
    bad_links = {name: actual_links.get(name, {}).get("oper_state", "MISSING") for name in expected_links
                 if actual_links.get(name, {}).get("oper_state") != "up"}
    expected_peers = {str(ipaddress.ip_address(entry["addr"])) for entry in minigraph["minigraph_bgp"]}
    actual_peers = {}
    for result in bgp_results:
        actual_peers.update({str(ipaddress.ip_address(addr)): facts
                             for addr, facts in result["ansible_facts"]["bgp_neighbors"].items()})
    assert expected_peers, "ACL diagnostic requires expected BGP peers"
    bad_peers = {peer: actual_peers.get(peer, {}).get("state", "MISSING") for peer in expected_peers
                 if actual_peers.get(peer, {}).get("state") != "established"}
    assert not bad_links and not bad_peers, "Unhealthy ACL baseline: links={}, BGP={}".format(bad_links, bad_peers)
    return {"expected_links": sorted(expected_links), "expected_bgp_peers": sorted(expected_peers)}


@reset_ansible_local_tmp
def snapshot_worker(node, results, remote_script, destination):
    started_at = utcnow()
    host = node["host"]
    if node["role"] == "dut":
        response = host.command(
            argv=["python3", remote_script, "snapshot", destination], module_ignore_errors=True,
        )
    else:
        commands = ["bash date -u +%Y-%m-%dT%H:%M:%S.%NZ", "show ip bgp summary", "show ipv6 bgp summary"]
        commands.extend("show lacp interface {} | json".format(port) for port in node["ports"])
        commands.append("show interfaces status")
        response = host.eos_command(
            commands=commands, module_ignore_errors=True,
        )
    results[node["name"]] = {"started_at": started_at, "response": response, "ended_at": utcnow()}


class Observer:
    def __init__(self, dut, minigraph, nbrhosts):
        self.dut = dut
        self.minigraph = minigraph
        self.directory = None
        self.script = None
        self.start_attempted = False
        self.closed = False
        self.failure_captured = False
        names = {entry["name"] for entry in minigraph["minigraph_neighbors"].values() if "T2" in entry["name"]}
        assert names, "ACL diagnostic requires upstream T2 peer snapshots"
        self.nodes = [{"name": dut.hostname, "host": dut, "role": "dut"}]
        for name in sorted(names):
            ports = sorted({entry["port"] for entry in minigraph["minigraph_neighbors"].values()
                            if entry["name"] == name})
            self.nodes.append({"name": name, "host": nbrhosts[name]["host"], "role": "peer", "ports": ports})

    def run(self, operation):
        response = self.dut.command(
            argv=["python3", self.script, operation, self.directory], module_ignore_errors=True,
        )
        assert response.get("rc") == 0, "ACL diagnostic {} failed: {}".format(operation, response)
        return json.loads(response["stdout"])

    def start(self):
        baseline = assert_healthy_baseline(
            self.minigraph,
            self.dut.show_interface(command="status", include_internal_intfs=True)["ansible_facts"]["int_status"],
            self.dut.show_ip_interface()["ansible_facts"]["ip_interfaces"],
            self.dut.bgp_facts(asic_index="all"),
        )
        logger.info("ACL_DIAG_BASELINE %s", json.dumps({"at": utcnow(), "health": baseline}))
        response = self.dut.tempfile(state="directory", path="/tmp", prefix="acl-first-miss-")
        self.directory = response["path"]
        assert Path(self.directory).parent == Path("/tmp") and Path(self.directory).name.startswith("acl-first-miss-")
        self.script = self.directory + "/sampler.py"
        self.dut.copy(src=str(Path(__file__).with_name("first_miss_sampler.py")), dest=self.script, mode="0600")
        self.start_attempted = True
        logger.info("ACL_DIAG_SAMPLER_STARTED %s", json.dumps(self.run("start")))
        self.capture("baseline", {})

    def capture(self, phase, context):
        destination = context.get("rule", {}).get("DST_IP", "192.172.0.85").split("/")[0]
        destination = str(ipaddress.IPv4Address(destination))
        started_at = utcnow()
        results = parallel_run(
            snapshot_worker, (), {"remote_script": self.script, "destination": destination},
            self.nodes, timeout=95, concurrent_tasks=len(self.nodes),
        )
        missing = sorted({node["name"] for node in self.nodes} - set(results))
        logger.info("ACL_DIAG_SNAPSHOT %s", json.dumps({
            "phase": phase, "started_at": started_at, "ended_at": utcnow(), "context": context,
            "missing_collectors": missing, "hosts": results,
        }))
        assert not missing, "ACL diagnostic snapshot collectors did not all return: {}".format(missing)
        failed = [name for name, result in results.items()
                  if result.get("failed") or result.get("response", {}).get("failed")
                  or result.get("response", {}).get("rc", 0) != 0]
        assert not failed, "ACL diagnostic snapshots failed: {}".format(failed)

    def close(self):
        self.closed = True
        if self.directory is None:
            return
        try:
            if self.start_attempted:
                logger.info("ACL_DIAG_SAMPLER_STOPPED %s", json.dumps(self.run("stop")))
        finally:
            try:
                if self.start_attempted:
                    logger.info("ACL_DIAG_SAMPLES %s", json.dumps(self.run("report")))
            finally:
                self.dut.file(path=self.directory, state="absent")


@pytest.fixture(scope="module", autouse=True)
def acl_first_miss_observer(request):
    if not str(request.node.fspath).endswith(TARGET_SUFFIX):
        yield
        return
    dut = request.getfixturevalue("rand_selected_dut")
    assert dut.facts["asic_type"] == "vpp", "This isolated observer is restricted to VPP"
    tbinfo = request.getfixturevalue("tbinfo")
    assert tbinfo["topo"]["name"] == "t1-lag-vpp", "This observer requires T1-LAG-VPP"
    observer = Observer(dut, dut.get_extended_minigraph_facts(tbinfo), request.getfixturevalue("nbrhosts"))
    request.node._acl_first_miss_observer = observer
    try:
        observer.start()
        yield observer
    finally:
        observer.close()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    observer = getattr(item.getparent(pytest.Module), "_acl_first_miss_observer", None)
    if observer is None or observer.closed or observer.failure_captured:
        return
    if report.failed and report.when in ("setup", "call"):
        observer.failure_captured = True
        try:
            observer.capture("first-failure", {"nodeid": item.nodeid, "when": report.when, **failure_context(call)})
        except COLLECTION_ERRORS:
            logger.exception("ACL_DIAG_COLLECTION_ERROR: original pytest failure remains unchanged")
