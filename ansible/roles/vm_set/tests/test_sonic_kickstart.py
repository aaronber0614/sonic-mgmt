import itertools
import json
import logging
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import types
import unittest
from unittest import mock


KICKSTART_MODULE = Path(__file__).resolve().parents[1] / "library" / "sonic_kickstart.py"
PARAMETERS = {
    "telnet_port": "7001",
    "login": "test-admin",
    "passwords": ["synthetic-old-password"],
    "hostname": "test-dut",
    "mgmt_ip": "192.0.2.2/24",
    "mgmt_gw": "192.0.2.1",
    "new_password": "synthetic-new-password",
    "num_asic": "1",
}
CONSOLE_TEXT = b"RAW-CONSOLE-MUST-NOT-LEAK synthetic-old-password synthetic-new-password"
STARTUP_SNAPSHOT = (
    b"Id=swss.service\r\nActiveState=activating\r\nResult=success\r\nExecMainStatus=0\r\n\r\n"
    b"ExecMainStatus=1\r\nResult=exit-code\r\nId=syncd.service\r\nActiveState=failed\r\n\r\n"
    b"Id=database.service\r\nActiveState=active\r\nResult=success\r\nExecMainStatus=0\r\n\r\n"
    b"Id=interfaces-config.service\r\nActiveState=active\r\nResult=success\r\nExecMainStatus=0\r\n"
    b"__SONIC_KICKSTART_SYSTEMCTL_RC__0\r\n"
    b"__SONIC_KICKSTART_CONTAINER__/swss running 0 0 false\r\n"
    b"__SONIC_KICKSTART_CONTAINER__/syncd restarting 1 4 false\r\n"
    b"__SONIC_KICKSTART_CONTAINER__/database running 0 0 false\r\n"
    b"__SONIC_KICKSTART_DOCKER_RC__0\r\n"
)


class FakeTelnet:
    def __init__(self, fail_at=None, eof_at=None, diagnostic_failure=None, snapshot=STARTUP_SNAPSHOT):
        self.fail_at = fail_at
        self.eof_at = eof_at
        self.diagnostic_failure = diagnostic_failure
        self.snapshot = snapshot
        self.writes = []
        self.expects = []

    def write(self, data):
        self.writes.append(data)

    def expect(self, patterns, timeout):
        self.expects.append((patterns, timeout))
        position = len(self.expects)
        if position == self.eof_at:
            raise EOFError
        if position == self.fail_at:
            return -1, None, CONSOLE_TEXT
        if self.fail_at == 5 and position == 6:
            if self.diagnostic_failure == "console_eof":
                raise EOFError
            if self.diagnostic_failure == "console_io_error":
                raise OSError("RAW-CONSOLE-MUST-NOT-LEAK")
            if self.diagnostic_failure == "prompt_timeout":
                return -1, None, CONSOLE_TEXT
        if self.fail_at == 5 and position == 7:
            return (-1 if self.diagnostic_failure == "snapshot_timeout" else 0), None, self.snapshot + CONSOLE_TEXT
        return (1 if position == 3 else 0), None, CONSOLE_TEXT

    def close(self):
        pass


class TestSonicKickstart(unittest.TestCase):
    def run_kickstart(self, fail_at=None, eof_at=None, num_asic="1", **diagnostic_options):
        serial = FakeTelnet(fail_at=fail_at, eof_at=eof_at, **diagnostic_options)
        module = mock.Mock()
        module.params = dict(PARAMETERS, num_asic=num_asic)
        result = {}
        module.exit_json.side_effect = lambda **values: result.update(values)
        module.fail_json.side_effect = AssertionError("Unexpected module failure")
        ansible = types.ModuleType("ansible")
        ansible.__path__ = []
        module_utils = types.ModuleType("ansible.module_utils")
        module_utils.__path__ = []
        basic = types.ModuleType("ansible.module_utils.basic")
        basic.AnsibleModule = mock.Mock(return_value=module)
        debug_utils = types.ModuleType("ansible.module_utils.debug_utils")
        debug_utils.config_module_logging = mock.Mock()
        telnetlib3 = types.ModuleType("telnetlib3")
        telnetlib3.Telnet = mock.Mock(return_value=serial)
        modules = {
            "ansible": ansible,
            "ansible.module_utils": module_utils,
            "ansible.module_utils.basic": basic,
            "ansible.module_utils.debug_utils": debug_utils,
            "telnetlib3": telnetlib3,
        }
        with mock.patch.dict(sys.modules, modules), mock.patch.object(logging, "debug") as debug:
            with mock.patch("time.monotonic", side_effect=itertools.count(100, 0.25)):
                runpy.run_path(str(KICKSTART_MODULE))
        logs = "\n".join(
            call.args[0] % call.args[1:] if len(call.args) > 1 else call.args[0]
            for call in debug.call_args_list
        )
        return result, serial, logs, basic.AnsibleModule.call_args.kwargs["argument_spec"]

    def assert_no_sensitive_output(self, result, logs):
        output = json.dumps(result) + logs
        for value in (PARAMETERS["passwords"][0], PARAMETERS["new_password"], "RAW-CONSOLE-MUST-NOT-LEAK"):
            self.assertNotIn(value, output)

    def test_each_failed_console_operation_reports_its_phase_safely(self):
        """Identify every failed console operation without returning or logging secrets."""
        phases = [
            "login_prompt", "login_username", "login_password", "privilege_escalation",
            "swss_readiness", "stop_dhcp", "set_hostname", "update_hosts",
            "set_management_address", "check_management_address", "set_management_route",
            "check_management_route", "announce_management_address", "change_password",
            "leave_root_shell", "logout",
        ]
        for position, phase in enumerate(phases, 1):
            with self.subTest(phase=phase):
                result, serial, logs, spec = self.run_kickstart(fail_at=position)
                self.assertEqual(result.get("kickstart_phase"), phase)
                self.assertEqual(result["kickstart_code"], -1)
                self.assertFalse(result["changed"])
                self.assertEqual(result["msg"], "Match for output isn't found")
                self.assertEqual(result["wait_timeout_seconds"], {1: 300, 5: 180}.get(position, 60))
                self.assertEqual(result["wait_elapsed_seconds"], 0.25)
                self.assertEqual(len(serial.expects), position + (2 if phase == "swss_readiness" else 0))
                self.assertTrue(spec["passwords"]["no_log"])
                self.assertTrue(spec["new_password"]["no_log"])
                self.assert_no_sensitive_output(result, logs)

    def test_swss_failure_collects_only_whitelisted_startup_state(self):
        """Diagnose service/container startup after failure without changing the original readiness gate."""
        result, serial, logs, _ = self.run_kickstart(fail_at=5)
        snapshot = result["startup_diagnostics"]
        self.assertEqual(snapshot["status"], "complete")
        self.assertEqual(snapshot["units"]["syncd.service"], {
            "ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": 1,
        })
        self.assertEqual(snapshot["containers"]["syncd"], {
            "status": "restarting", "exit_code": 1, "restart_count": 4, "oom_killed": False,
        })
        self.assertEqual(result["kickstart_code"], -1)
        self.assertEqual(result["kickstart_phase"], "swss_readiness")
        self.assertEqual(result["wait_timeout_seconds"], 180)
        self.assertEqual(result["wait_elapsed_seconds"], 0.25)
        self.assertEqual(serial.writes[6], b"\x03\n")
        self.assertIn(b"systemctl show", serial.writes[7])
        self.assertIn(b"docker inspect", serial.writes[7])
        self.assertEqual([timeout for _, timeout in serial.expects][-2:], [5, 15])
        self.assert_no_sensitive_output(result, logs)

    def test_diagnostic_disconnects_and_timeouts_keep_the_primary_failure(self):
        """Report unavailable diagnostics explicitly while preserving the original failed kickstart."""
        for failure in ("console_eof", "console_io_error", "prompt_timeout", "snapshot_timeout"):
            with self.subTest(failure=failure):
                result, _, logs, _ = self.run_kickstart(fail_at=5, diagnostic_failure=failure)
                self.assertEqual(result["startup_diagnostics"]["status"], failure)
                self.assertEqual(result["kickstart_code"], -1)
                self.assertEqual(result["kickstart_phase"], "swss_readiness")
                self.assertEqual(result["wait_timeout_seconds"], 180)
                self.assertFalse(result["changed"])
                self.assert_no_sensitive_output(result, logs)

    def test_snapshot_command_and_end_marker_ignore_terminal_echo(self):
        """Execute the actual probe against shell fixtures and match its output, not the echoed command."""
        _, serial, _, _ = self.run_kickstart(fail_at=5)
        command = serial.writes[-1]
        units = STARTUP_SNAPSHOT.split(b"__SONIC_KICKSTART_SYSTEMCTL_RC__")[0]
        containers = b"\n".join(line for line in STARTUP_SNAPSHOT.splitlines()
                                if line.startswith(b"__SONIC_KICKSTART_CONTAINER__")) + b"\n"
        fixture = (
            'timeout() { shift; "$@"; }\n'
            "systemctl() { printf '%s' " + shlex.quote(units.decode("ascii")) + "; }\n"
            "docker() { printf '%s' " + shlex.quote(containers.decode("ascii")) + "; }\n"
        )
        completed = subprocess.run(["bash", "-c", fixture + command.decode("ascii")],
                                   capture_output=True, check=True)
        matches = list(re.finditer(serial.expects[-1][0][0], command + completed.stdout))
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].group(), b"__SONIC_KICKSTART_END__")
        result, _, logs, _ = self.run_kickstart(fail_at=5, snapshot=completed.stdout)
        self.assertEqual(result["startup_diagnostics"]["status"], "complete")
        self.assertEqual(result["startup_diagnostics"]["systemctl_rc"], 0)
        self.assertEqual(result["startup_diagnostics"]["docker_rc"], 0)
        self.assert_no_sensitive_output(result, logs)

    def test_incomplete_snapshot_does_not_report_collection_success(self):
        """Reject unknown units, property values and container data without leaking their content."""
        snapshot = (
            b"Id=swss.service\r\nActiveState=synthetic-old-password\r\nResult=success\r\n\r\n"
            b"Id=untrusted.service\r\nActiveState=active\r\n"
            b"__SONIC_KICKSTART_CONTAINER__/syncd restarting 1 4 false synthetic-new-password\r\n"
            b"__SONIC_KICKSTART_SYSTEMCTL_RC__1\r\n"
            b"__SONIC_KICKSTART_DOCKER_RC__1\r\n"
        )
        result, _, logs, _ = self.run_kickstart(fail_at=5, snapshot=snapshot)
        diagnostics = result["startup_diagnostics"]
        self.assertEqual(diagnostics["status"], "partial_snapshot")
        self.assertNotIn("ActiveState", diagnostics["units"]["swss.service"])
        self.assertNotIn("untrusted.service", diagnostics["units"])
        self.assertEqual(diagnostics["containers"], {})
        self.assertEqual(diagnostics["systemctl_rc"], 1)
        self.assertEqual(diagnostics["docker_rc"], 1)
        self.assert_no_sensitive_output(result, logs)

    def test_success_keeps_the_existing_console_protocol_and_readiness_waits(self):
        """Keep successful wire commands, readiness waits and the original result unchanged."""
        result, serial, logs, _ = self.run_kickstart()
        self.assertEqual(result, {"kickstart_code": 0, "changed": True, "msg": "Kickstart completed"})
        self.assertEqual([timeout for _, timeout in serial.expects], [300, 60, 60, 60, 180] + [60] * 11)
        self.assertEqual(len(serial.writes), 17)
        self.assertEqual(serial.writes[4], b"sudo bash\n")
        self.assertEqual(serial.writes[5], (
            b'while true; do if [ $(systemctl is-active swss) == "active" ]; then break; fi; '
            b'echo $(systemctl is-active swss); sleep 1; done\n'
        ))
        self.assertEqual(serial.writes[-3], b"echo test-admin:synthetic-new-password | chpasswd\n")
        self.assertEqual(serial.writes[-2:], [b"exit\n", b"exit\n"])
        self.assert_no_sensitive_output(result, logs)

    def test_multi_asic_keeps_its_existing_swss_wait_exemption(self):
        """Retain the multi-ASIC sequence and label its first configuration operation correctly."""
        result, serial, logs, _ = self.run_kickstart(fail_at=5, num_asic="2")
        self.assertEqual(result.get("kickstart_phase"), "stop_dhcp")
        self.assertEqual(result["kickstart_code"], -1)
        self.assertEqual(result["wait_timeout_seconds"], 60)
        self.assertEqual(serial.writes[-1], b"pkill dhclient\n")
        self.assert_no_sensitive_output(result, logs)

    def test_eof_remains_a_failed_kickstart(self):
        """Preserve the existing failure result when the console disconnects."""
        result, _, _, _ = self.run_kickstart(eof_at=5)
        self.assertEqual(result, {"kickstart_code": -1, "changed": False, "msg": "EOF during the chat"})


if __name__ == "__main__":
    unittest.main()
