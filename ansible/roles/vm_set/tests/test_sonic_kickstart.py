import itertools
import json
import logging
from pathlib import Path
import runpy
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


class FakeTelnet:
    def __init__(self, fail_at=None, eof_at=None):
        self.fail_at = fail_at
        self.eof_at = eof_at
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
        return (1 if position == 3 else 0), None, CONSOLE_TEXT

    def close(self):
        pass


class TestSonicKickstart(unittest.TestCase):
    def run_kickstart(self, fail_at=None, eof_at=None, num_asic="1"):
        serial = FakeTelnet(fail_at=fail_at, eof_at=eof_at)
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
                self.assertEqual(len(serial.expects), position)
                self.assertTrue(spec["passwords"]["no_log"])
                self.assertTrue(spec["new_password"]["no_log"])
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
