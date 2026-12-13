"""Offline safety and failure-reporting checks for the EOS agent probe."""

import errno
import importlib.util
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).parents[1] / "macsec/eos_macsec_diagnostic.py"
SPEC = importlib.util.spec_from_file_location("eos_macsec_diagnostic", SOURCE)
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)
CANARIES = ("CAK_SECRET_CANARY", "CKN_SECRET_CANARY", "SAK_SECRET_CANARY", "LICENSE_SECRET_CANARY")


def response(stdout, returncode=0, stderr=""):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


class EosMacsecAgentDiagnosticTest(unittest.TestCase):
    def assert_no_secrets(self, result):
        rendered = json.dumps(result)
        for secret in CANARIES:
            self.assertNotIn(secret, rendered)

    @patch.object(PROBE.shutil, "which", return_value="/usr/bin/FastCli")
    @patch.object(PROBE.subprocess, "run")
    def test_only_approved_states_and_metrics_leave_peer(self, run, which):
        secret_fields = dict(zip(("cak", "ckn", "sak", "licenseKey"), CANARIES))
        run.side_effect = [
            response(json.dumps({"Macsec": {"state": "Running", "uptime": 12, **secret_fields}})),
            response("ERROR MACsec not supported on interface " + " ".join(CANARIES)),
            response(json.dumps({"interfaces": {"Ethernet4": {"macsecCapable": False, **secret_fields}}})),
            response(json.dumps({"licenses": [{"feature": "MACsec", "valid": False, **secret_fields}]})),
        ]
        result = PROBE.collect("Ethernet4")
        self.assertEqual(result["collection_status"], "complete")
        self.assertIn({"field": "state", "value": "running"}, result["commands"][0]["observations"])
        self.assertIn({"field": "macseccapable", "value": False}, result["commands"][2]["observations"])
        self.assertIn({"field": "valid", "value": False}, result["commands"][3]["observations"])
        self.assertEqual(result["commands"][1]["diagnostic_counts"]["category_line_counts"]["macsec_unsupported"], 1)
        self.assert_no_secrets(result)
        for call in run.call_args_list:
            self.assertEqual(call.kwargs, {
                "capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace", "timeout": 10})
            self.assertTrue(call.args[0][-1].startswith("show "))
        self.assertEqual(run.call_args_list[2].args[0][-1], "show interfaces Ethernet4 capabilities | json")

    @patch.object(PROBE.shutil, "which", return_value="/usr/bin/FastCli")
    @patch.object(PROBE.subprocess, "run")
    def test_absence_does_not_invent_unsupported_or_unlicensed(self, run, which):
        run.side_effect = [
            response("{}"), response("No logs available"),
            response(json.dumps({"interfaces": {"Ethernet4": {"speed": 100000}}})),
            response(json.dumps({"licenses": [{"feature": "Other", "valid": True}]})),
        ]
        result = PROBE.collect("Ethernet4")
        for item in result["commands"][2:]:
            self.assertEqual(item["coverage"], "not_reported")
            self.assertEqual(item["observations"], [])

    @patch.object(PROBE.shutil, "which", return_value="/usr/bin/FastCli")
    @patch.object(PROBE.subprocess, "run")
    def test_transport_timeout_cli_and_parse_errors_are_explicit(self, run, which):
        run.side_effect = [
            subprocess.TimeoutExpired("FastCli", 10, output=CANARIES[0]),
            response(CANARIES[1], returncode=1, stderr=CANARIES[2]),
            response("% Invalid input " + CANARIES[3]),
            response(json.dumps(CANARIES[0])),
        ]
        result = PROBE.collect("Ethernet4")
        self.assertEqual(result["collection_status"], "failed")
        self.assertEqual([x["status"] for x in result["commands"]],
                         ["timeout", "command_failed", "cli_error", "unexpected_json_shape"])
        self.assert_no_secrets(result)

    @patch.object(PROBE.shutil, "which", return_value="/usr/bin/FastCli")
    @patch.object(PROBE.subprocess, "run")
    def test_partial_collection_is_not_reported_complete(self, run, which):
        run.side_effect = [
            response("{}"), response("No logs available"), response("{}"),
            response("% Unrecognized command " + CANARIES[3]),
        ]
        result = PROBE.collect("Ethernet4")
        self.assertEqual(result["collection_status"], "partial_failure")
        self.assertEqual(result["commands"][3]["status"], "cli_error")
        self.assert_no_secrets(result)

    @patch.object(PROBE.shutil, "which", return_value="/usr/bin/FastCli")
    @patch.object(PROBE.subprocess, "run")
    def test_os_error_empty_invalid_json_and_absent_agent_are_explicit(self, run, which):
        run.side_effect = [
            OSError(errno.EACCES, CANARIES[0]),
            response("% Agent 'Macsec' is not running"),
            response(""),
            response("\ufffd" + CANARIES[1]),
        ]
        result = PROBE.collect("Ethernet4")
        self.assertEqual([x["status"] for x in result["commands"]],
                         ["os_error", "agent_unavailable", "empty_response", "invalid_json"])
        self.assertEqual(result["commands"][3]["decoding_replacements"], 1)
        self.assert_no_secrets(result)

    @patch.object(PROBE.shutil, "which", return_value=None)
    @patch.object(PROBE.subprocess, "run")
    def test_missing_executable_and_invalid_interface_do_not_run_commands(self, run, which):
        self.assertEqual(PROBE.collect("Ethernet4")["error"], "fastcli_unavailable")
        self.assertEqual(PROBE.collect("Ethernet4; reboot")["error"], "invalid_physical_interface")
        run.assert_not_called()

    def test_unrecognized_state_values_are_not_returned(self):
        result = PROBE.safe_fields({"state": CANARIES[0], "status": {"sak": CANARIES[2]}})
        self.assertEqual(result["observations"], [])
        self.assertEqual(result["unrecognized_state_values"], 2)
        self.assert_no_secrets(result)

    def test_log_window_is_bounded_and_reports_truncation(self):
        result = PROBE.log_counts("ERROR MACsec unsupported\n" + "ordinary event\n" * 250)
        self.assertEqual(result["lines_scanned"], 200)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["category_line_counts"]["macsec_unsupported"], 0)


if __name__ == "__main__":
    unittest.main()
