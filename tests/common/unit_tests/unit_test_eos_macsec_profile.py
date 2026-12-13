"""Offline checks for the EOS MACsec explicit-policy diagnostic control."""

import ast
from pathlib import Path
import unittest
from unittest.mock import Mock


SOURCE = Path(__file__).parents[1] / "macsec/macsec_config_helper.py"
TREE = ast.parse(SOURCE.read_text())
FUNCTION = next(node for node in TREE.body
                if isinstance(node, ast.FunctionDef) and node.name == "set_macsec_profile")


class EosHost:
    def __init__(self):
        self.eos_config = Mock()


NAMESPACE = {"EosHost": EosHost}
exec(compile(ast.Module(body=[FUNCTION], type_ignores=[]), str(SOURCE), "exec"), NAMESPACE)


class EosMacsecProfileTest(unittest.TestCase):
    def configure(self, host, policy):
        NAMESPACE["set_macsec_profile"](
            host, "test-profile", 64, "GCM-AES-XPN-128",
            "TEST_CAK", "TEST_CKN", policy, "true", 64)

    def test_security_policy_matches_deployment_unprotected_drop(self):
        host = EosHost()
        self.configure(host, "security")
        host.eos_config.assert_called_once_with(
            lines=[
                "cipher aes128-gcm-xpn",
                "key TEST_CKN 7 TEST_CAK",
                "mka key-server priority 64",
                "traffic unprotected drop",
                "mka session rekey-period 64",
                "sci",
            ],
            parents=["mac security", "profile test-profile"])

    def test_integrity_policy_is_not_changed_by_security_control(self):
        host = EosHost()
        self.configure(host, "integrity")
        self.assertNotIn("traffic unprotected drop", host.eos_config.call_args.kwargs["lines"])

    def test_sonic_profile_configuration_is_unchanged(self):
        host = Mock(is_multi_asic=False)
        self.configure(host, "security")
        host.command.assert_called_once_with(
            "config macsec profile add test-profile "
            " --priority 64 --cipher_suite GCM-AES-XPN-128"
            " --primary_cak TEST_CAK --primary_ckn TEST_CKN"
            " --policy security --send_sci  --rekey_period 64")
        host.eos_config.assert_not_called()


if __name__ == "__main__":
    unittest.main()
