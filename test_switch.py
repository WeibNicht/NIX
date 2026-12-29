import unittest
from unittest.mock import patch
import unix_switch as u


class SwitchTests(unittest.TestCase):
    def test_unsafe_names(self):
        for name in ("lo", "lo0", "", "vpn*", "tun0;drop", 'bad"name'):
            with self.assertRaises(SystemExit):
                u.interface(name)

    def test_pf(self):
        self.assertIn("on ! utun7 proto { tcp udp } all user 502", u.pf_policy(502, "utun7"))
        with self.assertRaises(SystemExit):
            u.pf_policy(502, "en0")

    @patch("unix_switch.command", return_value="table inet nix_guard_1234")
    def test_foreign_table(self, run):
        with self.assertRaises(SystemExit):
            u.linux(1234, "disable", None, "nft")
        self.assertNotIn("delete", str(run.call_args_list))

    @patch("unix_switch.command", side_effect=["", "Status: Enabled", ""])
    def test_no_anchor(self, run):
        with self.assertRaises(SystemExit):
            u.mac(502, "enable", "utun7")
        self.assertNotIn("-f", str(run.call_args_list))
