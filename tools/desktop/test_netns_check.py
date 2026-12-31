"""Приёмка D-203 по синтетическим отчётам без прав администратора."""
import unittest

import netns_check


class NetnsReportTest(unittest.TestCase):
    def setUp(self):
        self.report = {
            "net_admin": True, "establish": "ok", "closed": True, "ipv6": True,
            "probes": {
                name: {"code": 0, "output": f"dev {device}"}
                for name, device in {**netns_check.EXPECT, **netns_check.EXPECT6}.items()
            },
            "engine": {"start1": "ok", "start2": "ok", "stop1": True, "stop2": True, "protected_sockets": 1},
            "mark_tun_fd": -netns_check.ENOTSOCK,
            "rules4_after": {"output": ""}, "rules6_after": {"output": ""}, "link_after": {"code": 1},
        }

    def problems(self, code=0):
        result = []
        netns_check.check_report(self.report, code, result, [])
        return result

    def test_return_code_is_required_even_with_a_complete_report(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(len(self.problems(code=1)), 1)

    def test_disappearing_interface_does_not_confirm_cleanup(self):
        for field in ("stop1", "stop2", "closed"):
            obj = self.report if field == "closed" else self.report["engine"]
            with self.subTest(field=field):
                del obj[field]
                self.assertEqual(len(self.problems()), 1)
                for invalid in (False, 1, "true"):
                    obj[field] = invalid
                    self.assertEqual(len(self.problems()), 1)
                obj[field] = True
