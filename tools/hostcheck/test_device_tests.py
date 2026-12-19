"""Regression: package-qualified fixture types are not live core state."""
import re
import unittest

from check_device_tests import FORBIDDEN


class CoreStateGuardTest(unittest.TestCase):
    def setUp(self):
        self.pattern = next(pattern for pattern, reason, _ in FORBIDDEN
                            if reason.startswith("состояние ядра"))

    def test_synthetic_fixture_types(self):
        for name in ("Subscription", "SubscriptionSource.Url", "SubscriptionsState"):
            with self.subTest(name=name):
                self.assertIsNone(re.search(self.pattern, "com.dpsmpx.dppass.subscriptions." + name + "("))

    def test_live_state_still_forbidden(self):
        for expression in ("core.subscriptions", "core.subscriptions.Subscription",
                           "graph.activation", "core.userPolicy", "core.share",
                           "core.relays", "core.latency",
                           "com.dpsmpx.dppass.subscriptions.unknown",
                           "notcom.dpsmpx.dppass.subscriptions.Subscription"):
            with self.subTest(expression=expression):
                self.assertIsNotNone(re.search(self.pattern, expression))

    def test_fixture_reference_does_not_hide_live_state(self):
        self.assertIsNotNone(re.search(self.pattern,
            "com.dpsmpx.dppass.subscriptions.Subscription(core.subscriptions)"))
