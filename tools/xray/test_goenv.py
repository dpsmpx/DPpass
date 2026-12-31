"""Regression tests for the pinned Go build environment."""
import unittest

import goenv


class GoEnvTest(unittest.TestCase):
    def test_build_flags_are_pinned(self):
        source = {"GOFLAGS": "-mod=mod -buildvcs=true", "GOTOOLCHAIN": "local"}
        env = goenv.go_env(source)
        self.assertEqual(env["GOFLAGS"], "-mod=readonly -buildvcs=false")
        self.assertEqual(env["GOTOOLCHAIN"], "auto")
        self.assertEqual(source["GOFLAGS"], "-mod=mod -buildvcs=true")

    def test_unsafe_flags_still_rejected(self):
        for key in goenv.UNSAFE_ENV:
            with self.subTest(key=key):
                with self.assertRaises(goenv.UnsafeGoEnv):
                    goenv.go_env({key: "example.invalid"})
        for source in ({"GOSUMDB": "off"}, {"GOFLAGS": "-insecure"}):
            with self.subTest(source=source):
                with self.assertRaises(goenv.UnsafeGoEnv):
                    goenv.go_env(source)


if __name__ == "__main__":
    unittest.main()
