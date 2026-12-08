import contextlib
import io
import unittest

from tests import probe_customer_platform, probe_ftp_subpath_boundary, run_regression


class AcceptanceResultsTests(unittest.TestCase):
    def test_operator_runner_refuses_unexpected_missing_checks(self):
        class Cases(unittest.TestCase):
            def test_available(self):
                self.assertEqual(4, 2 + 2)

            @unittest.skip("unexpected missing input")
            def test_unavailable(self):
                self.fail("missing check")

            @unittest.skipUnless(False, "full profile: requires root")
            def test_privileged(self):
                self.fail("requires full profile")

        loader = run_regression.OperatorLoader()
        self.assertEqual(loader.getTestCaseNames(Cases), ["test_available", "test_unavailable"])
        @unittest.skip("missing tool")
        class MissingTool(Cases):
            pass

        for case, skips in ((Cases, 1), (MissingTool, 2)):
            output = io.StringIO()
            with self.subTest(case=case.__name__), contextlib.redirect_stderr(output):
                suite = loader.loadTestsFromTestCase(case)
                self.assertEqual(suite.countTestCases(), 2)
                self.assertFalse(run_regression.run_suite(suite))
                self.assertIn(f"Collected 2, ran 2, skipped {skips}.", output.getvalue())

    def test_ftp_receipt_requires_every_supported_filesystem_outcome(self):
        parent = {"site_write": True, "replacement_denied": True}
        observed = {"fixed_web_mount_blocks_database_link": True, "protected_parent": parent}
        receipt = {"observations": observed, "cleanup_errors": []}
        for historical_observation in (False, True):
            observed["nested_symlink_selects_database"] = historical_observation
            self.assertTrue(probe_ftp_subpath_boundary.passed(receipt))
        for bad in ({}, {**observed, "fixed_web_mount_blocks_database_link": False},
                    {**observed, "protected_parent": {}},
                    *({**observed, "protected_parent": {**parent, key: False}} for key in parent)):
            self.assertFalse(probe_ftp_subpath_boundary.passed({**receipt, "observations": bad}))
        self.assertFalse(probe_ftp_subpath_boundary.passed({**receipt, "cleanup_errors": ["failed"]}))
        self.assertFalse(probe_ftp_subpath_boundary.passed({**receipt, "error_type": "TimeoutError"}))

    def test_network_receipt_matches_each_original_destination_and_outcome(self):
        destinations = [("one", 101, True), ("two", 102, False)]
        rows = [dict(host=h, port=p, reachable=value, expected=value) for h, p, value in destinations]
        check = probe_customer_platform.complete_network_observations
        self.assertTrue(check(destinations, rows))
        for malformed in ([], rows[:1], rows + rows, rows[::-1], [rows[0], rows[0]],
                          [rows[0], dict(rows[1], port=103)],
                          [rows[0], dict(rows[1], reachable=True, expected=True)],
                          [rows[0], dict(rows[1], reachable=0)]):
            self.assertFalse(check(destinations, malformed))
        self.assertFalse(check([], []))
