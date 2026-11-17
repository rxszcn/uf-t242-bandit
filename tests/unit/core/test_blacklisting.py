#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
import logging

import testtools

from bandit.core import blacklisting
from bandit.core import config as b_config
from bandit.core import context as b_context
from bandit.core import extension_loader
from bandit.core import test_set


def _import_context(source):
    """Build the raw context the visitor would pass for an Import node."""
    node = ast.parse(source).body[0]
    return {
        "node": node,
        "imports": set(),
        "import_aliases": {},
        "module": None,
        "name": None,
        "filename": "example.py",
        "file_data": source,
        "lineno": node.lineno,
        "linerange": [node.lineno, node.lineno],
        "col_offset": node.col_offset,
    }


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])


class BlacklistIsolationTests(testtools.TestCase):
    """Sequential TestSet builds must not share blacklist state.

    The generic ``blacklisting.blacklist`` function is loaded once by the
    extension manager and historically had its filtered blacklist data
    written onto its own ``_config``/``_checks`` attributes. Building a
    second test set therefore rewrote the first one. These tests pin the
    per-instance binding behaviour and prove that scanning through both test
    sets afterwards honours each profile without raising internal errors.
    """

    def setUp(self):
        super().setUp()
        # These tests rely on the real blacklist entry points; make sure a
        # previously (re)built singleton does not leak into the assertions.
        self.assertIn(
            "B401", extension_loader.MANAGER.blacklist_by_id
        )

    def test_blacklist_bindings_do_not_cross_talk(self):
        narrow_profile = {"include": ["B401"]}
        broad_profile = {"exclude": ["B401"]}

        narrow_ts = test_set.BanditTestSet(
            b_config.BanditConfig(), narrow_profile
        )
        broad_ts = test_set.BanditTestSet(
            b_config.BanditConfig(), broad_profile
        )

        narrow_binding = narrow_ts.get_tests("Import")[0]
        broad_binding = broad_ts.get_tests("Import")[0]

        # separate per-test-set bindings rather than one shared function
        self.assertIsNot(narrow_binding, broad_binding)

        narrow_ids = {t["id"] for t in narrow_binding._config["Import"]}
        broad_ids = {t["id"] for t in broad_binding._config["Import"]}
        self.assertEqual({"B401"}, narrow_ids)
        self.assertNotIn("B401", broad_ids)
        self.assertTrue(broad_ids)

        # building the second test set must not have rewritten the first one
        narrow_ids_after = {
            t["id"]
            for t in narrow_ts.get_tests("Import")[0]._config["Import"]
        }
        self.assertEqual({"B401"}, narrow_ids_after)

        # the shared function object must remain free of per-test-set state
        self.assertFalse(hasattr(blacklisting.blacklist, "_config"))
        self.assertFalse(hasattr(blacklisting.blacklist, "_checks"))

    def test_blacklist_scans_respect_each_profile_without_errors(self):
        narrow_ts = test_set.BanditTestSet(
            b_config.BanditConfig(), {"include": ["B401"]}
        )
        broad_ts = test_set.BanditTestSet(
            b_config.BanditConfig(), {"exclude": ["B401"]}
        )

        ctx = b_context.Context(_import_context("import telnetlib"))
        narrow_binding = narrow_ts.get_tests("Import")[0]
        broad_binding = broad_ts.get_tests("Import")[0]

        with self.assertNoLogs(
            "bandit.core.tester", level=logging.ERROR
        ):
            # B401 is allowed by the narrow whitelist ...
            narrow_issue = narrow_binding(ctx, narrow_binding._config)
            self.assertIsNotNone(narrow_issue)
            self.assertEqual("B401", narrow_issue.test_id)

            # ... but must not be reported by the broad profile.
            self.assertIsNone(broad_binding(ctx, broad_binding._config))

            # and re-scanning through the narrow set still works afterwards
            again = narrow_binding(ctx, narrow_binding._config)
            self.assertIsNotNone(again)
            self.assertEqual("B401", again.test_id)
