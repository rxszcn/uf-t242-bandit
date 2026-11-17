#
# Copyright (c) 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
from unittest import mock

import testtools
from stevedore import extension

from bandit.blacklists import utils
from bandit.core import extension_loader
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import test_set


@test.checks("Str")
@test.test_id("B000")
def test_plugin():
    sets = []
    sets.append(
        utils.build_conf_dict(
            "telnet",
            "B401",
            issue.Cwe.CLEARTEXT_TRANSMISSION,
            ["telnetlib"],
            "A telnet-related module is being imported.  Telnet is "
            "considered insecure. Use SSH or some other encrypted protocol.",
            "HIGH",
        )
    )

    sets.append(
        utils.build_conf_dict(
            "marshal",
            "B302",
            issue.Cwe.DESERIALIZATION_OF_UNTRUSTED_DATA,
            ["marshal.load", "marshal.loads"],
            "Deserialization with the marshal module is possibly dangerous.",
        )
    )

    return {"Import": sets, "ImportFrom": sets, "Call": sets}


class BanditTestSetTests(testtools.TestCase):
    def _make_test_manager(self, plugin):
        return extension.ExtensionManager.make_test_instance(
            [extension.Extension("test_plugin", None, test_plugin, None)]
        )

    def setUp(self):
        super().setUp()
        mngr = self._make_test_manager(mock.Mock)
        self.patchExtMan = mock.patch("stevedore.extension.ExtensionManager")
        self.mockExtMan = self.patchExtMan.start()
        self.mockExtMan.return_value = mngr
        self.old_ext_man = extension_loader.MANAGER
        extension_loader.MANAGER = extension_loader.Manager()
        self.config = mock.MagicMock()
        self.config.get_setting.return_value = None

    def tearDown(self):
        self.patchExtMan.stop()
        super().tearDown()
        extension_loader.MANAGER = self.old_ext_man

    def test_has_defaults(self):
        ts = test_set.BanditTestSet(self.config)
        self.assertEqual(1, len(ts.get_tests("Str")))

    def test_profile_include_id(self):
        profile = {"include": ["B000"]}
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(1, len(ts.get_tests("Str")))

    def test_profile_exclude_id(self):
        profile = {"exclude": ["B000"]}
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(0, len(ts.get_tests("Str")))

    def test_profile_include_none(self):
        profile = {"include": []}  # same as no include
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(1, len(ts.get_tests("Str")))

    def test_profile_exclude_none(self):
        profile = {"exclude": []}  # same as no exclude
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(1, len(ts.get_tests("Str")))

    def test_profile_has_builtin_blacklist(self):
        ts = test_set.BanditTestSet(self.config)
        self.assertEqual(1, len(ts.get_tests("Import")))
        self.assertEqual(1, len(ts.get_tests("ImportFrom")))
        self.assertEqual(1, len(ts.get_tests("Call")))

    def test_profile_exclude_builtin_blacklist(self):
        profile = {"exclude": ["B001"]}
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(0, len(ts.get_tests("Import")))
        self.assertEqual(0, len(ts.get_tests("ImportFrom")))
        self.assertEqual(0, len(ts.get_tests("Call")))

    def test_profile_exclude_builtin_blacklist_specific(self):
        profile = {"exclude": ["B302", "B401"]}
        ts = test_set.BanditTestSet(self.config, profile)
        self.assertEqual(0, len(ts.get_tests("Import")))
        self.assertEqual(0, len(ts.get_tests("ImportFrom")))
        self.assertEqual(0, len(ts.get_tests("Call")))

    def test_profile_filter_blacklist_none(self):
        ts = test_set.BanditTestSet(self.config)
        blacklist = ts.get_tests("Import")[0]

        self.assertEqual(2, len(blacklist._config["Import"]))
        self.assertEqual(2, len(blacklist._config["ImportFrom"]))
        self.assertEqual(2, len(blacklist._config["Call"]))

    def test_profile_filter_blacklist_one(self):
        profile = {"exclude": ["B401"]}
        ts = test_set.BanditTestSet(self.config, profile)
        blacklist = ts.get_tests("Import")[0]

        self.assertEqual(1, len(blacklist._config["Import"]))
        self.assertEqual(1, len(blacklist._config["ImportFrom"]))
        self.assertEqual(1, len(blacklist._config["Call"]))

    def test_profile_filter_blacklist_include(self):
        profile = {"include": ["B001", "B401"]}
        ts = test_set.BanditTestSet(self.config, profile)
        blacklist = ts.get_tests("Import")[0]

        self.assertEqual(1, len(blacklist._config["Import"]))
        self.assertEqual(1, len(blacklist._config["ImportFrom"]))
        self.assertEqual(1, len(blacklist._config["Call"]))

    def test_profile_filter_blacklist_all(self):
        profile = {"exclude": ["B401", "B302"]}
        ts = test_set.BanditTestSet(self.config, profile)

        # if there is no blacklist data for a node type then we wont add a
        # blacklist test to it, as this would be pointless.
        self.assertEqual(0, len(ts.get_tests("Import")))
        self.assertEqual(0, len(ts.get_tests("ImportFrom")))
        self.assertEqual(0, len(ts.get_tests("Call")))

    def test_profile_blacklist_compat(self):
        data = [
            utils.build_conf_dict(
                "marshal",
                "B302",
                issue.Cwe.DESERIALIZATION_OF_UNTRUSTED_DATA,
                ["marshal.load", "marshal.loads"],
                (
                    "Deserialization with the marshal module is possibly "
                    "dangerous."
                ),
            )
        ]

        profile = {"include": ["B001"], "blacklist": {"Call": data}}

        ts = test_set.BanditTestSet(self.config, profile)
        blacklist = ts.get_tests("Call")[0]

        self.assertNotIn("Import", blacklist._config)
        self.assertNotIn("ImportFrom", blacklist._config)
        self.assertEqual(1, len(blacklist._config["Call"]))


class _StubConfig:
    """Minimal config object answering only get_option for plugin config."""

    def __init__(self, options):
        self._options = options

    def get_option(self, name):
        return self._options.get(name)


class PluginConfigIsolationTests(testtools.TestCase):
    """Per-test-set plugin config must not cross-talk.

    Plugin functions are discovered once and shared through the extension
    manager singleton. Historically ``_load_tests`` wrote the resolved
    configuration straight onto those shared function objects, so building a
    second test set with a different config silently overwrote the first
    test set's configuration. These tests exercise two real
    ``shell_injection`` consumers (B602/B605) across sequentially built test
    sets and also verify the default-generation path stays isolated.
    """

    def setUp(self):
        super().setUp()
        # The other tests in this module replace the extension manager with
        # a mocked one; the isolation tests need the real plugin entry
        # points, so save and restore the global singleton explicitly.
        self._saved_manager = extension_loader.MANAGER
        extension_loader.MANAGER = extension_loader.Manager()
        self.addCleanup(self._restore_manager)

    def _restore_manager(self):
        extension_loader.MANAGER = self._saved_manager

    @staticmethod
    def _plugin(testset, name):
        return next(
            plugin
            for plugin in testset.get_tests("Call")
            if plugin.__name__ == name
        )

    def test_custom_plugin_configs_are_isolated_between_test_sets(self):
        config_a = _StubConfig(
            {
                "shell_injection": {
                    "subprocess": ["custom_a.subprocess"],
                    "shell": ["custom_a.shell"],
                    "no_shell": [],
                }
            }
        )
        config_b = _StubConfig(
            {
                "shell_injection": {
                    "subprocess": ["custom_b.subprocess"],
                    "shell": ["custom_b.shell"],
                    "no_shell": [],
                }
            }
        )

        ts_a = test_set.BanditTestSet(config_a)
        ts_b = test_set.BanditTestSet(config_b)

        b602_a = self._plugin(
            ts_a, "subprocess_popen_with_shell_equals_true"
        )
        b602_b = self._plugin(
            ts_b, "subprocess_popen_with_shell_equals_true"
        )
        b605_a = self._plugin(ts_a, "start_process_with_a_shell")
        b605_b = self._plugin(ts_b, "start_process_with_a_shell")

        # distinct bindings, each holding its own resolved configuration
        self.assertIsNot(b602_a, b602_b)
        self.assertEqual(
            ["custom_a.subprocess"], b602_a._config["subprocess"]
        )
        self.assertEqual(
            ["custom_b.subprocess"], b602_b._config["subprocess"]
        )
        self.assertEqual(["custom_a.shell"], b605_a._config["shell"])
        self.assertEqual(["custom_b.shell"], b605_b._config["shell"])

        # building ts_b must not have rewritten ts_a's bindings
        self.assertEqual(
            ["custom_a.subprocess"],
            self._plugin(
                ts_a, "subprocess_popen_with_shell_equals_true"
            )._config["subprocess"],
        )

        # the shared plugin function object itself stays untouched
        shared_b602 = extension_loader.MANAGER.plugins_by_id["B602"].plugin
        self.assertFalse(hasattr(shared_b602, "_config"))

    def test_generated_default_config_does_not_override_custom_config(self):
        custom_config = _StubConfig(
            {
                "shell_injection": {
                    "subprocess": ["custom.overrides.default"],
                    "shell": [],
                    "no_shell": [],
                }
            }
        )
        default_config = _StubConfig({})

        custom_ts = test_set.BanditTestSet(custom_config)
        default_ts = test_set.BanditTestSet(default_config)

        custom_b602 = self._plugin(
            custom_ts, "subprocess_popen_with_shell_equals_true"
        )
        default_b602 = self._plugin(
            default_ts, "subprocess_popen_with_shell_equals_true"
        )

        # the later default-generated binding must not clobber the earlier
        # custom binding
        self.assertEqual(
            ["custom.overrides.default"], custom_b602._config["subprocess"]
        )
        self.assertIn(
            "subprocess.Popen", default_b602._config["subprocess"]
        )
        self.assertNotEqual(
            custom_b602._config, default_b602._config
        )

    def test_mutation_of_one_binding_does_not_affect_another(self):
        config_a = _StubConfig(
            {"shell_injection": {"subprocess": ["a"], "shell": [],
                                 "no_shell": []}}
        )
        config_b = _StubConfig(
            {"shell_injection": {"subprocess": ["b"], "shell": [],
                                 "no_shell": []}}
        )

        ts_a = test_set.BanditTestSet(config_a)
        ts_b = test_set.BanditTestSet(config_b)
        b602_a = self._plugin(
            ts_a, "subprocess_popen_with_shell_equals_true"
        )
        b602_b = self._plugin(
            ts_b, "subprocess_popen_with_shell_equals_true"
        )

        # emulate the functional tests which assign _config directly
        b602_a._config = {"subprocess": ["mutated"], "shell": [],
                          "no_shell": []}
        self.assertEqual(["b"], b602_b._config["subprocess"])
