#
# Copyright 2014 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import importlib
import logging

from bandit.core import blacklisting
from bandit.core import extension_loader

LOG = logging.getLogger(__name__)


class BanditPlugin:
    """Per-test-set binding of a plugin function to its configuration.

    Bandit plugins are plain functions discovered once by the extension
    manager and shared across every :class:`BanditTestSet` built in the
    process. Historically the per-test-set data (the ``_config`` value and,
    for the built-in blacklist test, ``_checks``/``_test_id``) was written
    straight onto those shared function objects. When more than one test set
    was constructed in the same process (for example when several profiles
    were scanned sequentially), the later construction silently overwrote
    the earlier one, so an earlier profile could scan with another profile's
    blacklist or plugin configuration.

    This wrapper keeps all per-test-set state on a dedicated instance while
    delegating the actual test execution and the immutable plugin metadata
    (``__name__``, ``_test_id``, ``_checks``, ``_takes_config`` ...) to the
    underlying plugin function. The underlying function is never mutated, so
    bindings belonging to different test sets cannot interfere.

    Third-party plugins remain plain functions decorated with
    ``bandit.core.test_properties`` helpers exactly as before; nothing in the
    plugin authoring contract changes. The wrapper simply presents the same
    callable surface (``__name__``, ``_test_id``, ``_checks``, ``_config``)
    that :class:`bandit.core.tester.BanditTester` and existing tests rely on.
    """

    def __init__(self, plugin, config, checks=None, test_id=None):
        self._plugin = plugin
        self._config = config
        self._has_config = hasattr(plugin, "_takes_config")
        # ``_checks``/``_test_id`` only need overriding for the built-in
        # blacklist test, whose generic function carries no decorators. For
        # ordinary plugins the decorator-provided attributes are reused.
        self._checks = (
            list(checks) if checks is not None else list(plugin._checks)
        )
        self._test_id = test_id if test_id is not None else plugin._test_id

    def __call__(self, context, config=None):
        if config is None and self._has_config:
            config = self._config
        if self._has_config or config is not None:
            return self._plugin(context, config)
        # Plugins without @takes_config only accept the context; keep the
        # original single-argument calling contract intact.
        return self._plugin(context)

    def __getattr__(self, name):
        # Only delegate the bandit plugin metadata contract. Implementing
        # this as an explicit allow-list (rather than delegating every
        # unknown attribute) keeps the standard Python protocol intact:
        # in particular dunder lookups such as ``__deepcopy__`` must raise
        # AttributeError normally instead of being forwarded to the wrapped
        # function object, otherwise ``copy.copy`` of structures holding the
        # binding misbehaves.
        if name in ("__name__", "__doc__", "__module__", "_takes_config"):
            return getattr(self._plugin, name)
        raise AttributeError(name)


class BanditTestSet:
    def __init__(self, config, profile=None):
        if not profile:
            profile = {}
        extman = extension_loader.MANAGER
        filtering = self._get_filter(config, profile)
        self.plugins = [
            BanditPlugin(p.plugin, None)
            for p in extman.plugins
            if p.plugin._test_id in filtering
        ]
        self.plugins.extend(self._load_builtins(filtering, profile))
        self._load_tests(config, self.plugins)

    @staticmethod
    def _get_filter(config, profile):
        extman = extension_loader.MANAGER

        inc = set(profile.get("include", []))
        exc = set(profile.get("exclude", []))

        all_blacklist_tests = set()
        for _, tests in extman.blacklist.items():
            all_blacklist_tests.update(t["id"] for t in tests)

        # this block is purely for backwards compatibility, the rules are as
        # follows:
        # B001,B401 means B401
        # B401 means B401
        # B001 means all blacklist tests
        if "B001" in inc:
            if not inc.intersection(all_blacklist_tests):
                inc.update(all_blacklist_tests)
            inc.discard("B001")
        if "B001" in exc:
            if not exc.intersection(all_blacklist_tests):
                exc.update(all_blacklist_tests)
            exc.discard("B001")

        if inc:
            filtered = inc
        else:
            filtered = set(extman.plugins_by_id.keys())
            filtered.update(extman.builtin)
            filtered.update(all_blacklist_tests)
        return filtered - exc

    def _load_builtins(self, filtering, profile):
        """loads up builtin functions, so they can be filtered."""
        extman = extension_loader.MANAGER
        blacklist = profile.get("blacklist")
        if not blacklist:  # not overridden by legacy data
            blacklist = {}
            for node, tests in extman.blacklist.items():
                values = [t for t in tests if t["id"] in filtering]
                if values:
                    blacklist[node] = values

        if not blacklist:
            return []

        # Dress the generic blacklist function up as a plugin for this test
        # set only. The filtered blacklist data is the wrapper's config and
        # the node types it targets become its checks; the shared
        # ``blacklisting.blacklist`` function object is left untouched so
        # concurrent/sequential test sets cannot rewrite each other.
        bound_blacklist = BanditPlugin(
            blacklisting.blacklist,
            blacklist,
            checks=blacklist.keys(),
            test_id="B001",
        )
        return [bound_blacklist]

    def _load_tests(self, config, plugins):
        """Builds a dict mapping tests to node types."""
        self.tests = {}
        for plugin in plugins:
            if hasattr(plugin, "_takes_config"):
                # TODO(??): config could come from profile ...
                cfg = config.get_option(plugin._takes_config)
                if cfg is None:
                    genner = importlib.import_module(
                        plugin._plugin.__module__
                    )
                    cfg = genner.gen_config(plugin._takes_config)
                plugin._config = cfg
            for check in plugin._checks:
                self.tests.setdefault(check, []).append(plugin)
                LOG.debug(
                    "added function %s (%s) targeting %s",
                    plugin.__name__,
                    plugin._test_id,
                    check,
                )

    def get_tests(self, checktype):
        """Returns all tests that are of type checktype

        :param checktype: The type of test to filter on
        :return: A list of tests which are of the specified type
        """
        return self.tests.get(checktype) or []
