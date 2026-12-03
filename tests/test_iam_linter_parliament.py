"""Tests for loading parliament without setuptools.

parliament 1.6.4 imports ``pkg_resources`` when it loads, and setuptools 82
dropped that module. These tests check that IAMLinter still gets a working
parliament in that case, that ``sys.modules`` is left exactly as it was, and
that every other import problem is still reported as "not installed".
"""

from __future__ import annotations

import importlib.resources
import json
import logging
import sys
from pathlib import Path
from types import ModuleType

import pytest

from cloudg.exceptions import ScannerExecutionError
from cloudg.scanners.iam_linter import IAMLinter
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider

LOGGER = "cloudg.scanners.iam_linter"


def _policy_asset(name: str, policy: dict | str) -> CloudAsset:
    return CloudAsset(
        id=f"policy-{name}",
        arn=f"arn:aws:iam::111111111111:policy/{name}",
        name=name,
        asset_type=AssetType.IAM_POLICY,
        provider=CloudProvider.AWS,
        account_id="111111111111",
        metadata={"policy_document": policy},
    )


def _statement(action: str, resource: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }


@pytest.fixture
def fresh_parliament(monkeypatch):
    """Forget any loaded parliament so the next import really runs its __init__.

    monkeypatch puts the original modules back when the test ends.
    """
    for key in [k for k in sys.modules if k == "parliament" or k.startswith("parliament.")]:
        monkeypatch.delitem(sys.modules, key)
    return monkeypatch


@pytest.fixture
def no_pkg_resources(fresh_parliament):
    """Block ``pkg_resources`` the same way a setuptools 82 machine would."""
    fresh_parliament.setitem(sys.modules, "pkg_resources", None)
    return fresh_parliament


def _fake_real_pkg_resources() -> ModuleType:
    """A stand-in for a genuine pkg_resources that records every call."""
    fake = ModuleType("pkg_resources")
    fake.calls = []

    def resource_filename(package: str, name: str) -> str:
        fake.calls.append((package, name))
        return str(importlib.resources.files(package) / name)

    fake.resource_filename = resource_filename
    return fake


class TestImportWithoutSetuptools:
    def test_parliament_loads_and_none_sentinel_is_restored(self, no_pkg_resources):
        linter = IAMLinter()

        assert linter._parliament_available is True
        assert "parliament" in sys.modules
        assert sys.modules["pkg_resources"] is None

    def test_absent_pkg_resources_stays_absent(self, fresh_parliament):
        fresh_parliament.delitem(sys.modules, "pkg_resources", raising=False)
        # A real pkg_resources on disk would be found by the import system,
        # so hide it with a finder that refuses that one name.
        fresh_parliament.setattr(sys, "meta_path", [_BlockPkgResources(), *sys.meta_path])

        linter = IAMLinter()

        assert linter._parliament_available is True
        assert "pkg_resources" not in sys.modules

    def test_loaded_module_still_works_after_cleanup(self, no_pkg_resources):
        parliament = IAMLinter._import_parliament()

        analyzed = parliament.analyze_policy_string(json.dumps(_statement("s3:*", "*")))

        assert [f.issue for f in analyzed.findings] == ["RESOURCE_STAR"]

    def test_import_is_cached_on_second_call(self, no_pkg_resources):
        first = IAMLinter._import_parliament()
        second = IAMLinter._import_parliament()

        assert first is second
        assert sys.modules["pkg_resources"] is None


class TestRealPkgResources:
    def test_real_module_is_used_and_left_alone(self, fresh_parliament):
        fake = _fake_real_pkg_resources()
        fresh_parliament.setitem(sys.modules, "pkg_resources", fake)

        linter = IAMLinter()

        assert linter._parliament_available is True
        assert sys.modules["pkg_resources"] is fake
        assert sys.modules["parliament"].pkg_resources is fake
        assert ("parliament", "iam_definition.json") in fake.calls
        assert ("parliament", "config.yaml") in fake.calls

    def test_stand_in_is_never_installed(self, fresh_parliament):
        fake = _fake_real_pkg_resources()
        fresh_parliament.setitem(sys.modules, "pkg_resources", fake)
        seen: list[object] = []
        original = fake.resource_filename

        def spy(package: str, name: str) -> str:
            seen.append(sys.modules["pkg_resources"])
            return original(package, name)

        fake.resource_filename = spy

        IAMLinter._import_parliament()

        assert seen and all(module is fake for module in seen)


class TestImportFailures:
    def test_parliament_missing_logs_and_disables(self, fresh_parliament, caplog):
        fresh_parliament.setitem(sys.modules, "parliament", None)

        with caplog.at_level(logging.WARNING, logger=LOGGER):
            linter = IAMLinter()

        assert linter._parliament_available is False
        assert "parliament not installed" in caplog.text

    def test_missing_parliament_still_runs_wildcard_checks(self, fresh_parliament):
        fresh_parliament.setitem(sys.modules, "parliament", None)
        linter = IAMLinter()

        findings = linter.analyze_policies([_policy_asset("admin", _statement("*", "*"))])

        assert {f.source_tool for f in findings} == {"cloudg-iam"}
        assert linter.failures == []

    def test_other_missing_dependency_is_not_available(self, no_pkg_resources, caplog):
        no_pkg_resources.setitem(sys.modules, "yaml", None)

        with caplog.at_level(logging.WARNING, logger=LOGGER):
            linter = IAMLinter()

        assert linter._parliament_available is False
        assert "parliament not installed" in caplog.text
        assert sys.modules["pkg_resources"] is None
        assert "parliament" not in sys.modules

    def test_other_missing_dependency_leaves_pkg_resources_absent(self, fresh_parliament):
        fresh_parliament.delitem(sys.modules, "pkg_resources", raising=False)
        fresh_parliament.setattr(sys, "meta_path", [_BlockPkgResources(), *sys.meta_path])
        fresh_parliament.setitem(sys.modules, "yaml", None)

        with pytest.raises(ModuleNotFoundError) as info:
            IAMLinter._import_parliament()

        assert info.value.name == "yaml"
        assert "pkg_resources" not in sys.modules

    def test_dependency_missing_before_pkg_resources_is_raised_as_is(self, fresh_parliament):
        fresh_parliament.setitem(sys.modules, "jsoncfg", None)
        fresh_parliament.setitem(sys.modules, "pkg_resources", None)

        with pytest.raises(ModuleNotFoundError) as info:
            IAMLinter._import_parliament()

        assert info.value.name == "jsoncfg"
        assert sys.modules["pkg_resources"] is None

    def test_policy_sentry_check_is_unaffected(self, no_pkg_resources):
        no_pkg_resources.setitem(sys.modules, "policy_sentry", None)

        linter = IAMLinter()

        assert linter._parliament_available is True
        assert linter._policy_sentry_available is False


class TestResourceFilename:
    @pytest.mark.parametrize("name", ["iam_definition.json", "config.yaml"])
    def test_points_at_parliament_data_files(self, name):
        path = IAMLinter._resource_filename("parliament", name)

        assert isinstance(path, str)
        assert Path(path).is_file()

    def test_missing_file_gives_a_path_that_does_not_exist(self):
        path = IAMLinter._resource_filename("parliament", "no-such-file.json")

        assert not Path(path).exists()

    def test_unknown_package_raises(self):
        with pytest.raises(ModuleNotFoundError):
            IAMLinter._resource_filename("cloudg_no_such_package_xyz", "x.json")


class TestAnalyzeWithoutSetuptools:
    def test_permissive_policies_produce_findings(self, no_pkg_resources):
        linter = IAMLinter()
        admin = _policy_asset("admin", _statement("*", "*"))
        s3_all = _policy_asset("s3-all", _statement("s3:*", "*"))

        findings = linter.analyze_policies([admin, s3_all])

        by_tool = {(f.resource_id, f.source_tool) for f in findings}
        assert ("policy-s3-all", "parliament") in by_tool
        assert ("policy-admin", "cloudg-iam") in by_tool
        parliament_titles = [f.title for f in findings if f.source_tool == "parliament"]
        assert any("RESOURCE_STAR" in t for t in parliament_titles)
        assert linter.failures == []

    def test_unknown_action_is_reported_by_parliament(self, no_pkg_resources):
        linter = IAMLinter()
        typo = _policy_asset("typo", _statement("s3:GetObjekt", "arn:aws:s3:::bucket/*"))

        findings = linter.analyze_policies([typo])

        assert any(f.source_tool == "parliament" and "UNKNOWN_ACTION" in f.title for f in findings)

    # A scalar "Statement" makes parliament raise. The wildcard check cannot
    # read it either, so these go straight to _lint_with_parliament.
    UNPARSEABLE = json.dumps({"Statement": "not-a-list"})

    def test_unparseable_policy_goes_through_failure_path(self, no_pkg_resources):
        linter = IAMLinter()
        broken = _policy_asset("broken", self.UNPARSEABLE)

        findings = linter._lint_with_parliament(self.UNPARSEABLE, broken)

        assert findings == []
        assert len(linter.failures) == 1
        assert isinstance(linter.failures[0], ScannerExecutionError)
        assert "broken" in str(linter.failures[0])
        assert linter.errors == []

    def test_unparseable_policy_raises_in_strict_mode(self, no_pkg_resources):
        linter = IAMLinter(strict=True)
        broken = _policy_asset("broken", self.UNPARSEABLE)

        with pytest.raises(ScannerExecutionError):
            linter._lint_with_parliament(self.UNPARSEABLE, broken)

    def test_malformed_json_is_a_parliament_finding(self, no_pkg_resources):
        linter = IAMLinter()

        findings = linter.analyze_policies([_policy_asset("garbled", "{not json")])

        assert [f.title for f in findings] == ["[Parliament] IAM policy issue: MALFORMED_JSON"]
        assert linter.failures == []

    def test_list_and_dict_details_become_text(self, no_pkg_resources):
        linter = IAMLinter()
        mismatch = _policy_asset("mismatch", _statement("s3:GetObject", "arn:aws:ec2:::x"))
        s3_all = _policy_asset("s3-all", _statement("s3:*", "*"))

        findings = linter.analyze_policies([mismatch, s3_all])

        by_issue = {
            f.title.rsplit(" ", 1)[-1]: f for f in findings if f.source_tool == "parliament"
        }
        assert "s3:GetObject" in by_issue["RESOURCE_MISMATCH"].description
        assert "s3:PutObject" in by_issue["RESOURCE_STAR"].description
        assert all(isinstance(f.description, str) and f.description for f in findings)

    def test_parliament_disappearing_later_is_a_failure_not_a_crash(self, no_pkg_resources):
        linter = IAMLinter()
        no_pkg_resources.setitem(sys.modules, "parliament", None)

        findings = linter.analyze_policies([_policy_asset("s3-all", _statement("s3:*", "*"))])

        assert {f.source_tool for f in findings} == {"cloudg-iam"}
        assert isinstance(linter.failures[0], ScannerExecutionError)
        assert sys.modules["pkg_resources"] is None


class _BlockPkgResources:
    """Import finder that makes ``pkg_resources`` look uninstalled."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname == "pkg_resources":
            raise ModuleNotFoundError("No module named 'pkg_resources'", name=fullname)
        return None
