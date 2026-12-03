"""ScoutSuiteScanner's constructor after its settings moved to keywords.

The first four arguments stay positional; timeout, env, regions and strict
are keyword-only settings declared in ScoutSuiteSettings. Every way the
scanner was built before must still work, and a misspelt setting must fail.
"""

from __future__ import annotations

import pytest

from cloudg.scanners.scoutsuite import ScoutSuiteScanner, ScoutSuiteSettings


@pytest.fixture
def make(tmp_path):
    """Build a scanner writing into tmp_path, so no temp dirs are left behind."""
    return lambda *args, **kw: ScoutSuiteScanner(*args, report_dir=str(tmp_path), **kw)


def test_defaults(monkeypatch, tmp_path):
    made = tmp_path / "scout"
    monkeypatch.setattr("tempfile.mkdtemp", lambda prefix: str(made))
    s = ScoutSuiteScanner()
    assert s._provider == "aws"
    assert s._profile is None
    assert s._report_dir == str(made)
    assert s._extra_args == []
    assert s._timeout_seconds == 3600
    assert s._env == {}
    assert s._regions == []
    assert s.strict is False


def test_every_setting_reaches_the_scanner(tmp_path):
    env = {"AWS_ACCESS_KEY_ID": "test-key-id"}
    s = ScoutSuiteScanner(
        provider="aws",
        profile="p",
        report_dir=str(tmp_path),
        extra_args=["--max-workers", "2"],
        timeout_seconds=12,
        env=env,
        regions=["eu-west-1", "us-east-1"],
        strict=True,
    )
    assert (s._provider, s._profile, s._report_dir) == ("aws", "p", str(tmp_path))
    assert s._extra_args == ["--max-workers", "2"]
    assert s._timeout_seconds == 12
    assert s._env == env and s._env is not env
    assert s._regions == ["eu-west-1", "us-east-1"]
    assert s.strict is True


def test_first_four_arguments_still_positional(tmp_path):
    s = ScoutSuiteScanner("azure", "prof", str(tmp_path), ["--x"])
    assert (s._provider, s._profile, s._report_dir, s._extra_args) == (
        "azure",
        "prof",
        str(tmp_path),
        ["--x"],
    )


def test_settings_cannot_be_positional():
    with pytest.raises(TypeError):
        ScoutSuiteScanner("aws", None, None, None, 60)


@pytest.mark.parametrize("bad", ["timeout", "region", "output_dir", "Strict"])
def test_unknown_setting_raises(bad):
    with pytest.raises(TypeError, match=bad):
        ScoutSuiteScanner(**{bad: 1})


def test_unknown_settings_listed_sorted():
    with pytest.raises(TypeError, match="a, b"):
        ScoutSuiteScanner(b=1, a=2)


@pytest.mark.parametrize(
    "regions, expected",
    [
        (None, []),
        ([], []),
        (["ALL"], []),
        (["all", " "], []),
        (["", "eu-west-1", "ALL"], ["eu-west-1"]),
    ],
)
def test_region_filtering_unchanged(make, regions, expected):
    assert make(regions=regions)._regions == expected


@pytest.mark.parametrize("env", [None, {}])
def test_empty_env_leaves_process_env_alone(make, env):
    assert make(env=env)._build_env() is None


def test_strict_is_coerced_to_bool(make):
    assert make(strict=1).strict is True  # type: ignore[arg-type]
    assert make(strict=0).strict is False  # type: ignore[arg-type]


def test_regions_and_extra_args_shape_the_command(tmp_path):
    cmd = ScoutSuiteScanner(
        profile="p", report_dir=str(tmp_path), regions=["eu-west-1"], extra_args=["--quiet"]
    )._build_command()
    assert cmd == [
        "scout",
        "aws",
        "--report-dir",
        str(tmp_path),
        "--no-browser",
        "--profile",
        "p",
        "--regions",
        "eu-west-1",
        "--quiet",
    ]


def test_settings_typeddict_lists_the_keyword_settings():
    assert ScoutSuiteSettings.__optional_keys__ == {"timeout_seconds", "env", "regions", "strict"}
    assert ScoutSuiteSettings.__required_keys__ == frozenset()
