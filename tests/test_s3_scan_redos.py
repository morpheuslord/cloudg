"""Regexes that read text cloudg did not write must not backtrack without bound.

Four places compiled or ran a regex whose running time grew with the square
of the input, or far faster:

- the ScoutSuite results parser (``cloudg ingest``, MCP ``ingest_reports``);
- the AWS IAM wildcard matcher (policy and resource names from the estate);
- the Azure action wildcard matcher (role and deny definitions);
- the APIM policy reader (policy XML from the estate).

Each test here pins one of them two ways: the new code gives exactly what the
old regex gave on thousands of generated inputs (the old regex is copied here
as the oracle), and a hostile input that took the old code seconds to hours
now finishes well under a second.
"""

from __future__ import annotations

import json
import random
import re
import time
from collections.abc import Callable
from typing import Any

import pytest

from cloudg.identity import _azure_inventory as azure_inventory
from cloudg.identity import aws_policy
from cloudg.inventory.azure_graph import apim
from cloudg.scanners import scoutsuite
from cloudg.scanners.scoutsuite import ScoutSuiteScanner

# The old code ran these inputs for seconds (ScoutSuite, APIM) to far longer
# (wildcards); the new code takes milliseconds.
FAST_ENOUGH_S = 1.0


def _timed(fn: Callable[[], Any]) -> tuple[Any, float]:
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def _strings(alphabet: list[str], count: int, max_len: int, seed: int) -> list[str]:
    """Deterministic random strings built from ``alphabet`` tokens."""
    rng = random.Random(seed)
    return [
        "".join(rng.choice(alphabet) for _ in range(rng.randint(0, max_len))) for _ in range(count)
    ]


# ── ScoutSuite results file ──────────────────────────────────────────────

_OLD_SCOUTSUITE_RE = re.compile(r"=\s*({.*})\s*;?\s*$", re.DOTALL)


def _old_results_json(content: str) -> str | None:
    match = _OLD_SCOUTSUITE_RE.search(content)
    return match.group(1) if match else None


@pytest.mark.parametrize(
    "content",
    [
        'scoutsuite_results =\n{"services": {}}\n',
        'scoutsuite_results = {"a": 1};',
        'scoutsuite_results={"a": {"b": "x=y"}} ;  \n',
        'var x = 1; scoutsuite_results = {"a": 1}',
        "scoutsuite_results = []",
        "scoutsuite_results = {",
        '{"no": "assignment"}',
        "",
        "= {}};;",
        "= {} ; ",
        "=\x1c{}\n",
    ],
)
def test_scoutsuite_extraction_matches_old_regex_on_known_files(content):
    assert scoutsuite._results_json(content) == _old_results_json(content)


def test_scoutsuite_extraction_matches_old_regex_on_generated_files():
    alphabet = ["=", "{", "}", ";", " ", "\n", "\t", "x", '"', " ", "\x1c", "={", "};"]
    for content in _strings(alphabet, 4000, 24, seed=1403):
        assert scoutsuite._results_json(content) == _old_results_json(content), repr(content)


def test_hostile_scoutsuite_file_is_read_in_linear_time(tmp_path):
    # 400 KB of "={" with no closing brace: the old search retried its
    # greedy ".*" from every "=" (about half a minute here, hours at 4 MB)
    report = tmp_path / "scoutsuite_results_aws.js"
    report.write_text("={" * 200_000)
    findings, took = _timed(lambda: ScoutSuiteScanner.parse_report(str(report)))
    assert findings == []
    assert took < FAST_ENOUGH_S


def test_scoutsuite_report_still_parses(tmp_path):
    data = {
        "services": {
            "s3": {
                "findings": {
                    "s3-bucket-no-encryption": {
                        "description": "Bucket = without encryption",
                        "level": "danger",
                        "flagged_items": 1,
                        "items": ["s3.buckets.b1.default_encryption"],
                    }
                }
            }
        }
    }
    report = tmp_path / "scoutsuite_results_aws.js"
    report.write_text("scoutsuite_results =\n" + json.dumps(data) + ";\n")
    findings = ScoutSuiteScanner.parse_report(str(report))
    assert [f.source_finding_id for f in findings] == ["s3-bucket-no-encryption"]


# ── AWS IAM wildcards ────────────────────────────────────────────────────


def _old_glob(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    parts = [".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern]
    return re.compile("".join(parts), re.DOTALL | (re.IGNORECASE if ignore_case else 0))


@pytest.mark.parametrize("ignore_case", [False, True])
def test_aws_glob_matches_what_the_old_regex_matched(ignore_case):
    patterns = _strings(["*", "?", "a", "b", "A", ":", "/", ".", "\n", "ab", "**"], 600, 8, 7)
    texts = _strings(["a", "b", "A", ":", "/", ".", "\n", "ab", "ba"], 60, 10, 11)
    for pattern in patterns:
        new = aws_policy._glob(pattern, ignore_case)
        old = _old_glob(pattern, ignore_case)
        for text in texts:
            assert bool(new.fullmatch(text)) == bool(old.fullmatch(text)), (pattern, text)


@pytest.mark.parametrize(
    ("pattern", "arn", "expected"),
    [
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/a/b.txt", True),
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::other/a", False),
        ("arn:aws:iam::*:role/app-?", "arn:aws:iam::111111111111:role/app-1", True),
        ("arn:aws:iam::*:role/app-?", "arn:aws:iam::111111111111:role/app-10", False),
        ("arn:aws:s3:::b.c", "arn:aws:s3:::bxc", False),
        ("*", "", True),
        ("", "", True),
        ("arn:*:s3:::*/*", "arn:aws:s3:::b/k", True),
        ("ARN:aws:s3:::*", "arn:aws:s3:::b", False),
    ],
)
def test_aws_arn_matching_is_unchanged(pattern, arn, expected):
    assert aws_policy.arn_matches(pattern, arn) is expected


def test_aws_action_matching_stays_case_insensitive():
    assert aws_policy._action_pattern_matches("S3:Get*", "s3:GetObject")
    assert not aws_policy._action_pattern_matches("s3:Put*", "s3:GetObject")


@pytest.mark.parametrize(
    "pattern",
    [
        "arn:aws:s3:::" + "*" * 40 + "z",
        "arn:aws:s3:::" + "*a" * 40 + "*z",
        "arn:aws:s3:::" + "*a?" * 30 + "*z",
    ],
)
def test_hostile_aws_wildcard_matches_in_bounded_time(pattern):
    # A bucket name and a bucket policy are both chosen by whoever may
    # write them; the old ".*" per "*" took minutes from about ten of them
    arn = "arn:aws:s3:::" + "a" * 5_000
    matched, took = _timed(lambda: aws_policy.arn_matches(pattern, arn))
    assert matched is False
    assert took < FAST_ENOUGH_S


# ── Azure action wildcards ───────────────────────────────────────────────


def _old_azure_pattern(action: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(p) for p in action.lower().split("*")) + "$")


def test_azure_pattern_matches_what_the_old_regex_matched():
    actions = _strings(["*", "a", "B", "/", ".", "\n", "ab", "**", "?"], 600, 8, 21)
    targets = _strings(["a", "b", "/", ".", "\n", "ab", "?"], 60, 10, 23)
    for action in actions:
        new = azure_inventory._pattern(action)
        old = _old_azure_pattern(action)
        for target in targets:
            assert bool(new.match(target)) == bool(old.match(target)), (action, target)


@pytest.mark.parametrize(
    ("allowed", "denied", "action", "expected"),
    [
        (["*"], [], "microsoft.compute/virtualmachines/write", True),
        (["Microsoft.Compute/*/read"], [], "microsoft.compute/disks/read", True),
        (["Microsoft.Compute/*/read"], [], "microsoft.compute/disks/write", False),
        (
            ["*"],
            ["Microsoft.Authorization/*"],
            "microsoft.authorization/roleassignments/write",
            False,
        ),
        (["*/read"], [], "microsoft.storage/storageaccounts/read", True),
        ([], [], "microsoft.storage/storageaccounts/read", False),
    ],
)
def test_azure_permits_is_unchanged(allowed, denied, action, expected):
    assert azure_inventory._permits(allowed, denied, action) is expected


@pytest.mark.parametrize("action", ["*" * 40 + "z", "Microsoft." + "*" * 30 + "x"])
def test_hostile_azure_action_matches_in_bounded_time(action):
    # Ten "*" in a row took about two minutes against one action before
    target = "microsoft.authorization/roleassignments/write"
    permitted, took = _timed(lambda: azure_inventory._permits([action], [], target))
    assert permitted is False
    assert took < FAST_ENOUGH_S


# ── APIM policy XML ──────────────────────────────────────────────────────

_OLD_JWT_RE = re.compile(r"<validate-(jwt|azure-ad-token)\b(.*?)(?:/>|</validate-\1>)", re.S | re.I)
_OLD_ATTR_RE = re.compile(r'([a-zA-Z-]+)\s*=\s*"([^"]*)"')
_OLD_BACKEND_RE = re.compile(r"<set-backend-service\b([^>]*)>", re.I)
_OLD_SEND_RE = re.compile(r"<send-request\b.*?<set-url>\s*([^<\s]+)\s*</set-url>", re.S | re.I)

_XML_TOKENS = [
    "<validate-jwt",
    "<VALIDATE-JWT",
    "<validate-azure-ad-token",
    "<validate-jwtx",
    "</validate-jwt>",
    "</Validate-Azure-AD-Token>",
    "/>",
    ">",
    " ",
    "\n",
    'header-name="x"',
    'url="https://h/"',
    "<set-backend-service",
    'backend-id="b"',
    "<send-request",
    "<set-url>",
    "</set-url>",
    "https://api.example.com/v1",
    "a",
    "-",
    "=",
    '"',
]


def test_apim_readers_match_what_the_old_regexes_found():
    for xml in _strings(_XML_TOKENS, 4000, 14, seed=31):
        assert apim._jwt_blocks(xml) == _OLD_JWT_RE.findall(xml), repr(xml)
        assert apim._backend_tags(xml) == _OLD_BACKEND_RE.findall(xml), repr(xml)
        assert apim._send_urls(xml) == _OLD_SEND_RE.findall(xml), repr(xml)
        assert apim._ATTR_RE.findall(xml) == _OLD_ATTR_RE.findall(xml), repr(xml)


def test_apim_policy_is_read_as_before():
    xml = (
        "<policies><inbound>"
        '<validate-jwt header-name="Authorization">'
        '<openid-config url="https://login.microsoftonline.com/t/v2.0/.well-known/x" />'
        "</validate-jwt>"
        '<validate-azure-ad-token tenant-id="t1" />'
        '<set-backend-service backend-id="orders" />'
        '<send-request mode="new"><set-url>https://audit.example.com/log</set-url></send-request>'
        "</inbound></policies>"
    )
    blocks = apim._jwt_blocks(xml)
    assert [kind for kind, _ in blocks] == ["jwt", "azure-ad-token"]
    assert apim._attrs(blocks[0][1].split(">", 1)[0]) == {"header-name": "Authorization"}
    assert apim._attrs(apim._backend_tags(xml)[0]) == {"backend-id": "orders"}
    assert apim._send_urls(xml) == ["https://audit.example.com/log"]


@pytest.mark.parametrize(
    ("reader", "xml"),
    [
        (apim._jwt_blocks, "<validate-jwt " * 14_000),
        (apim._jwt_blocks, "<validate-jwt " * 14_000 + "</validate-azure-ad-token>"),
        (apim._send_urls, "<send-request " * 14_000),
        (apim._backend_tags, "<set-backend-service " * 9_000),
        (apim._attrs, "a" * 60_000),
    ],
    ids=["jwt", "jwt-other-closer", "send-request", "set-backend-service", "attributes"],
)
def test_hostile_apim_policy_is_read_in_bounded_time(reader, xml):
    # Each reader used to retry from every opening tag (or every letter) to
    # the end of the policy: seconds to minutes at the 200 000 character cap
    found, took = _timed(lambda: reader(xml[: apim._MAX_POLICY_CHARS]))
    assert not found
    assert took < FAST_ENOUGH_S
