
"""Tests for the bundled policy pack and the mcp_guard.pack module.

Every rule in the pack is exercised: it must load, carry a verifiable source,
a valid severity and a valid action.  Every enforceable rule must be covered by
at least one trigger vector and one allow vector in corpus.json.  Every
advisory rule must be refused by the evaluator rather than silently allowed.
"""

from __future__ import annotations

import ast
import fnmatch
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from mcp_guard import pack as pk

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORPUS = json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))["vectors"]

DOCUMENT = pk.load_pack_document()
RULES = pk.load_pack()
BY_ID = pk.rules_by_id(RULES)
ENFORCEABLE = [rule for rule in RULES if rule["kind"] == "enforceable"]
ADVISORY = [rule for rule in RULES if rule["kind"] == "advisory"]


# ---------------------------------------------------------------------------
# loading and validation
# ---------------------------------------------------------------------------


def test_bundled_pack_loads_and_validates():
    assert RULES, "the bundled pack carries no rules"
    pk.validate_pack()
    pk.validate_pack(DOCUMENT)
    pk.validate_pack(RULES)


def test_document_shape():
    assert DOCUMENT["pack"] == "mcp-guard-policy-pack"
    assert DOCUMENT["rules"] == RULES


def test_pack_is_read_without_pyyaml():
    """The module must not import PyYAML, directly or indirectly."""
    tree = ast.parse(Path(pk.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    assert "yaml" not in imported


def test_pack_import_does_not_load_pyyaml():
    """In a fresh interpreter, importing the pack leaves PyYAML unimported."""
    source_root = str(Path(pk.__file__).resolve().parents[1])
    program = (
        "import sys; sys.path.insert(0, %r);"
        "import mcp_guard.pack as pack;"
        "pack.load_pack();"
        "assert 'yaml' not in sys.modules, 'PyYAML was imported'"
    ) % source_root
    result = subprocess.run(
        [sys.executable, "-c", program],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_missing_pack_raises_pack_error(tmp_path):
    with pytest.raises(pk.PackError):
        pk.load_pack(tmp_path / "no-such-pack.yaml")


def _rule(**over):
    rule = {
        "id": "MGP-999",
        "kind": "enforceable",
        "title": "A rule",
        "severity": "low",
        "action": "block",
        "description": "d",
        "remediation": "r",
        "message": "m",
        "match": {"field": "x", "equals": 1},
        "origin": {"pack": "sdk", "id": "guard-x", "finding": "TS-00"},
        "source": [
            {
                "repo": "modelcontextprotocol/typescript-sdk",
                "commit": "1e608caeb5130b2ad0fa067c84b26a038c1c6e36",
                "citations": ["packages/server/src/server/mcp.ts:89"],
            }
        ],
    }
    rule.update(over)
    return rule


@pytest.mark.parametrize(
    "over",
    [
        {"id": "MGP-998", "source": []},
        {"source": [{"repo": "r", "commit": "abc", "citations": []}]},
        {"source": [{"repo": "r", "commit": "abc", "citations": ["no-line-here"]}]},
        {"source": [{"repo": "r", "commit": "not-a-commit", "citations": ["a/b.ts:1"]}]},
        {"severity": "critical"},
        {"action": "explode"},
        {"kind": "unknown"},
        {"match": {}},
        {"match": {"field": "x", "not_an_operator": 1}},
        {"origin": {"pack": "sdk"}},
        {"merged_from": ["no-colon"]},
    ],
)
def test_invalid_rule_is_refused(over):
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(**over)])


def test_duplicate_id_is_refused():
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(), _rule()])


def test_advisory_rule_with_match_is_refused():
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(kind="advisory", action="audit")])


def test_enforceable_rule_with_audit_action_is_refused():
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(action="audit")])


# ---------------------------------------------------------------------------
# every rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(BY_ID), ids=sorted(BY_ID))
def test_rule_is_well_formed(rule_id):
    rule = BY_ID[rule_id]
    assert rule["id"] == rule_id
    assert rule["kind"] in pk.KINDS
    assert rule["severity"] in pk.SEVERITIES
    assert rule["action"] in pk.ACTIONS
    assert rule["title"].strip()
    assert rule["description"].strip()
    assert rule["remediation"].strip()
    assert rule["origin"]["pack"] and rule["origin"]["id"]
    sources = rule["source"]
    assert isinstance(sources, list) and sources
    for entry in sources:
        assert entry["repo"].strip()
        assert len(entry["commit"]) >= 7
        assert entry["citations"], "a source must cite at least one file:line"
        for citation in entry["citations"]:
            assert ":" in citation
    if rule["kind"] == "enforceable":
        assert rule["action"] in pk.ENFORCEABLE_ACTIONS
        assert rule["match"] and rule["message"]
    else:
        assert rule["action"] == pk.ADVISORY_ACTION
        assert "match" not in rule


def test_pack_has_both_kinds():
    assert ENFORCEABLE and ADVISORY


# ---------------------------------------------------------------------------
# the corpus
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector", CORPUS, ids=[v["id"] for v in CORPUS])
def test_corpus_vector(vector):
    rule = BY_ID[vector["rule"]]
    assert rule["kind"] == "enforceable"
    assert pk.evaluate_rule(rule, vector["input"]) == vector["expected"]


def test_corpus_ids_are_unique():
    ids = [vector["id"] for vector in CORPUS]
    assert len(ids) == len(set(ids))


def test_corpus_references_only_existing_rules():
    referenced = {vector["rule"] for vector in CORPUS}
    assert referenced <= set(BY_ID)
    assert referenced == {rule["id"] for rule in ENFORCEABLE}


def test_every_enforceable_rule_has_a_trigger_and_an_allow_vector():
    for rule in ENFORCEABLE:
        expected = {v["expected"] for v in CORPUS if v["rule"] == rule["id"]}
        assert "allow" in expected, rule["id"]
        assert expected - {"allow"}, rule["id"]


def test_every_merged_rule_keeps_its_origins():
    merged = [rule for rule in RULES if rule.get("merged_from")]
    assert merged
    for rule in merged:
        for entry in rule["merged_from"]:
            origin_pack, origin_id = entry.split(":", 1)
            assert origin_pack and origin_id


# ---------------------------------------------------------------------------
# advisory rules are never silently allowed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule", ADVISORY, ids=[rule["id"] for rule in ADVISORY]
)
def test_advisory_rule_is_refused_by_the_evaluator(rule):
    event = {"transport": {"type": "stdio"}}
    with pytest.raises(pk.AdvisoryRuleError):
        pk.evaluate_rule(rule, event)
    assert pk.evaluate_rule(rule, event, on_advisory="marker") == pk.ADVISORY
    assert pk.ADVISORY != pk.ALLOW


def test_evaluate_all_refuses_advisory_rules_by_default():
    with pytest.raises(pk.AdvisoryRuleError):
        pk.evaluate_all(RULES, {})


def test_evaluate_all_can_mark_or_skip_advisory_rules():
    marked = pk.evaluate_all(RULES, {}, on_advisory="marker")
    advisory_ids = {entry["id"] for entry in marked if entry["action"] == pk.ADVISORY}
    assert advisory_ids == {rule["id"] for rule in ADVISORY}

    skipped = pk.evaluate_all(RULES, {}, on_advisory="skip")
    assert all(entry["kind"] == "enforceable" for entry in skipped)


def test_evaluate_all_reports_matches_only():
    rule = BY_ID["MGP-001"]
    event = {"tool_result": {"serialized_bytes": 4}}
    assert pk.evaluate_all([rule], event) == []
    event = {"tool_result": {"serialized_bytes": 4 * 1024 * 1024}}
    findings = pk.evaluate_all([rule], event)
    assert [entry["id"] for entry in findings] == ["MGP-001"]
    assert findings[0]["action"] == rule["action"]


def test_unknown_advisory_mode_is_refused():
    with pytest.raises(pk.PackError):
        pk.evaluate_rule(ADVISORY[0], {}, on_advisory="whatever")


# ---------------------------------------------------------------------------
# evaluator behaviour
# ---------------------------------------------------------------------------


def test_get_field_resolves_and_misses():
    assert pk.get_field({"a": {"b": 1}}, "a.b") == 1
    assert pk.get_field({"a": {}}, "a.b") is None
    assert pk.get_field({"a": 1}, "a.b") is None


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://127.0.0.1:9000/x", True),
        ("https://localhost/x", True),
        ("http://app.localhost/x", True),
        ("https://mcp.example/x", False),
        ("not-a-url", False),
        (None, False),
    ],
)
def test_is_loopback_url(url, expected):
    assert pk.is_loopback_url(url) is expected


def test_nested_combinators():
    rule = _rule(
        match={
            "any": [
                {"all": [{"field": "a", "equals": 1}, {"field": "b", "equals": 2}]},
                {"field": "c", "equals": 3},
            ]
        }
    )
    assert pk.evaluate_rule(rule, {"a": 1, "b": 2}) == "block"
    assert pk.evaluate_rule(rule, {"c": 3}) == "block"
    assert pk.evaluate_rule(rule, {"a": 1, "b": 3}) == pk.ALLOW


def test_unsupported_operator_raises_at_evaluation():
    rule = _rule(match={"field": "x", "equals": 1, "bogus": 2})
    with pytest.raises(pk.PackError):
        pk.evaluate_rule(rule, {"x": 1})


def test_worst_action_ranks_block_first():
    assert pk.worst_action(["warn", "block", "redact"]) == "block"
    assert pk.worst_action(["warn", "redact"]) == "redact"
    assert pk.worst_action([]) == pk.ALLOW


# ---------------------------------------------------------------------------
# meta tests
# ---------------------------------------------------------------------------


def test_no_duplicate_rule_ids():
    ids = [rule["id"] for rule in RULES]
    assert len(ids) == len(set(ids))


def test_no_duplicate_citations_across_rules():
    owner = {}
    for rule in RULES:
        for entry in rule["source"]:
            for citation in entry["citations"]:
                assert citation not in owner, (
                    f"{citation} is cited by {owner.get(citation)} and {rule['id']}"
                )
                owner[citation] = rule["id"]


def test_pack_file_is_package_data():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = pyproject["tool"]["setuptools"]["package-data"]["mcp_guard"]
    assert any(pattern.endswith("*.yaml") for pattern in patterns)
    assert pk.pack_path().name == "mcp-guard-pack.yaml"
    assert pk.pack_path().is_file()
    relative = pk.pack_path().relative_to(Path(pk.__file__).resolve().parent)
    assert any(
        fnmatch.fnmatch(relative.as_posix(), pattern) for pattern in patterns
    ), f"{relative.as_posix()} is not matched by any package-data pattern"


def test_manifest_ships_the_pack():
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "src/mcp_guard/data" in manifest


def test_corpus_file_is_inside_the_repository():
    assert (HERE / "corpus.json").is_file()
    assert ROOT in (HERE / "corpus.json").resolve().parents


# ---------------------------------------------------------------------------
# the evaluator fails closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example?.localhost/x",
        "http://evil.example#.localhost",
        "http://evil.example\\.localhost/x",
        "http://127.0.0.1@evil-host/x",
        "http://evil.example:9000/?next=http://localhost",
        "http:///x",
        "http://localhost\n/../evil.example",
        "ftp://localhost/x",
        "javascript:localhost",
        "",
        "http://localhost:99999/x",
        "http://127.0.0.1:notaport/x",
        "http://localhost\x85/x",
        "http://localhost:65536/x",
    ],
)
def test_is_loopback_url_refuses_an_authority_trick(url):
    assert pk.is_loopback_url(url) is False


@pytest.mark.parametrize(
    "url",
    [
        "HTTP://localhost/x",
        "https://LOCALHOST:9000/x",
        "http://[::1]:9000/x",
        "http://127.0.0.1:9000/x",
        "http://app.localhost/x",
        "http://127.0.0.1:9000@127.0.0.1/x",
    ],
)
def test_is_loopback_url_reads_a_real_loopback_authority(url):
    assert pk.is_loopback_url(url) is True


def test_not_in_allowlist_field_fails_closed():
    condition = {
        "field": "http.origin.hostname",
        "not_in_allowlist_field": "transport.allowed_origin_hostnames",
    }
    origin = {"http": {"origin": {"hostname": "mcp.example"}}}
    # A string is not an allowlist: membership must not become a substring test.
    assert (
        pk.condition_matches(
            condition,
            {**origin, "transport": {"allowed_origin_hostnames": "mcp.example"}},
        )
        is True
    )
    # A missing allowlist proves nothing, and no other field may stand in.
    assert pk.condition_matches(condition, origin) is True
    assert (
        pk.condition_matches(
            condition,
            {**origin, "transport": {"allowed_origin_hostnames": None}},
        )
        is True
    )
    # A real allowlist still decides.
    assert (
        pk.condition_matches(
            condition,
            {**origin, "transport": {"allowed_origin_hostnames": ["mcp.example"]}},
        )
        is False
    )


def test_not_equal_field_treats_two_missing_values_as_different():
    condition = {"field": "a.x", "not_equal_field": "b.y"}
    assert pk.condition_matches(condition, {}) is True
    assert pk.condition_matches(condition, {"a": {"x": "1"}}) is True
    assert pk.condition_matches(condition, {"b": {"y": "1"}}) is True
    assert pk.condition_matches(condition, {"a": {"x": "1"}, "b": {"y": "1"}}) is False
    # Empty strings are not identifiers either.
    assert pk.condition_matches(condition, {"a": {"x": ""}, "b": {"y": ""}}) is True
    assert pk.condition_matches(condition, {"a": {"x": ""}, "b": {"y": "1"}}) is True
    assert pk.condition_matches(condition, {"a": {"x": "1"}, "b": {"y": ""}}) is True


def test_scheme_not_in_ignores_case():
    condition = {"field": "url", "scheme_not_in": ["https"]}
    assert pk.condition_matches(condition, {"url": "HTTPS://as.example/token"}) is False
    assert pk.condition_matches(condition, {"url": "http://as.example/token"}) is True


def test_matches_regex_is_checked_at_load():
    pk.validate_pack([_rule(match={"field": "x", "matches_regex": "a+b"})])
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(match={"field": "x", "matches_regex": "("})])
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(match={"field": "x", "matches_regex": "(a+)+b"})])
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(match={"field": "x", "matches_regex": 5})])


def test_matches_regex_input_is_bounded():
    condition = {"field": "text", "matches_regex": "needle"}
    assert pk.condition_matches(condition, {"text": "needle"}) is True
    assert pk.condition_matches(condition, {"text": "hay"}) is False
    # An oversize value is not scanned; it holds, so length cannot step around
    # the check.
    assert pk.condition_matches(condition, {"text": "hay" * 5000}) is True


@pytest.mark.parametrize(
    "match",
    [
        {"all": [{"field": "x", "equals": 1}], "any": [{"field": "y", "equals": 2}]},
        {"all": [{"field": "x", "equals": 1}], "field": "y", "equals": 2},
        {"field": "x"},
        {"unless_loopback": True},
        {"field": "x", "unless_loopback": True},
        {"all": []},
        {"any": []},
        {"field": "x", "scheme_not_in": []},
        {"field": "x", "scheme_not_in": ["https", 1]},
        {"field": "x", "greater_than": True},
        {"field": "x", "greater_than": "3"},
        {"field": "x", "not_equal_field": ""},
        {"field": "x", "not_in_allowlist_field": 7},
        {"field": "x", "keys_intersect": [[]]},
        {"field": "x", "not_loopback": "yes"},
        {"field": "x", "host_not_loopback": 1},
        {"field": "x", "not_loopback": False},
        {"field": "x", "host_not_loopback": False},
        {"field": "x", "present": "yes"},
    ],
)
def test_match_shape_is_strict(match):
    with pytest.raises(pk.PackError):
        pk.validate_pack([_rule(match=match)])


def test_match_matches_refuses_an_empty_block():
    for match in ({}, {"all": []}, {"any": []}):
        with pytest.raises(pk.PackError):
            pk.match_matches(match, {})


@pytest.mark.parametrize(
    "value,expected",
    [
        ("127.0.0.1", False),
        ("127.0.0.1:8080", False),
        ("LOCALHOST", False),
        ("[::1]", False),
        ("app.localhost", False),
        ("0.0.0.0", True),
        ("10.0.0.5", True),
        (None, True),
    ],
)
def test_not_loopback_normalises_the_host(value, expected):
    condition = {"field": "server.bind", "not_loopback": True}
    assert pk.condition_matches(condition, {"server": {"bind": value}}) is expected


def test_loopback_operators_require_a_true_operand():
    bind = {"server": {"bind": "127.0.0.1"}}
    assert pk.condition_matches({"field": "server.bind", "not_loopback": True}, bind) is False
    discovery = {"oauth": {"discovery": {"scheme": "http", "host_is_loopback": True}}}
    field = "oauth.discovery.scheme"
    assert pk.condition_matches({"field": field, "host_not_loopback": True}, discovery) is False
    for match in (
        {"field": "server.bind", "not_loopback": False},
        {"field": field, "host_not_loopback": False},
    ):
        with pytest.raises(pk.PackError):
            pk.validate_pack([_rule(match=match)])


def test_worst_action_never_reports_advisory_as_allow():
    assert pk.worst_action([pk.ADVISORY]) == pk.ADVISORY
    assert pk.worst_action([pk.ADVISORY, "warn"]) == "warn"
    assert pk.worst_action([pk.ADVISORY, "block"]) == "block"
    assert pk.worst_action([]) == pk.ALLOW
    with pytest.raises(pk.PackError):
        pk.worst_action(["audit"])


def test_worst_action_over_the_advisory_markers():
    actions = [
        pk.evaluate_rule(rule, {}, on_advisory="marker") for rule in ADVISORY
    ]
    assert set(actions) == {pk.ADVISORY}
    assert pk.worst_action(actions) == pk.ADVISORY


def test_merged_rules_stay_inside_their_own_scope():
    rule = BY_ID["MGP-003"]
    # The Python branch is scoped to an HTTP transport, and to the TypeScript
    # control not being proven on.
    assert (
        pk.evaluate_rule(
            rule, {"transport": {"type": "stdio", "host_origin_validation": {"enabled": False}}}
        )
        == pk.ALLOW
    )
    assert (
        pk.evaluate_rule(
            rule, {"transport": {"type": "streamable_http", "host_origin_validation": {"enabled": True}}}
        )
        == pk.ALLOW
    )
    assert (
        pk.evaluate_rule(
            rule, {"transport": {"type": "streamable_http", "dns_rebinding_protection": False}}
        )
        == "block"
    )

    audience = BY_ID["MGP-006"]
    # A server-configuration event is not a token event.
    assert (
        pk.evaluate_rule(
            audience,
            {"server": {"bearer_auth": {"expected_resource": "https://mcp.example"}, "bind": "0.0.0.0"}},
        )
        == pk.ALLOW
    )
    # A token minted for another resource is refused.
    assert (
        pk.evaluate_rule(
            audience,
            {
                "server": {"bearer_auth": {"expected_resource": "https://mcp.example"}},
                "auth_info": {"resource": "https://other.example"},
            },
        )
        == "block"
    )


def test_pack_rules_cover_the_shapes_the_reviewer_named():
    # MGP-004 reads PATH in stdio.env as well as in stdio.env_overrides.
    assert pk.evaluate_rule(BY_ID["MGP-004"], {"stdio": {"env": {"PATH": "/usr/bin"}}}) == "block"
    assert pk.evaluate_rule(BY_ID["MGP-004"], {"stdio": {"env_overrides": ["LD_PRELOAD"]}}) == "block"
    assert (
        pk.evaluate_rule(
            BY_ID["MGP-004"], {"stdio": {"env": {"HOME": "/tmp"}, "env_overrides": ["HOME"]}}
        )
        == pk.ALLOW
    )
    # MGP-018 refuses every non-HTTPS redirect scheme, loopback excepted.
    for scheme in ("javascript", "data", "file", "HTTP"):
        assert (
            pk.evaluate_rule(
                BY_ID["MGP-018"],
                {"dcr": {"redirect_uri": {"scheme": scheme, "host_is_loopback": False}}},
            )
            == "block"
        )
    assert (
        pk.evaluate_rule(
            BY_ID["MGP-018"],
            {"dcr": {"redirect_uri": {"scheme": "http", "host_is_loopback": True}}},
        )
        == pk.ALLOW
    )
    # MGP-019 and MGP-022 fail closed when the flag is omitted.
    assert pk.evaluate_rule(BY_ID["MGP-019"], {"transport": {"parsed_body_supplied": True}}) == "block"
    for path in ("/revoke", "/.well-known/oauth-authorization-server"):
        assert pk.evaluate_rule(BY_ID["MGP-022"], {"route": {"path": path}}) == "warn"
    # MGP-023 reads a list-typed wildcard as a wildcard.
    assert (
        pk.evaluate_rule(BY_ID["MGP-023"], {"route": {"path": "/token", "cors_allow_origins": ["*"]}})
        == "block"
    )
    assert (
        pk.evaluate_rule(
            BY_ID["MGP-023"],
            {"route": {"path": "/token", "cors_allow_origins": ["https://app.example"]}},
        )
        == pk.ALLOW
    )


def test_host_not_loopback_does_not_trust_the_flag_over_a_url_or_a_non_http_scheme():
    field = "dcr.redirect_uri.scheme"
    condition = {"field": field, "scheme_not_in": ["https"], "host_not_loopback": True}
    # A file/javascript/ftp URI is not exempted by a loopback flag.
    for scheme in ("file", "javascript", "ftp"):
        event = {"dcr": {"redirect_uri": {"scheme": scheme, "host_is_loopback": True}}}
        assert pk.condition_matches(condition, event) is True
        assert pk.evaluate_rule(BY_ID["MGP-018"], event) == "block"
    # A spoofed flag plus a remote URL is not loopback.
    spoofed = {
        "dcr": {
            "redirect_uri": {
                "scheme": "http",
                "host_is_loopback": True,
                "url": "http://evil.com?.localhost/cb",
            }
        }
    }
    assert pk.condition_matches(condition, spoofed) is True
    assert pk.evaluate_rule(BY_ID["MGP-018"], spoofed) == "block"
    # A missing scheme on a present redirect_uri must not pass.
    missing = {"dcr": {"redirect_uri": {"fragment_present": False, "host_is_loopback": True}}}
    assert pk.condition_matches(condition, missing) is True
    assert pk.evaluate_rule(BY_ID["MGP-018"], missing) == "block"
    # A genuine HTTP loopback flag is still exempted.
    ok = {"dcr": {"redirect_uri": {"scheme": "HTTP", "host_is_loopback": True}}}
    assert pk.condition_matches(condition, ok) is False
    assert pk.evaluate_rule(BY_ID["MGP-018"], ok) == pk.ALLOW


def test_mgp009_blocks_non_https_schemes_regardless_of_case():
    base = {
        "oauth": {
            "metadata": {
                "endpoint_origin": "https://as.example",
                "issuer_origin": "https://as.example",
            },
            "discovery": {"host_is_loopback": False},
        }
    }
    for scheme in ("HTTP", "ftp", "javascript", None):
        event = {
            "oauth": {
                "metadata": base["oauth"]["metadata"],
                "discovery": {"scheme": scheme, "host_is_loopback": False}
                if scheme is not None
                else {"host_is_loopback": False},
            }
        }
        assert pk.evaluate_rule(BY_ID["MGP-009"], event) == "block"
    https = {
        "oauth": {
            "metadata": base["oauth"]["metadata"],
            "discovery": {"scheme": "HTTPS", "host_is_loopback": False},
        }
    }
    assert pk.evaluate_rule(BY_ID["MGP-009"], https) == pk.ALLOW


# ---------------------------------------------------------------------------
# descriptions
# ---------------------------------------------------------------------------

_FINDING_ID = re.compile(r"F-\d{3}-\d{2}")


@pytest.mark.parametrize("rule", RULES, ids=[rule["id"] for rule in RULES])
def test_description_is_a_complete_paragraph(rule):
    description = rule["description"]
    assert description.strip() == description
    assert description.endswith((".", "!", "?")), rule["id"]
    assert "..." not in description, rule["id"]
    assert not _FINDING_ID.search(description), rule["id"]
    assert "in this session" not in description, rule["id"]
