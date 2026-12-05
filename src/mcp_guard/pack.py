"""Load, validate and evaluate the bundled mcp-guard policy pack.

The pack is one YAML document that ships as package data.  It is read with
mcp_guard.yamlmini, the in-tree standard-library reader, because the core
package has no runtime dependencies: PyYAML is never imported here.

Two kinds of rule live in the pack, and the difference is deliberate:

``kind: enforceable``
    The rule carries a machine ``match`` block and is evaluated against an
    event.  A matching rule yields its action (``block``, ``warn``,
    ``redact`` or ``deny``); a rule that does not match yields ``allow``.

``kind: advisory``
    The rule records an audit finding against third-party MCP code at a
    pinned commit.  It has no machine match, so it cannot be evaluated:
    :func:`evaluate_rule` raises :class:`AdvisoryRuleError`, or returns the
    distinct :data:`ADVISORY` marker when the caller asks for it.  It never
    returns ``allow``, because "the guard did not look" must never be
    spelled the same way as "the guard looked and found nothing".

Every rule carries provenance: an ``origin`` (the pack and identifier it
came from), a ``source`` list (repository, pinned commit and at least one
``file:line`` citation) and, when rules were merged, a ``merged_from`` list
naming the identifiers that were folded into it.  A rule without a
verifiable source is invalid.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

from .redos import DEFAULT_MAX_REGEX_INPUT, check_pattern
from .yamlmini import YAMLError, safe_load

__all__ = [
    "ADVISORY",
    "ALLOW",
    "ACTIONS",
    "ADVISORY_ACTION",
    "ENFORCEABLE_ACTIONS",
    "KINDS",
    "SEVERITIES",
    "OPERATORS",
    "PackError",
    "AdvisoryRuleError",
    "pack_path",
    "load_pack",
    "load_pack_document",
    "validate_pack",
    "rules_by_id",
    "get_field",
    "is_loopback_url",
    "condition_matches",
    "match_matches",
    "evaluate_rule",
    "evaluate_all",
    "worst_action",
]

#: The verdict of a rule that did not match the event.
ALLOW = "allow"

#: The marker returned for an advisory rule when the caller opts into it.
ADVISORY = "advisory"

#: The rule kinds the pack understands.
KINDS = ("enforceable", "advisory")

#: The severity scale, shared with the rest of the product.
SEVERITIES = ("low", "medium", "high")

#: The actions an enforceable rule may carry.
ENFORCEABLE_ACTIONS = ("block", "warn", "redact", "deny")

#: The only action an advisory rule may carry: it is an audit record.
ADVISORY_ACTION = "audit"

#: Every action a rule may carry.
ACTIONS = ENFORCEABLE_ACTIONS + (ADVISORY_ACTION,)

#: The condition operators the evaluator supports.
OPERATORS = (
    "present",
    "equals",
    "not_equals",
    "in",
    "scheme_not_in",
    "unless_loopback",
    "not_equal_field",
    "not_in_allowlist_field",
    "greater_than",
    "matches_regex",
    "keys_intersect",
    "contains",
    "host_not_loopback",
    "not_loopback",
)

#: The combinators a ``match`` block may use.
COMBINATORS = ("all", "any")

#: Fields every rule must carry.
REQUIRED_RULE_FIELDS = (
    "id",
    "kind",
    "title",
    "severity",
    "action",
    "description",
    "remediation",
    "origin",
    "source",
)

#: Fields every source entry must carry.
REQUIRED_SOURCE_FIELDS = ("repo", "commit", "citations")

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_CITATION_RE = re.compile(r"^[^\s:]+\.[A-Za-z0-9]+:\d+(?:-\d+)?$")

#: The operators that only qualify another operator on the same leaf.
MODIFIER_OPERATORS = ("unless_loopback",)

#: The operators that decide a leaf condition on their own.
PRIMARY_OPERATORS = tuple(
    name for name in OPERATORS if name not in MODIFIER_OPERATORS
)

#: The actions :func:`worst_action` ranks, most severe first.
ACTION_ORDER = ("block", "deny", "redact", "warn")

#: Every value :func:`worst_action` accepts.
RANKABLE_ACTIONS = ACTION_ORDER + (ALLOW, ADVISORY)


class PackError(ValueError):
    """Raised when a pack cannot be read, is invalid, or cannot be evaluated."""


class AdvisoryRuleError(PackError):
    """Raised when an advisory rule is handed to the evaluator.

    An advisory rule is an audit finding against third-party code.  It has no
    machine match, so there is nothing to evaluate; refusing loudly is the
    only honest answer.
    """


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------


def pack_path() -> Path:
    """The path of the pack bundled with the package."""
    return Path(__file__).resolve().parent / "data" / "pack" / "mcp-guard-pack.yaml"


def load_pack_document(path: str | Path | None = None) -> dict:
    """Read a pack document and return it as plain Python objects.

    Args:
        path: the pack to read; the bundled pack when omitted.

    Raises:
        PackError: when the file is missing, is not YAML in the supported
            subset, or is not a mapping with a ``rules`` list.
    """
    target = Path(path) if path is not None else pack_path()
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise PackError(f"cannot read pack: {exc}") from exc
    try:
        document = safe_load(text)
    except YAMLError as exc:
        raise PackError(f"{target.name}: {exc}") from exc
    if not isinstance(document, dict):
        raise PackError(f"{target.name}: expected a mapping at the top level")
    if not isinstance(document.get("rules"), list):
        raise PackError(f"{target.name}: expected a 'rules' list")
    return document


def load_pack(path: str | Path | None = None) -> list[dict]:
    """Load and validate a pack, and return its rules."""
    document = load_pack_document(path)
    validate_pack(document)
    return list(document["rules"])


def rules_by_id(rules: Iterable[dict]) -> dict[str, dict]:
    """Index rules by identifier."""
    return {rule["id"]: rule for rule in rules}


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------


def _validate_source(rule_id: str, source: Any) -> None:
    if not isinstance(source, list) or not source:
        raise PackError(f"{rule_id}: 'source' must be a non-empty list")
    for index, entry in enumerate(source):
        if not isinstance(entry, dict):
            raise PackError(f"{rule_id}: source[{index}] must be a mapping")
        for field in REQUIRED_SOURCE_FIELDS:
            if entry.get(field) in (None, "", [], {}):
                raise PackError(f"{rule_id}: source[{index}] is missing '{field}'")
        if not isinstance(entry["repo"], str):
            raise PackError(f"{rule_id}: source[{index}] repo must be a string")
        if not _COMMIT_RE.match(str(entry["commit"])):
            raise PackError(
                f"{rule_id}: source[{index}] commit must be a pinned commit hash"
            )
        citations = entry["citations"]
        if not isinstance(citations, list) or not citations:
            raise PackError(
                f"{rule_id}: source[{index}] must cite at least one file:line"
            )
        for citation in citations:
            if not isinstance(citation, str) or not _CITATION_RE.match(citation):
                raise PackError(
                    f"{rule_id}: source[{index}] citation is not a file:line "
                    f"reference: {citation!r}"
                )


def _validate_origin(rule_id: str, origin: Any) -> None:
    if not isinstance(origin, dict):
        raise PackError(f"{rule_id}: 'origin' must be a mapping")
    for field in ("pack", "id"):
        value = origin.get(field)
        if not isinstance(value, str) or not value:
            raise PackError(f"{rule_id}: origin is missing '{field}'")


def _validate_operand(rule_id: str, where: str, key: str, value: Any) -> None:
    """Type-check the operand of one operator, at load time."""
    if key in ("present", "unless_loopback"):
        if not isinstance(value, bool):
            raise PackError(f"{rule_id}: {where}.{key} must be a boolean")
    elif key in ("not_loopback", "host_not_loopback"):
        if value is not True:
            raise PackError(f"{rule_id}: {where}.{key} must be true")
    elif key in ("in", "keys_intersect"):
        if not isinstance(value, list) or not value:
            raise PackError(f"{rule_id}: {where}.{key} must be a non-empty list")
        if key == "keys_intersect":
            for item in value:
                try:
                    hash(item)
                except TypeError as exc:
                    raise PackError(
                        f"{rule_id}: {where}.keys_intersect must hold hashable items"
                    ) from exc
    elif key == "scheme_not_in":
        if (
            not isinstance(value, list)
            or not value
            or not all(isinstance(item, str) and item.strip() for item in value)
        ):
            raise PackError(
                f"{rule_id}: {where}.scheme_not_in must be a non-empty list of "
                "scheme strings"
            )
    elif key in ("not_equal_field", "not_in_allowlist_field"):
        if not isinstance(value, str) or not value:
            raise PackError(f"{rule_id}: {where}.{key} must be a field path string")
    elif key == "greater_than":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise PackError(f"{rule_id}: {where}.greater_than must be a number")
    elif key == "matches_regex":
        if not isinstance(value, str) or not value:
            raise PackError(f"{rule_id}: {where}.matches_regex must be a string")
        try:
            re.compile(value)
        except re.error as exc:
            raise PackError(
                f"{rule_id}: {where}.matches_regex is not a valid regular "
                f"expression: {exc}"
            ) from exc
        risk = check_pattern(value)
        if risk is not None:
            raise PackError(
                f"{rule_id}: {where}.matches_regex {value!r} is a "
                f"denial-of-service risk ({risk})"
            )


def _validate_match(rule_id: str, match: Any, where: str = "match") -> None:
    """Validate one ``match`` block: a combinator, or a leaf, never both.

    A combinator carries a non-empty list of children and nothing else; a leaf
    carries a ``field`` path and the operators it uses.  A leaf with no
    operator would hold for every event, which is the opposite of what a rule
    is for, so it is refused here rather than evaluated as "always true".
    """
    if not isinstance(match, dict) or not match:
        raise PackError(f"{rule_id}: {where} must be a non-empty mapping")
    combinators = [key for key in match if key in COMBINATORS]
    if combinators:
        if len(combinators) > 1 or len(match) != len(combinators):
            raise PackError(
                f"{rule_id}: {where} must be exactly one combinator, or a leaf "
                "condition -- never two combinators, never a combinator and a leaf"
            )
        for key in combinators:
            value = match[key]
            if not isinstance(value, list) or not value:
                raise PackError(f"{rule_id}: {where}.{key} must be a non-empty list")
            for index, child in enumerate(value):
                _validate_match(rule_id, child, f"{where}.{key}[{index}]")
        return
    if "field" not in match:
        raise PackError(f"{rule_id}: {where} needs a 'field' path")
    field = match["field"]
    if not isinstance(field, str) or not field:
        raise PackError(f"{rule_id}: {where}.field must be a path string")
    operators = [key for key in match if key != "field"]
    if not operators:
        raise PackError(f"{rule_id}: {where} needs at least one operator")
    for key in operators:
        if key not in OPERATORS:
            raise PackError(f"{rule_id}: {where} uses unsupported operator {key!r}")
        _validate_operand(rule_id, where, key, match[key])
    if "unless_loopback" in match and "scheme_not_in" not in match:
        raise PackError(
            f"{rule_id}: {where}.unless_loopback only qualifies scheme_not_in"
        )
    if not [key for key in operators if key in PRIMARY_OPERATORS]:
        raise PackError(
            f"{rule_id}: {where} needs an operator of its own, not only a modifier"
        )


def validate_pack(pack: Any = None) -> None:
    """Validate a pack document, or a list of rules.

    Args:
        pack: a document mapping, a list of rules, or ``None`` for the
            bundled pack.

    Raises:
        PackError: on the first problem found.
    """
    if pack is None:
        pack = load_pack_document()
    if isinstance(pack, dict):
        rules = pack.get("rules")
        if not isinstance(rules, list):
            raise PackError("expected a 'rules' list")
    else:
        rules = pack
    if not isinstance(rules, list) or not rules:
        raise PackError("a pack must carry at least one rule")

    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise PackError(f"rule is not a mapping: {rule!r}")
        rule_id = rule.get("id")
        label = rule_id if isinstance(rule_id, str) and rule_id else "<unnamed>"
        for field in REQUIRED_RULE_FIELDS:
            if rule.get(field) in (None, "", [], {}):
                raise PackError(f"{label}: missing required field '{field}'")
        if not isinstance(rule_id, str) or not _ID_RE.match(rule_id):
            raise PackError(f"{label}: id must be a short identifier")
        if rule_id in seen:
            raise PackError(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)

        kind = rule["kind"]
        if kind not in KINDS:
            raise PackError(f"{rule_id}: unknown kind {kind!r}")
        if rule["severity"] not in SEVERITIES:
            raise PackError(f"{rule_id}: bad severity {rule['severity']!r}")
        if rule["action"] not in ACTIONS:
            raise PackError(f"{rule_id}: bad action {rule['action']!r}")

        if kind == "enforceable":
            if rule["action"] not in ENFORCEABLE_ACTIONS:
                raise PackError(
                    f"{rule_id}: an enforceable rule cannot carry action "
                    f"{rule['action']!r}"
                )
            if not isinstance(rule.get("message"), str) or not rule["message"]:
                raise PackError(f"{rule_id}: an enforceable rule needs a 'message'")
            _validate_match(rule_id, rule.get("match"))
        else:
            if rule["action"] != ADVISORY_ACTION:
                raise PackError(
                    f"{rule_id}: an advisory rule must carry action "
                    f"{ADVISORY_ACTION!r}"
                )
            if "match" in rule:
                raise PackError(
                    f"{rule_id}: an advisory rule must not carry a 'match' block"
                )

        _validate_origin(rule_id, rule["origin"])
        _validate_source(rule_id, rule["source"])

        merged_from = rule.get("merged_from")
        if merged_from is not None:
            if not isinstance(merged_from, list) or not merged_from:
                raise PackError(f"{rule_id}: 'merged_from' must be a non-empty list")
            for entry in merged_from:
                if not isinstance(entry, str) or ":" not in entry:
                    raise PackError(
                        f"{rule_id}: merged_from entries must be 'pack:id' strings"
                    )


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------


def get_field(event: dict, path: str) -> Any:
    """Resolve a dotted path in a nested mapping; a missing path is ``None``."""
    current: Any = event
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _ip_is_loopback(text: str) -> bool:
    """Whether ``text`` is an IP literal on a loopback address."""
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _is_loopback_host(host: Any) -> bool:
    """Whether ``host`` names a loopback host.

    ``host`` may be a bare name, a ``host:port`` pair or a bracketed IPv6
    literal; the case of the name does not matter.
    """
    if not isinstance(host, str):
        return False
    if any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in host):
        return False
    text = host.strip()
    if not text or "\\" in text:
        return False
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return False
        rest = text[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return False
        return _ip_is_loopback(text[1:end])
    if text.count(":") > 1:
        return _ip_is_loopback(text)
    if text.count(":") == 1:
        name, _, port = text.partition(":")
        if not port.isdigit():
            return False
        text = name
    lowered = text.lower()
    if lowered == "localhost" or lowered.endswith(".localhost"):
        return True
    return _ip_is_loopback(lowered)


def is_loopback_url(url: Any) -> bool:
    """Whether ``url`` is an http(s) URL whose authority is a loopback host.

    The URL is parsed rather than pattern-matched, so an authority that hides a
    remote host behind a query, a fragment, userinfo or a backslash is not
    loopback, an uppercase scheme still counts, and a bracketed IPv6 literal is
    read as one host.
    """
    if not isinstance(url, str):
        return False
    if not url or "\\" in url:
        return False
    if any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in url):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # out-of-range or non-numeric ports raise ValueError
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    if not host:
        return False
    return _is_loopback_host(host)


def _parent_dict(event: dict, field: str) -> dict:
    if "." not in field:
        return {}
    parent = get_field(event, field.rsplit(".", 1)[0])
    return parent if isinstance(parent, dict) else {}


def condition_matches(condition: dict, event: dict) -> bool:
    """Whether one condition holds for ``event``.

    Every operator on the condition must hold.  An operator that cannot decide
    -- a missing field, an allowlist that is not a collection, a value too long
    to scan -- holds instead of passing, because a guard that cannot decide must
    never answer "allow".
    """
    field = condition.get("field")
    value = get_field(event, field) if field else None
    parent = _parent_dict(event, field) if field else {}
    for key, want in condition.items():
        if key == "field":
            continue
        if key == "present":
            if (value is not None) != want:
                return False
        elif key == "equals":
            if value != want:
                return False
        elif key == "not_equals":
            if value == want:
                return False
        elif key == "in":
            if value not in want:
                return False
        elif key == "scheme_not_in":
            if not isinstance(value, str):
                # A missing scheme on a present parent cannot prove HTTPS.
                parent_path = field.rsplit(".", 1)[0] if field and "." in field else None
                if parent_path is not None and isinstance(
                    get_field(event, parent_path), dict
                ):
                    continue
                return False
            scheme = value.split(":", 1)[0].strip().lower()
            allowed = {str(item).strip().rstrip(":").lower() for item in want}
            if scheme in allowed:
                return False
            if condition.get("unless_loopback") and is_loopback_url(value):
                return False
        elif key == "unless_loopback":
            continue
        elif key == "not_equal_field":
            other = get_field(event, want)
            if value is None or value == "" or other is None or other == "":
                # Two absent or empty identifiers are not the same identifier.
                continue
            if value == other:
                return False
        elif key == "not_in_allowlist_field":
            allow = get_field(event, want)
            if not isinstance(allow, (list, tuple, set, frozenset)):
                # A missing or malformed allowlist cannot prove membership.
                continue
            if value in allow:
                return False
        elif key == "greater_than":
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return False
            if not value > want:
                return False
        elif key == "matches_regex":
            if not isinstance(value, str):
                return False
            if len(value) > DEFAULT_MAX_REGEX_INPUT:
                # Too long to scan: hold, so length cannot step around the check.
                continue
            if not re.search(want, value):
                return False
        elif key == "keys_intersect":
            if not isinstance(value, dict) or not (set(value) & set(want)):
                return False
        elif key == "contains":
            if not isinstance(value, (list, tuple)) or want not in value:
                return False
        elif key == "host_not_loopback":
            if not want:
                continue
            # A concrete url/uri is authoritative; the host_is_loopback flag
            # is consulted only when no URL is present, and only for http.
            url_seen = False
            url_loopback = True
            for name in ("url", "uri"):
                if name in parent:
                    url_seen = True
                    if not is_loopback_url(parent[name]):
                        url_loopback = False
                        break
            if url_seen:
                if url_loopback:
                    return False
            elif parent.get("host_is_loopback") is True:
                scheme = parent.get("scheme")
                if (
                    field
                    and field.rsplit(".", 1)[-1] == "scheme"
                    and isinstance(value, str)
                ):
                    scheme = value
                if (
                    isinstance(scheme, str)
                    and scheme.strip().rstrip(":").lower() == "http"
                ):
                    return False
        elif key == "not_loopback":
            if not want:
                continue
            if _is_loopback_host(value):
                return False
        else:
            raise PackError(f"unsupported operator {key!r}")
    return True


def match_matches(match: dict, event: dict) -> bool:
    """Whether a ``match`` block holds for ``event``."""
    if not isinstance(match, dict) or not match:
        raise PackError("a match block must be a non-empty mapping")
    # Combinators may nest: a merged rule carries the conditions of every
    # rule it was built from.
    for combinator in COMBINATORS:
        if combinator in match:
            children = match[combinator]
            if not isinstance(children, list) or not children:
                raise PackError(f"'{combinator}' must be a non-empty list")
            results = [match_matches(child, event) for child in children]
            return all(results) if combinator == "all" else any(results)
    return condition_matches(match, event)


def evaluate_rule(rule: dict, event: dict, *, on_advisory: str = "raise") -> str:
    """Evaluate one rule against one event.

    Returns the rule action when it matches and :data:`ALLOW` when it does
    not.

    Args:
        rule: a rule from the pack.
        event: the guard-side projection of a request or of a server
            configuration.
        on_advisory: what to do with an advisory rule.  ``"raise"`` (the
            default) raises :class:`AdvisoryRuleError`; ``"marker"`` returns
            :data:`ADVISORY`; ``"skip"`` returns :data:`ALLOW` and is meant
            for :func:`evaluate_all`, which filters such rules out first.

    Raises:
        AdvisoryRuleError: for an advisory rule when ``on_advisory`` is
            ``"raise"``.
        PackError: for an unsupported operator or an unknown mode.
    """
    if rule.get("kind") == "advisory":
        if on_advisory == "raise":
            raise AdvisoryRuleError(
                f"{rule.get('id', '<unnamed>')} is an advisory rule: an audit "
                "finding against third-party code, with no machine match to "
                "evaluate"
            )
        if on_advisory == "marker":
            return ADVISORY
        if on_advisory == "skip":
            return ALLOW
        raise PackError(f"unknown on_advisory mode {on_advisory!r}")
    return rule["action"] if match_matches(rule["match"], event) else ALLOW


def evaluate_all(
    rules: Sequence[dict], event: dict, *, on_advisory: str = "raise"
) -> list[dict]:
    """Evaluate every rule and return the ones that did not allow the event.

    Each entry carries ``id``, ``kind``, ``action``, ``message`` and
    ``severity``.  Advisory rules are refused by default; pass
    ``on_advisory="marker"`` to see them listed with action :data:`ADVISORY`,
    or ``on_advisory="skip"`` to leave them out.
    """
    findings: list[dict] = []
    for rule in rules:
        if rule.get("kind") == "advisory" and on_advisory == "skip":
            continue
        action = evaluate_rule(rule, event, on_advisory=on_advisory)
        if action == ALLOW:
            continue
        findings.append(
            {
                "id": rule.get("id", ""),
                "kind": rule.get("kind", ""),
                "action": action,
                "message": rule.get("message", "") or rule.get("title", ""),
                "severity": rule.get("severity", ""),
            }
        )
    return findings


def worst_action(actions: Iterable[str]) -> str:
    """The most severe action in ``actions``: block > deny > redact > warn.

    :data:`ADVISORY` is returned when the only actions present are advisory
    markers: "the guard did not look" must never be spelled ``allow``.  An
    action the module does not know is refused rather than ranked.
    """
    present = set(actions)
    unknown = present - set(RANKABLE_ACTIONS)
    if unknown:
        raise PackError(
            "unknown action(s) in worst_action: "
            + ", ".join(sorted(repr(item) for item in unknown))
        )
    for candidate in ACTION_ORDER:
        if candidate in present:
            return candidate
    if ADVISORY in present:
        return ADVISORY
    return ALLOW
