# The bundled policy pack

`mcp-guard` ships one merged policy pack as package data. It is a catalogue of
security rules for Model Context Protocol servers and clients, each one
traceable to a pinned upstream file and line, and it can be loaded and
evaluated by the package itself.

The pack is data, not a new command: there is no CLI subcommand for it. It is
read through `mcp_guard.pack`, which uses the in-tree `yamlmini` reader, so
loading it needs nothing beyond the standard library.

## What is in it

68 rules, built by de-duplicating 87 input rules from five source packs:

| | Input rules | Rules in the pack |
| --- | --- | --- |
| Enforceable | 30 | 23 |
| Advisory | 57 | 45 |
| **Total** | **87** | **68** |

Sixteen input rules were merged into a rule that already described the same
control, and three were dropped:

- two because the upstream source documents the behaviour as by design, so the
  input records a recommendation rather than a defect;
- one because it contradicts a retained rule about how a capability the client
  advertised may be used.

No input rule was dropped for a missing source: every one of the 87 carried a
pinned commit and at least one `file:line` citation. Where rules were merged,
the surviving rule keeps the union of their citations in its `source` and
names the folded identifiers in `merged_from`.

## The two rule kinds

`kind: enforceable`
: The rule carries a machine `match` block. It is evaluated against an event
  and yields its action (`block`, `warn`, `redact` or `deny`) when it matches,
  and `allow` when it does not. These rules come from an audit of the MCP SDKs.

`kind: advisory`
: The rule records an audit finding against third-party MCP code at a pinned
  commit. It has no `match` block, because the finding is about code the guard
  does not run. Advisory rules are not enforced at runtime. Asking the
  evaluator to score one raises `AdvisoryRuleError`; it never returns `allow`,
  because "the guard did not look" must never read the same as "the guard
  looked and found nothing".

## The schema

```yaml
version: "1"
pack: mcp-guard-policy-pack
rules:
  - id: MGP-001                  # stable identifier in the merged pack
    kind: enforceable            # or advisory
    title: "..."
    severity: medium             # low | medium | high
    action: block                # block | warn | redact | deny (advisory: audit)
    description: "..."
    remediation: "..."
    message: "..."               # enforceable only
    match:                       # enforceable only
      any:
        - field: tool_result.serialized_bytes
          greater_than: 1048576
    origin:                      # provenance: the pack and id it came from
      pack: sdk
      id: guard-tool-result-size
      finding: TS-08
    source:                      # at least one pinned citation
      - repo: modelcontextprotocol/typescript-sdk
        commit: 1e608caeb5130b2ad0fa067c84b26a038c1c6e36
        citations: ["packages/server/src/server/mcp.ts:89"]
    merged_from: ["sdk:guard-py06-tool-result-size"]   # when rules were merged
```

Validation is strict: identifiers must be unique, `severity` and `action` must
be in the documented sets, an enforceable rule must carry a non-empty `match`
with supported operators, an advisory rule must not carry one, and every rule
must cite at least one `file:line` under a pinned commit. A rule without a
verifiable source is invalid. A `match` block is either exactly one
combinator (`all` or `any`) with a non-empty list of children, or a leaf that
names a `field` and at least one operator of its own; the two shapes are never
mixed. Operator operands are type-checked at load time, and a
`matches_regex` pattern is compiled and passed through the same ReDoS guard
the policy loader uses.

Evaluation fails closed. An operator that cannot decide holds rather than
passing: a missing field or an empty string is never equal to another missing
or empty field, an allowlist that is absent or is not a list proves nothing, a
URL is parsed rather than pattern-matched before it counts as loopback (a bad
port or a C1 control character is not loopback), `host_not_loopback` checks a
concrete `url` or `uri` before trusting a `host_is_loopback` flag and only
honours that flag for `http`, and a value too long to scan with a regular
expression is not scanned but is still reported. `not_loopback` and
`host_not_loopback` must be `true`.
`worst_action` returns `advisory` rather than `allow` when the only actions
present are advisory markers, and refuses an action it does not know.

## Loading and evaluating it

```python
from mcp_guard import pack

rules = pack.load_pack()                 # the bundled pack, validated
rule = pack.rules_by_id(rules)["MGP-001"]

pack.evaluate_rule(rule, {"tool_result": {"serialized_bytes": 4 * 1024 * 1024}})
# -> "block"

# Every rule that did not allow.  An advisory rule has no machine match,
# so it is refused by default:
pack.evaluate_all(rules, event)
# -> raises AdvisoryRuleError on the first advisory rule

pack.evaluate_all(rules, event, on_advisory="skip")   # leave advisories out
pack.evaluate_all(rules, event, on_advisory="marker") # list them as "advisory"
pack.validate_pack()                     # validate the bundled pack
pack.load_pack("some-other-pack.yaml")   # or validate your own
```

An event is the guard-side projection of a request or of a server
configuration, not an SDK field name. The evaluator supports `present`,
`equals`, `not_equals`, `in`, `scheme_not_in` (with `unless_loopback`),
`not_equal_field`, `not_in_allowlist_field`, `greater_than`,
`matches_regex`, `keys_intersect`, `contains`, `host_not_loopback` and
`not_loopback`, combined with `all` and `any`, which may nest.

## Honesty note

The advisory rules are audit findings against third-party MCP code, read from
pinned upstream sources. They are not enforced at runtime and they are not
claims about `mcp-guard` itself: they describe what an upstream server or SDK
does, with the citation to prove it. The enforceable rules are guard-side
projections; mapping one to a real enforcement point in a deployment is the
operator's job.
