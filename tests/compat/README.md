# Compatibility harness

cloudg 1.0.0 is an improvement release, not an overhaul: everything that worked
before keeps working the same way. These tests hold that line. They compare
today's public behaviour with golden snapshots taken at the 1.0.0 base commit
(`143562c`) and fail on any change that could break a user, a script or a CI
pipeline.

Run them with the rest of the suite, or alone:

```
python -m pytest tests/compat -q
```

## What is pinned

| Golden file | Mode | What it records |
|---|---|---|
| `cli_surface.json` | compatible | `cloudg` and every sub-command: options, arguments, flags, defaults, choices, required, multiple |
| `mcp_cli_surface.json` | compatible | `cloudg-mcp` entry point and its sub-commands |
| `packaging.json` | compatible | console scripts, entry points, extras, `requires-python` |
| `schema_enums.json` | **exact** | every enum in `cloudg.schema.models` (no new `EdgeType`/`AssetType` members) |
| `schema_models.json` | compatible | fields, aliases and defaults of the schema models |
| `config_defaults.json` | compatible | `CloudGConfig().model_dump()` |
| `config_yaml.json` | compatible | the shipped `config.yaml`, loaded |
| `config_models.json` | compatible | fields and defaults of every config model |
| `module_exports.json` | compatible | `__all__` of every cloudg module |
| `api_signatures.json` | compatible | signatures of public functions, classes and methods in `cloudg`, `cloudg.api`, `cloudg.graph.*`, `cloudg.collectors.*`, `cloudg.renderers.*`, `cloudg.inventory`, `cloudg.gate`, `cloudg.ingest` and friends |
| `reachability_constants.json` | **exact** | reachability rule ids, sensitive ports, type sets, finding id scheme |
| `reachability.json` | compatible | graphs, internet exposure, flow edges, findings, blast radius and attack paths on frozen estates |
| `report_outputs.json` | compatible | `cloudg report` files and their JSON/CSV content, per `--format` |
| `ingest_outputs.json` | compatible | `cloudg ingest` on one native report per scanner, per `--format` |
| `gate_results.json` | compatible | `cloudg gate` exit codes and `--json` verdicts at every `--fail-on` level, SARIF/CSV/summary |
| `analysis_outputs.json` | compatible | `CloudGEngine.analyze()`, `InventoryResult.export()` and `JSONExporter` output |
| `mcp_catalog.json` | compatible | MCP tools, resources, templates and prompts, `describe_schema`, `explain_edge_type`, `explain_asset_type` |

The inputs live in `_fixtures.py` as frozen copies, so editing another test's
fixtures never moves a golden. Timestamps, UUIDs, temporary paths and the
version string are replaced with placeholders. The number of Louvain community
chunks in the RAG export varies between runs (the detection has no fixed
seed), so those counts are recorded as "N + communities".

## Comparison rules

- **exact**: the current value must equal the golden value.
- **compatible**: additions are fine, changes and removals are not.
  - Objects may gain keys; every golden key must stay with a compatible value.
  - Lists keep their length and order (so findings, exit codes and paths stay
    exactly as they were). Option aliases, choices, `__all__` and extras may
    gain items but lose none. CSV headers may only grow at the end. JSON key
    order must keep the golden keys in the golden order.
  - Call signatures (`params`): every existing parameter keeps its name, kind,
    position and default. A new parameter must have a default, and new
    positional parameters can only come after the existing ones. Keyword-only
    options with a default are always allowed.

## Regenerating (maintainer sign-off required)

A failing compat test means a change altered public behaviour. Fix the code,
not the golden. The tests never write golden files.

Changing a golden changes cloudg's public contract, so it needs the
maintainer's explicit sign-off in the pull request. With that sign-off:

```
python tests/compat/regen.py                 # list snapshots that differ
python tests/compat/regen.py --write NAME    # rewrite one golden file
python tests/compat/regen.py --write --all   # rewrite every golden file
```

`regen.py` without `--write` is safe to run at any time: it reports which
snapshots are unchanged, which only gained compatible additions, and which
break compatibility.
