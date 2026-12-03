---
title: Output flags
description: 'Where cloudg writes its files, which formats each command produces, and the flags that switch outputs on and off: -o, --format, --ontology, --rag-export, --terraform and --json.'
---

Where cloudg writes its files, which formats each command produces, and the flags that switch outputs on and off: `-o`, `--format`, `--ontology`, `--rag-export`, `--terraform` and `--json`.
{ .lede }

## -o, --output

Every command that writes files takes `-o/--output`, and it defaults to `./reports` everywhere. The directory is created if it doesn't exist, parents included.

| Command | Writes into `-o` |
|---|---|
| `run` | Reports, graph files, ontology, RAG chunks, native scanner output |
| `map` | Inventory map files, plus asset and compliance maps with `--findings` |
| `collect` | `inventory-<provider>.json` |
| `scan` | `raw-findings.json` and native scanner output |
| `ingest` | `raw-findings.json` and the reports picked by `--format` |
| `report` | The reports picked by `--format` |

`cloudg deps` reads instead of writing. Its `-m/--map` option points at a saved `inventory-map.json` or its folder, with the same `./reports` default, so `map` followed by `deps` works with no options at all.

File names are fixed, so a second run into the same directory overwrites the first. Keep a history with dated folders:

```bash
cloudg run -p aws --regions all -o "./reports/$(date +%F)"
```

`report.output_dir` in `config.yaml` does not change the default of `-o`. It is the default output directory of the `CloudGEngine` methods and of the MCP workspace, where MCP tools write exports.

## The output directory

After a `cloudg run` with every phase enabled and a `cloudg map` into the same folder, the directory looks like this:

```text
reports/
├── findings.json                normalised result (run, ingest, report)
├── findings.csv                 one row per finding (report, ingest, run with csv in report.formats)
├── report.html                  interactive report (run, ingest, report)
├── topology.svg                 static topology (run, report)
├── topology.graphml             graph for Gephi, yEd, NetworkX (run)
├── topology-cytoscape.json      graph for Cytoscape.js (run, graph.export_cytoscape)
├── ontology.ttl                 RDF, Turtle (run, --ontology)
├── ontology.jsonld              RDF, JSON-LD (run, --ontology)
├── rag_chunks.jsonl             retrieval chunks, one per line (run, --rag-export)
├── rag_metadata_index.json      chunk index (run, --rag-export)
├── raw-findings.json            pre-normalisation findings (scan, ingest)
├── inventory-map.json           assets, edges, summary (map)
├── inventory-map.graphml        interconnection graph (map)
├── inventory-graph.json         D3 graph (map)
├── inventory-dependencies.json  shared deps, blast radius, coverage (map)
├── inventory-organization.json  org and Control Tower topology (map --org)
├── asset-map.json               findings per asset (map --findings)
├── compliance-map.json          framework to assets (map --findings)
├── inventory-aws.json           assets and edges of one provider (collect)
├── prowler/aws/                 Prowler's ASFF output (run, scan)
├── scoutsuite/aws/              ScoutSuite's report (run, scan)
└── terraform/                   provider.tf.json, variables.tf.json, main.tf.json, import_commands.sh (run, --terraform)
```

The [output files reference](../reference/output-files.md) describes each file's structure.

The Terraform recreation goes to `<output>/terraform`, so it follows `-o`. A `terraform.output_dir` in your config sends it somewhere else, except the old default value `./reports/terraform`, which counts as unset.

## --format

Two commands let you pick formats:

| Command | Choices | Default |
|---|---|---|
| `report` | `html`, `json`, `csv`, `svg`, `all` | `all` |
| `ingest` | `html`, `json`, `csv`, `all` | `all` |

`json` writes `findings.json`, `csv` writes `findings.csv` (one row per finding), `html` writes `report.html`, and `svg` writes `topology.svg`. `all` writes every one of them. `ingest` has no SVG choice, since it has no inventory to draw.

`run` has no `--format`; it writes the formats listed in `report.formats` in `config.yaml`, which is `html`, `json` and `svg` by default. Add `csv` to the list to get `findings.csv` from every run. `report` and `ingest` ignore that key and go by `--format`. `cloudg gate` writes CSV with its own `--csv FILE`. `map` writes its fixed set of inventory files.

## --ontology, --rag-export, --terraform

These three switches exist on `cloudg run` only. Each pairs with a config key, but they combine differently:

| Flag | Default | Config key | Phase runs when |
|---|---|---|---|
| `--ontology/--no-ontology` | on | `ontology.enabled` (default true) | the flag and the key are both on |
| `--rag-export/--no-rag-export` | on | `rag.enabled` (default true) | the flag and the key are both on |
| `--terraform/--no-terraform` | off | `terraform.enabled` (default false) | the flag or the key is on |

So `--ontology` cannot switch the ontology back on when the config turns it off, while `--no-terraform` cannot switch Terraform off when the config turns it on.

What each one writes is shaped by config:

| Output | Settings |
|---|---|
| Ontology | One file per entry in `ontology.export_formats`. `turtle` gives `ontology.ttl`, `json-ld` gives `ontology.jsonld`, `xml` gives `ontology.rdf`, `nt` gives `ontology.nt`. The default is Turtle and JSON-LD. |
| RAG export | `rag.chunk_strategy` picks the chunk kinds (`hybrid`, the default, writes all three). `rag.max_chunk_tokens` (default 2000) caps the size of each chunk at about 4 characters per token. |
| Terraform | `<output>/terraform`, or `terraform.output_dir`; see above. |

Turn off the ontology and the RAG export when you only need findings:

```bash
cloudg run -p aws --no-ontology --no-rag-export
```

`--terraform` has a second effect: when no IaC directory is given by `--iac-dir` or `scanners.iac_directories`, Checkov and the Trivy filesystem scan target the generated Terraform. See [cloudg run](run.md#how-it-works).

## --json

`--json` switches a command from tables to machine-readable output on stdout.

| Command | What `--json` prints |
|---|---|
| `deps` | The dependency tree of one asset, or the overview object |
| `gate` | The verdict: passed, reason, counts by severity |
| `mcp tools` | The `tools/list` definitions |
| `mcp resources` | An object with `resources` and `resourceTemplates` |
| `mcp prompts` | The `prompts/list` definitions |

`cloudg mcp call` prints JSON without a flag, and `--raw` there gives the whole `CallToolResult`.

With `--json`, and for every `mcp` command, the banner, progress and log lines go to stderr, so stdout can be piped straight into `jq`:

```bash
cloudg deps --json | jq '.shared_dependencies[:3]'
```

The JSON documents of `deps` and `gate` start with `"schema_version": "1.0"`, like the files cloudg writes. See [versioning](../reference/output-files.md#versioning-of-output-files).

## Logs

Three root options control logging for every command. They go before the subcommand:

```bash
cloudg -v --log-file ./cloudg.log run -p aws
```

`-v/--verbose` switches to debug logging, and `--log-file` also writes every log record to a file with timestamps. The config keys `verbose` and `log_file` do the same; the flag wins for the log file, and either one turns on verbose mode. `cloudg mcp serve` has its own `--log-level`, and `--audit-log` for a JSONL audit trail of tool calls.

### JSON log lines

`--log-format json` turns every log record into one line of JSON on stderr, for a log shipper or a CI system that parses its logs. `--log-file` then gets the same lines. The value can also come from the `CLOUDG_LOG_FORMAT` environment variable or from `log_format: json` in `config.yaml`; the flag wins over the variable, and both win over the config. `text`, the Rich output, stays the default.

```console
$ cloudg --log-format json report -i reports/findings.json -o out --format csv 2>cloudg.log.jsonl
$ head -2 cloudg.log.jsonl
{"timestamp": "2026-12-03T13:45:17.866Z", "level": "INFO", "logger": "cloudg.config", "message": "No config file specified, using defaults"}
{"timestamp": "2026-12-03T13:45:17.887Z", "level": "INFO", "logger": "cloudg.renderers.csv_export", "message": "Exported findings CSV to out/findings.csv"}
```

Every line has `timestamp` (ISO 8601 in UTC, with milliseconds), `level`, `logger` and `message`. A record with a traceback adds `exc_info`, the traceback as one string, and fields a caller passed with `extra=` come after those. Non-ASCII text is escaped, so each line is plain ASCII whatever the terminal's encoding.

The banner, tables and progress bars stay on stdout, so stderr holds only log lines. When stdout carries JSON as well (`--json`, or any `cloudg mcp` command), that Rich output has nowhere else to go and is switched off; a fatal error that would have been drawn as a red box arrives as an `ERROR` log line instead.

Warnings about the config file itself are written before the config is read. Pass `--log-format json` or set `CLOUDG_LOG_FORMAT` to get those as JSON too; `log_format` in the file only takes effect after it is loaded.

## Related

<div class="grid cards link-cards" markdown>

-   [**Output files**](../reference/output-files.md)

    The structure of every file in the output directory.

-   [**Reports**](../guides/reports.md)

    Reading the HTML report and `findings.json`.

-   [**Graph, ontology and RAG**](../guides/graph-ontology-rag.md)

    What the ontology and RAG exports are for.

-   [**Provider and region flags**](provider-flags.md)

    What gets collected in the first place.

</div>
