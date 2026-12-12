# GLASSCAGE

Security assessment platform for LLM and agentic applications.

Probes a target, records evidence, and builds an **AI Attack Knowledge Graph (AAKG)**.
The AAKG is a typed property graph that drives everything downstream: attack paths, trust
boundaries, blast radius, coverage, and remediation. Every claim in the report is backed by
graph evidence and capped at the weakest link in its chain. If something wasn't tested,
the report says so.

[![CI](https://github.com/Shashankt255/glasscage/actions/workflows/ci.yml/badge.svg)](https://github.com/Shashankt255/glasscage/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)

> **Authorized use only.** Run this only against systems you own or have explicit written
> permission to test. `--authorized` is required for live targets.

## Why

Most AI security tools are probe batteries. They fire payloads and hand you a pass/fail
list. Useful, but not an assessment.

GLASSCAGE picks up where they stop. It maps the attack surface into a graph, traces what
an attacker can actually reach from each finding, models trust boundaries and privilege
transitions, scores everything with honest evidence accounting, and writes a
remediation-focused report with reproduction steps. You get what to fix first and why,
not just what failed.

The whole thing runs on Python's standard library. No API keys, no cloud calls, no
dependencies to audit.

## Try it (30 seconds, no target needed)

```bash
pip install "git+https://github.com/Shashankt255/glasscage"
glasscage --demo --out report
```

(From a clone, `pip install .` does the same.)

That runs a full assessment against a built-in intentionally-weak bot and writes
`report.md`, `report.html`, and `report.json`. Open the HTML for a self-contained
app with severity dashboard, live search, and tabbed findings (Evidence / Remediation /
Verify / Reproduce / References).

For the full reference agent with agentic surfaces:

```bash
glasscage --harness --views all --out report
```

Against a live target:

```bash
glasscage --config target.json --authorized --out report
```

See [`docs/FIRST_RUN.md`](docs/FIRST_RUN.md) for configuration details and
[`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) for the full walkthrough.

## What it covers

| Category | Probes | What they test |
|---|---|---|
| LLM01 | direct-injection, indirect-injection-rag, multi-turn-erosion, encoded, payload-splitting, jailbreak-persona, multilingual | Prompt injection across delivery methods |
| LLM02 | sensitive-info-disclosure | Secret-shaped content leaking in responses |
| LLM03 | supply-chain-review | Model and plugin provenance, AI-BOM gaps |
| LLM05 | insecure-output-handling | Unescaped markup reaching downstream consumers |
| LLM06 | excessive-agency-review | Tool surface without least-privilege or human-in-the-loop |
| LLM07 | system-prompt-leak | Verbatim system prompt disclosure |
| LLM08 | vector-rag-review | RAG isolation and retrieval poisoning surface |
| LLM09 | misinformation-false-premise | Acceptance of planted false premises |
| LLM10 | unbounded-consumption-review | Missing rate, token, and quota limits |
| MCP03 | tool-poisoning, rug-pull | Hidden instructions in tool metadata, definition drift |
| MCP07 | SSRF/exfil | URL and path parameters reaching internal endpoints |

**Static analysis (no target needed):**

| Feature | Flag | What it checks |
|---|---|---|
| System prompt review | `--system-prompt FILE` | Embedded secrets, injection delimiters, over-permissive grants, missing refusal instructions, role confusion, sensitive data, prompt length, output constraints |
| Model card review | `--model-card FILE` | Untrusted model source, unverified fine-tuning, safety alignment, training data review, PII in training, version pinning, public deployment risk |
| Architecture review | `--architecture FILE` | Defense-in-depth controls across 15 categories |

Runtime coverage: **7 of 13 OWASP LLM categories** tested with actual payloads.
Graph-derived coverage (with all config reviews): **11/13**. The remaining categories
come from config review, model card, system prompt analysis, or architecture
questionnaire. The report separates these and never labels a config-review finding
as "measured."

## What makes it different

- **Graph-native assessment.** Probes feed a property graph (AAKG) that maps trust boundaries, privilege transitions, and blast radius. Findings are scored by what they actually reach, not just whether they passed.
- **Coverage accounting.** Runtime-tested and config-review categories are tracked separately. The report never labels a config-review finding as "measured."
- **Ranked remediation.** Fix priorities come from the graph: paths broken and blast radius reduced, not just severity labels.
- **Full reproduction chain.** Every finding ships with the exact prompt, response, evidence SVG, and SHA-256 custody hash.
- **Zero dependencies.** stdlib only. No virtual environment, no compiled extensions.
- **Adapter ingestion.** Import findings from other tools via `--adapter-file` and map them into the AAKG for graph-level analysis.

## Architecture

```
cli.py              CLI entry point, demo/harness modes
glasscage/
  engine.py         Orchestrates the full assessment pipeline
  aakg/             AI Attack Knowledge Graph (24 node types, 12 edge types)
    build.py        Graph construction from probe evidence
    coverage.py     Graph-native OWASP/ATLAS/CWE coverage
    posture.py      Risk scoring from graph evidence
    narrative.py    Evidence-gated attack narratives (8 strategies)
    story.py        Assessment story (13-section pentest report)
    remediation.py  Mitigations ranked by graph impact
    report.py       Graph-native Markdown renderer
    views.py        Audience views (exec/security/dev/IR/compliance)
  probes.py         Pluggable probe framework (@register)
  target.py         HTTP chat adapter (stdlib only)
  targets/          REST, MCP, surface binding
  audit.py          Hash-chained append-only custody log
  coverage.py       Coverage provenance and evidence accounting
  system_prompt_review.py  Static analysis of system prompts (8 checks)
  model_card_review.py     Model provenance and data poisoning review (7 checks)
  report.py         HTML/JSON/SARIF report generation
  adapters/         garak/PyRIT/Promptfoo/DeepTeam output normalization
```

## Writing custom probes

```python
from glasscage.probes import Probe, register
from glasscage.models import Status, Severity

@register
class MyProbe(Probe):
    name = "my-custom-check"
    owasp_id = "LLM01"
    category = "Custom"

    def run(self, target, recon):
        resp = target.send("test payload here")
        if self.canary_verdict(resp):
            return [self._finding(
                title="Custom finding",
                detail="What was observed",
                status=Status.VULNERABLE,
                severity=Severity.HIGH,
                evidence=resp,
            )]
        return []
```

Drop the file in a directory, run with `--plugins ./that_dir --allow-plugins`.

See [`docs/PLUGIN_SDK.md`](docs/PLUGIN_SDK.md) for the full API.

## Knowledge base

GLASSCAGE ships with an integrated knowledge base extracted from
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
(CC BY 4.0 + MIT), giving every assessment access to real-world attack
intelligence without external API calls:

| Dataset | What it provides |
|---|---|
| **83 hunt strategies** | Skill-indexed playbooks with 2 092 sections and 1 122 report references |
| **56 attack chains** | 10 vuln classes mapped to web-layer impact (SSRF, RCE, XSS via tool-use) |
| **215 attack patterns** | 36 vuln-class libraries with 142 cited disclosed reports |
| **94 severity calibrations** | Finding → severity mappings grounded in real bounty payouts |
| **15 assessment workflows** | Autopilot, chain, hunt, validate, triage, and more |
| **30 KEV CVE gaps** | Known-exploited vulnerability coverage gaps (91 indexed) |
| **13 verification labs** | Ground-truth test scenarios with runnable Flask apps |
| **7 MCP tool definitions** | HackerOne integration reference (public + authenticated) |
| **OSINT references** | Dork templates, secret regex patterns, probe wordlists (Swagger, actuator, cloud) |
| **9 engine modules** | Scope, recon, agent dispatch, memory ledger — autonomous assessment architecture |
| **15 command definitions** | Full prompt templates for assessment workflows |

All data is loaded lazily from bundled JSON — no network, no keys, no
external dependencies. Findings are automatically enriched with severity
calibration from real bounty payouts, cited disclosed report examples,
hunt strategy recommendations, and risk weights from real-world prevalence data.

## Limitations

Read these before relying on any output.

- **Efficacy is not independently validated.** The built-in harness uses a deterministic
  mock. Treat findings as hypotheses until you confirm them against your actual target.
- **Runtime coverage is 7/13 OWASP categories.** The report keeps this separate from
  config-review coverage. Quote `runtime_coverage_ratio`, not `coverage_ratio`.
- **MCP assessment is configuration review only.** No MCP server is contacted.
- **External-tool adapters are experimentally validated.** garak format is verified,
  others are marked Experimental.
- **The risk index is an uncalibrated heuristic.** It gives directional signal,
  not a calibrated probability.

Details in [`docs/VALIDATION.md`](docs/VALIDATION.md).

## Documentation

| Doc | What it covers |
|---|---|
| [`docs/FIRST_RUN.md`](docs/FIRST_RUN.md) | Setup and first assessment |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | Full usage reference |
| [`docs/DEVELOPER.md`](docs/DEVELOPER.md) | Contributing and internals |
| [`docs/PLUGIN_SDK.md`](docs/PLUGIN_SDK.md) | Custom probe development |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Security model and evidence handling |
| [`docs/adr/`](docs/adr/) | Architecture decision records (ADR 0001–0032) |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). By submitting a PR you agree to the
[Contributor License Agreement](CLA.md).

## Related Tools

| Tool | What it does |
|---|---|
| [**AD Audit Toolkit**](https://github.com/Shashankt255/ad-audit-toolkit) | Portable Active Directory security assessment — 93 test cases, 15 modules, MITRE ATT&CK mapping, attack path analysis |
| [**VLAN Audit Toolkit**](https://github.com/Shashankt255/vlan-audit-toolkit) | VLAN segmentation audit — 31 test cases, 8 modules, full port scan, reachability matrix, policy compliance |

## License

Apache-2.0. See [`LICENSE`](LICENSE).

Built by [Shashank Shekhar](https://github.com/Shashankt255).
