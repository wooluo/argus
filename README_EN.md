# Argus — Autonomous Pentest Platform (Go)

中文 | [English](README_EN.md)

A ground-up Go rewrite of [wooluo/AutoPentest](https://github.com/wooluo/AutoPentest): **single binary + distributed node architecture**. An LLM agent autonomously orchestrates the full workflow — **Recon → Asset Mapping → Vulnerability Scanning → AI Verification → Reporting** — with FOFA cyberspace mapping, self-iterating knowledge, per-target AIMD rate governance and a fully audited exploration graph.

> ⚠️ **For use only against targets you have written authorization to test.** The platform enforces a non-disableable ScopeGuard and full audit logging; every out-of-scope request is forcibly blocked. Read the [Disclaimer](#disclaimer) before using this project.

## Screenshots

| Findings: entries with inline evidence | Task board: live logs + decision tree + intel injection |
|---|---|
| ![Discoveries](docs/discoveries.png) | ![Task board](docs/task-board.png) |

| Exploration lineage: DAG | Knowledge base: agent experience, auto-distilled |
|---|---|
| ![Exploration graph](docs/exploration-graph.png) | ![Knowledge base](docs/knowledge.png) |

## Architecture Overview

![Argus architecture](docs/argus-architecture.gif)

Server / Node distributed architecture and the task execution flow.

## Quick Start

```bash
# Build (Go ≥ 1.22)
go build -o argus-server ./cmd/argus-server
go build -o argus-node   ./cmd/argus-node

# Start the management plane (API + UI + SQLite, default :7887)
./argus-server

# Open http://127.0.0.1:7887
```

### Attaching Nodes (execution plane)

`argus-node` is a self-contained executor — run one small binary on any Kali box / VPS / intranet machine:

```bash
# On the executor (first registration needs the admin token; heartbeats keep it alive afterwards)
ARGUS_SERVER=http://your-server:7887 \
ARGUS_TOKEN=your-admin-token \
./argus-node --name kali-1
```

Register → heartbeat → poll for tasks → execute → report back. **Nodes behind NAT need no inbound ports** — outbound access to the server is enough.

Nodes can also be installed remotely from the UI ("Nodes → SSH deploy"), with the binary sourced either from **platform push** (server uploads its locally built `argus-node-linux-{arch}` over SSH) or **GitHub download** (the remote machine pulls from a Release — private repos use a short-lived signed URL so the token never leaves the server; downloads are verified by byte size + sha256). When the server sits behind NAT, the optional **SSH tunnel back-connect** opens a reverse port on the remote machine and also forwards the server's loopback model endpoints (e.g. LM Studio on `localhost:1234`) to the node.

External tools (nmap/nuclei/httpx/…) run **on the execution node**; missing tools are self-installed by the agent (`kali_install`), and toolchain status is reported per node in Settings.

### LLM Configuration

Configure any OpenAI-compatible endpoint in Settings (Zhipu Coding Plan / DeepSeek / Ollama / LM Studio …). Intranet addresses automatically bypass the system proxy.

**Free-API options**:

1. **Self-hosted aggregator gateway**: deploy [freellmapi](https://github.com/tashfeenahmed/freellmapi) (87 free providers / 1313 endpoints behind one OpenAI-compatible `/v1`) and point Argus at it.
2. **Model pool with multi-endpoint failover** (built in): configure the *same model ID* against several endpoints (OpenRouter free → Groq free → local Ollama fallback). On 429/5xx/quota exhaustion the client cools the endpoint down for 2 minutes and switches; failover events land in the task log. Applies to review/report roles too.

### FOFA Cyberspace Mapping (optional, recommended)

```bash
export ARGUS_FOFA_EMAIL=your@email
export ARGUS_FOFA_KEY=your-key   # from fofa.info profile
```

The agent queries public exposure assets during recon (passive, zero requests to the target) and filters results against the authorized scope.

### OSINT Toolset (no API keys; module design inspired by OsintHunter)

Passive recon tools that never touch the target (third-party public data only):

- `ip_intel` — geo/ASN/ISP + **Shodan InternetDB** open ports/CPE/CVEs + PTR
- `email_intel` — MX existence, disposable-domain check, Gravatar, **XposedOrNot breach lookup**
- `username_hunt` — alias variants × platform existence probing
- `wayback_history` — Wayback CDX historical mapping (retired endpoints, forgotten paths)
- `doc_metadata` — FOCA-style document metadata (internal authors, software versions, intranet emails; `source=wayback` stays zero-target-request)
- `poc_intel` — CVE → public POC/EXP aggregation for follow-up benign verification

## Environment Variables

### Server (argus-server)

| Var | Default | Description |
|---|---|---|
| `ARGUS_ADDR` | `:7887` | Listen address |
| `ARGUS_DATA` | `./data` | Data dir (SQLite + settings + logs) |
| `ARGUS_LOG` | `<data>/argus-server.log` | Server log file (`off` to disable) |
| `ARGUS_TOKEN` | empty | Admin token (enables API auth) |
| `ARGUS_SIM` | empty | **Drill mode** (`1`/`true`/`on`): canned LLM replay, no model calls, no network requests — full-chain demos/CI |
| `ARGUS_STATIC` | embedded | Frontend static directory |
| `ARGUS_RELEASE_REPO` | `wooluo/argus` | Default Release repo for GitHub-download deploys |
| `ARGUS_TASK_MAX_MINUTES` | empty | Per-task runtime cap (minutes); Settings `limits.max_task_minutes` takes precedence |

### Node (argus-node)

| Var | Default | Description |
|---|---|---|
| `ARGUS_SERVER` | `http://127.0.0.1:7887` | Management plane address |
| `ARGUS_NAME` | hostname | Node name |
| `ARGUS_NODE_TOKEN_FILE` | `~/.argus-node-token` | Node credential persistence |

### Network policy (node side)

| Var | Description |
|---|---|
| `ARGUS_OUT_PROXY` | Platform egress proxy (FOFA/crt.sh); intranet auto-bypass |
| `ARGUS_TARGET_PROXY` | Target-traffic proxy (all target requests; explicit opt-in, e.g. WAF IP-rotation) |
| `ARGUS_FOFA_EMAIL` / `ARGUS_FOFA_KEY` | FOFA API credentials |

## Repository Layout

```
├── cmd/
│   ├── argus-server/   management plane (API + UI + SQLite + scheduling)
│   └── argus-node/     execution plane (register → heartbeat → claim → execute → report)
├── internal/
│   ├── agent/          ReAct loop + anti-spin (repeat-call gate, convergence detection)
│   ├── api/            REST domains (projects/tasks/findings/knowledge/...)
│   ├── llm/            OpenAI-compatible client (retry, intranet bypass, model-pool failover)
│   ├── pipeline/       autonomous/staged modes + post-task reflection + adaptive budgets
│   ├── scope/          authorized-scope guard (domain/IP/CIDR + allow_hosts)
│   ├── store/          SQLite + coverage metrics
│   ├── tools/          44 built-in tools (FOFA/nuclei/ip_intel/wayback_history/skill_get/...)
│   └── ui/             frontend build output (embedded)
└── go.mod              pure-Go deps (chi + modernc/sqlite, no CGO)
```

### Safety Guardrails (non-disableable)

- **ScopeGuard**: every tool request is validated against the authorized scope; `allow_hosts` supports proof-callback whitelists
- **Destructive-command blacklist**: graded `rm -rf` interception; mkfs/shutdown/dd/fork bombs fully blocked
- **Identity-exfiltration guard**: blocks "local identity probe + egress" combos without an in-scope target — anti-honeypot countermeasure lures
- **Injection-decoy detection**: tool output matching "authority impersonation + urgent execute/exfiltrate" patterns gets platform annotation + audit
- **Implicit-execution guard**: blocks pickle/joblib/shelve/torch loads of target files, pip source/index overrides, PYTHONPATH bytecode shadowing, `curl | bash` — the ArtexPot-style "runtime triggers" channel
- **Untrusted-output boundary**: tool bodies wrapped in one-time nonce markers, isolated from system instructions
- **Public-DNS whitelist**: passive `dig @8.8.8.8` queries are not falsely blocked
- **Full audit**: every step / tool call / scope rejection persisted as the decision tree
- **AIMD rate governance (per-target buckets)**: one WAF-blocked host doesn't slow others; 429 backs off harder; waits carry jitter; external scanners get low-and-slow flag hints

### Unattended Operation (zero-policy watchdog)

- **No data loss**: incremental reporting advances only on server ACK; final results retry with backoff
- **Layered LLM failures**: rate-limit/5xx/network errors retry (honoring `Retry-After`); auth/quota/refusal fail fast with actionable hints
- **Task watchdog**: dead heartbeats (node ≥10 min, task ≥15 min) → requeue with accumulated context (latest actions + open exploration directions), max 2 requeues; runtime cap enforced
- **Time budget**: `limits.max_task_minutes` (default 360) with convergence reminders and forced stop
- **Token budget** (optional): `limits.max_task_tokens`, cross-requeue cumulative; ≥90% warn, ≥100% halt reasoning (report generation stays in reserve)
- **No-progress nudges**: 15 consecutive yield-less steps → change-direction reminder (≤3 per session) — a reminder, not a fuse

### Exploration Graph as Engine State (0-open-intent finish gate)

- **Goal root node**: idempotently created; parentless nodes attach to it — the graph is always a reachable tree
- **Graph-driven finish**: `graph_overview` for agent self-check; blind-spot review rejects finishes while open intents remain
- **Intent state machine**: open → done/blocked/stopped, synced to the server incrementally
- **Claim fence**: one-time tokens on task claim; late writes from zombie nodes are rejected with 409

### Built-in Skill Library (hack-skills selection, MIT)

22 seeded pentest playbooks (SQLi/XSS/SSRF/SSTI/XXE/request smuggling/upload/business logic/deserialization/WAF bypass/prompt injection/…) with **progressive disclosure**: the task brief carries only an index; `skill_get(name)` pulls the full playbook on demand. `<data>/skills/*.md` for custom skills, or ZIP upload (`POST /api/skills/upload`) — Anthropic Agent-Skills-compatible directory layouts (`<name>/SKILL.md` + resources) are recognized, and skill resources are dropped to the node's `/tmp/argus/skills/<name>/` for direct execution.

### Self-Iteration Loop

```
task runs    → assets merge into the asset center in real time; verified know-how/credentials saved on the fly
task ends    → auto-reflection distills ≤2 reusable lessons (title / when-to-use / full text) into the knowledge base
next task    → prior-results recap + knowledge index in the brief → knowledge_get pulls full text on demand
```

### Two Independent Gates Around the Finish (autonomous mode)

- **Pre-finish blind-spot review**: a separate tool-less context reads platform records and challenges the report; up to 2 rejections
- **Post-finish independent verification**: a read-only session re-verifies each finding against actual PoC responses (WAF pages and generic errors don't count); false positives rewrite the report

## Relation to AutoPentest (Python)

This repo is the Go rewrite of [wooluo/AutoPentest](https://github.com/wooluo/AutoPentest), feature-aligned: all 44 built-in tools + FOFA + knowledge iteration + coverage metrics + exploration graph + proxy stack, plus the **architecture upgrades**: single-binary deployment, distributed NAT-friendly nodes, pure-Go cross-compilation. `scripts/migrate-from-python.py` migrates existing AutoPentest data.

## Development

```bash
go build ./...     # compile
go test ./...      # tests
```

## Task Kinds

`POST /api/projects/{id}/tasks` accepts a `kind` preset (tool subset + dedicated prompts):

| kind | Positioning | Trimming |
|---|---|---|
| `general` (default) | full web pentest | none |
| `osint` | purely passive intel | all active probing tools removed |
| `network` | network layer (hosts/ports/services/CVE) | web-depth scanners removed |
| `code` | source-code audit (deps/secrets/injection sinks) | target-probing tools removed |

Write-back tools (report_finding / finding_step / record_fact / submit_intent / knowledge_*) stay available in all kinds.

## Report Export

`GET /api/projects/{id}/report/export?format=…`: `md` / `html` / `txt` / `docx` / **`sarif`** (SARIF 2.1.0, feeds GitHub Code Scanning) / **`json`** (structured package). SARIF/JSON build directly from the findings store.

## Cost Accounting (optional)

Settings `pricing` key (USD per million tokens per model): task cost is derived from `tokens_by_model` with longest-prefix matching and a `default` fallback.

## Local Practice Range

```bash
docker compose -f docker-compose.targets.yml up -d
# DVWA :8081 · Juice Shop :3000 · WebGoat :8082 (loopback only)
```

Combine with `ARGUS_SIM=1` drill mode for zero-traffic full-chain runs. See [docs/PRACTICE.md](docs/PRACTICE.md).

## VPS Deployment (one shot)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o argus-server ./cmd/argus-server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o argus-node   ./cmd/argus-node
scp argus-server argus-node deploy-vps.sh root@your-vps:~/
ssh root@your-vps "bash deploy-vps.sh"   # systemd + UFW + random admin token + healthcheck
```

## Disclaimer

**By downloading, installing, running, or using this project in any way, you acknowledge that you have read, understood, and agreed to be bound by all terms of this disclaimer. If you do not agree, stop using and delete this project immediately.**

1. This project is provided solely for cybersecurity learning, technical research, and security testing within the scope of lawful authorization.
2. Users must strictly comply with applicable laws (e.g. the Cybersecurity Law of the PRC, Criminal Law Articles 285/286, and the laws of their own jurisdiction). **Scanning, intruding into, or damaging computer systems without authorization is a criminal offense.**
3. All operations performed by users are unrelated to the developers; users bear all legal responsibility.
4. Written authorization from the target system's owner is required before testing, and activities must stay within the authorized scope.

## License

[MIT](LICENSE)
