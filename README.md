<p align="center">
  <img src="assets/lupe-logo/lupe-banner.svg" alt="Lupe CTI — Cyber Threat Intelligence" width="100%">
</p>

<p align="center">
  <strong>Cyber Threat Intelligence for OSINT, Forensics & Incident Response</strong>
</p>

<p align="center">
  <a href="https://github.com/Alexso9410/lupe-cti/actions/workflows/ci.yml"><img src="https://github.com/Alexso9410/lupe-cti/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Alexso9410/lupe-cti/actions/workflows/codeql.yml"><img src="https://github.com/Alexso9410/lupe-cti/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python"></a>
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/badge/code%20style-ruff-000000" alt="Ruff"></a>
  <a href="https://github.com/Alexso9410/lupe-cti/blob/lupe-cti-v1/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT"></a>
</p>

---

**Lupe CTI** is an open-source CLI tool for enriching Indicators of Compromise (IOCs) by querying multiple threat intelligence sources in parallel. Built for OSINT researchers, forensic analysts, incident responders, and blue team operators, it combines a powerful plugin-based enrichment engine with multi-provider LLM analysis and an interactive terminal UI.

Unlike monolithic threat intel platforms, Lupe CTI runs locally, respects your data privacy, and integrates seamlessly into forensic workflows and Linux distributions. It was designed from the ground up with a security-first mindset: HTTPS-only transport, secret redaction, input validation, and rate limiting are built into the core.

## Features

- **IOC Enrichment** — 25+ built-in plugins for IP, domain, URL, hash, email, phone, and username lookups
- **Multi-LLM Analysis** — AI-powered analysis via Ollama (local), OpenAI, Anthropic, or OpenRouter
- **Desktop App** — Native desktop GUI built with Flet (Material Design 3) for visual exploration
- **MISP Integration** — Pull/push indicators to/from MISP instances via raw REST API
- **Security-First** — HTTPS-only transport, IOC validation, secret redaction, token-bucket rate limiting
- **XDG-Compliant** — Data, config, and cache directories follow platform conventions (Linux, Windows, macOS)
- **Cross-Platform** — Native support for Linux, Windows, and macOS
- **Plugin Architecture** — Easy to extend with custom enrichment plugins
- **Export Formats** — Obsidian Markdown, JSON, and PDF report generation
- **Open Source** — MIT licensed, community-driven

## Installation

### pipx (recommended)

```bash
pipx install lupe-cti
```

### pip

```bash
pip install lupe-cti
```

### From source

```bash
git clone https://github.com/Alexso9410/lupe-cti.git
cd lupe
pip install -e ".[dev]"
```

### Debian / Ubuntu

Lupe CTI is designed for integration into forensic Linux distributions. Package repository inclusion is planned.

### Windows

```powershell
pipx install lupe-cti
# or
pip install lupe-cti
```

## Quick Start

```bash
# Show help
lupe --help

# Enrich an IP address
lupe enrich 8.8.8.8

# Enrich a domain
lupe enrich example.com

# Enrich a hash
lupe enrich 44d88612fea8a8f36de82e1278abb02f

# Launch the desktop app
lupe-desktop

# Pull indicators from MISP
lupe misp pull --tag osint --days 7

# Migrate data from legacy Centinela installation
lupe migrate-from-centinela
```

## Configuration

Lupe CTI uses environment variables with the `LUPE_` prefix. You can set them in a `.env` file in your working directory or export them in your shell.

### Environment Variables

| Variable | Description | Default |
|---|---|---|
| `LUPE_OLLAMA_BASE_URL` | Ollama server URL | `http://localhost:11434` |
| `LUPE_OLLAMA_MODEL` | Ollama model name | `gemma4:31b-cloud` |
| `LUPE_LLM_PROVIDER` | LLM provider (`ollama`, `openai`, `anthropic`, `openrouter`) | *(empty = skip AI)* |
| `LUPE_OPENAI_API_KEY` | OpenAI API key | — |
| `LUPE_ANTHROPIC_API_KEY` | Anthropic API key | — |
| `LUPE_OPENROUTER_API_KEY` | OpenRouter API key | — |
| `LUPE_OPENROUTER_MODEL` | OpenRouter model id (e.g. `deepseek/deepseek-chat`) | `anthropic/claude-sonnet-4-20250514` |
| `LUPE_MISP_URL` | MISP instance URL | — |
| `LUPE_MISP_KEY` | MISP API key | — |
| `LUPE_VIRUSTOTAL_KEY` | VirusTotal API key | — |
| `LUPE_ABUSEIPDB_KEY` | AbuseIPDB API key | — |
| `LUPE_ABUSECH_KEY` | abuse.ch Auth-Key (MalwareBazaar, ThreatFox, URLhaus) | — |
| `LUPE_SHODAN_KEY` | Shodan API key | — |
| `LUPE_OTX_KEY` | AlienVault OTX key | — |
| `LUPE_URLSCAN_KEY` | URLScan.io API key | — |
| `LUPE_HIBP_KEY` | Have I Been Pwned API key | — |
| `LUPE_GREYNOISE_KEY` | GreyNoise API key | — |
| `LUPE_IPQS_KEY` | IPQualityScore API key | — |
| `LUPE_NUMVERIFY_KEY` | NumVerify API key | — |
| `LUPE_SPAMHAUS_KEY` | Spamhaus pre-issued token (optional) | — |
| `LUPE_SPAMHAUS_USERNAME` | Spamhaus API profile username — may be auto-generated (e.g. `abc12345@123456`), not necessarily your account email | — |
| `LUPE_SPAMHAUS_PASSWORD` | Password shown when that API profile was created | — |
| `LUPE_HYBRID_ANALYSIS_KEY` | Hybrid Analysis API key | — |
| `LUPE_CENSYS_ID` | Censys API ID | — |
| `LUPE_CENSYS_SECRET` | Censys API secret | — |
| `LUPE_TRUSTED_AUTHSERV_IDS` | Comma-separated authserv-ids of your own receiving servers (e.g. `mx.example.com,mx2.example.com`) trusted for Authentication-Results / Received-SPF verdicts when parsing emails | *(empty = trust no verdict; SPF/DKIM/DMARC stay `none`)* |
| `LUPE_DB_PATH` | Custom database path | XDG default |

### Settings File

Lupe CTI stores its configuration in `~/.config/lupe/lupe.toml` (XDG-compliant). On Windows: `%APPDATA%\Lupe\lupe.toml`. The desktop app settings panel provides a visual editor for all API keys.

### Getting API Keys

| Provider | Free Tier | Sign Up |
|---|---|---|
| VirusTotal | Yes (limited) | [virustotal.com](https://www.virustotal.com/gui/join-us) |
| AbuseIPDB | Yes | [abuseipdb.com](https://www.abuseipdb.com/register) |
| abuse.ch (MalwareBazaar / ThreatFox / URLhaus) | Yes | [auth.abuse.ch](https://auth.abuse.ch/) |
| Shodan | Yes (limited) | [shodan.io](https://account.shodan.io/register) |
| OTX | Yes | [otx.alienvault.com](https://otx.alienvault.com/) |
| URLScan | Yes | [urlscan.io](https://urlscan.io/user/signup/) |
| HIBP | Paid | [haveibeenpwned.com](https://haveibeenpwned.com/API/Key) |
| GreyNoise | Yes (community) | [greynoise.io](https://viz.greynoise.io/signup) |
| IPQualityScore | Yes | [ipqualityscore.com](https://www.ipqualityscore.com/create-account) |
| Spamhaus | Yes | [spamhaus.com](https://spamhaus.com/) |
| Hybrid Analysis | Yes | [hybrid-analysis.com](https://www.hybrid-analysis.com/signup) |
| Censys | Yes | [censys.io](https://censys.io/register) |
| OpenAI | Paid | [platform.openai.com](https://platform.openai.com/signup) |
| Anthropic | Paid | [console.anthropic.com](https://console.anthropic.com/) |
| OpenRouter | Yes (limited) | [openrouter.ai](https://openrouter.ai/) |

> **abuse.ch requires an Auth-Key since 30 June 2025.** One key covers MalwareBazaar, ThreatFox and URLhaus. Get it at [auth.abuse.ch](https://auth.abuse.ch/): sign in with GitHub or Google, connect at least one identity provider (a second one is recommended for recovery), then generate the Auth-Key from your profile. Without `LUPE_ABUSECH_KEY` those three plugins are not loaded at all — that is deliberate, because an unauthenticated request only returns `401 Unauthorized`.

### Reading the output: failed source vs no data

These two outcomes are different and the CLI now shows them apart:

- **No data** — the source answered correctly and had nothing on this IOC. Nothing is printed; it is a legitimate result. A `404` counts here: it means the source does not know the indicator, not that the query was broken.
- **Failed source** — the query itself failed. The `lupe enrich` output prints an extra table listing each failed source, its status and the reason. Three kinds are distinguished:
  - `HTTP …` — the provider rejected the request: `401`/`403` (bad or missing key), `429` (rate limit), `5xx`.
  - transport errors (`ConnectTimeout`, `ConnectError`, DNS failures) — reported without an HTTP status, because the request never completed.
  - provider-level rejections inside a `200` response, for example `success: false` with `"You have insufficient credits"`. These carry the provider's own message.

If you see no findings at all, check that extra table before assuming the IOC is clean: a rejected or rate-limited query produces no data either, and previously looked identical to a negative answer. Rate limits to watch: VirusTotal's free tier allows roughly 4 requests per minute, and EmailRep returns `429` once its free quota is used.

```bash
# A rate-limited or unauthenticated run now explains itself
lupe enrich d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70
```

## Plugins

### Built-in (Free, No Key Required)

| Plugin | IOC Types | Description |
|---|---|---|
| Whois | IP, Domain | WHOIS registration data |
| IPInfo | IP | Geolocation and ASN data |
| PhoneStatic | Phone | Phone number formatting and carrier |
| WhatsMyName | Username | Username enumeration across platforms |
| IPQuery | IP | IP geolocation and threat data |
| CertSh | Domain | Certificate transparency logs |
| CIRCL Hashlookup | Hash | Known file hash lookup |
| Holehe | Email | Account discovery by email |
| Blocklist.de | IP | Blocklist aggregation |
| crt.sh | Domain | Certificate transparency (Sectigo) |
| Shodan InternetDB | IP | Open ports, CVEs, hostnames and tags (no key) |
| RDAP | Domain, IP | Registration data over HTTPS (replaces whois) |

### Keyed (API Key Required)

| Plugin | IOC Types | Env Var |
|---|---|---|
| MalwareBazaar | Hash | `LUPE_ABUSECH_KEY` |
| ThreatFox | IP, Domain, URL, Hash | `LUPE_ABUSECH_KEY` |
| URLhaus | URL, Domain, IP, Hash | `LUPE_ABUSECH_KEY` |
| YARAify | Hash | `LUPE_ABUSECH_KEY` |
| VirusTotal | IP, Domain, URL, Hash | `LUPE_VIRUSTOTAL_KEY` |
| AbuseIPDB | IP | `LUPE_ABUSEIPDB_KEY` |
| Shodan | IP | `LUPE_SHODAN_KEY` |
| OTX | IP, Domain, Hash | `LUPE_OTX_KEY` |
| URLScan | URL, Domain | `LUPE_URLSCAN_KEY` |
| Have I Been Pwned | Email | `LUPE_HIBP_KEY` |
| GreyNoise | IP | `LUPE_GREYNOISE_KEY` |
| IPQualityScore | IP, Domain, Phone | `LUPE_IPQS_KEY` |
| NumVerify | Phone | `LUPE_NUMVERIFY_KEY` |
| EmailRep | Email | `LUPE_EMAILREP_KEY` |
| Google Safe Browsing | URL, Domain | `LUPE_GOOGLESB_KEY` |
| PhishTank | URL | `LUPE_PHISHTANK_KEY` |
| Pulsedive | IP, Domain, URL | `LUPE_PULSEDIVE_KEY` |
| Spamhaus | IP | `LUPE_SPAMHAUS_USERNAME` + `LUPE_SPAMHAUS_PASSWORD`, or `LUPE_SPAMHAUS_KEY` |
| Hybrid Analysis | Hash (SHA256) | `LUPE_HYBRID_ANALYSIS_KEY` |
| Censys | IP, Domain, Hash | `LUPE_CENSYS_ID` + `LUPE_CENSYS_SECRET` |

### Adding a Custom Plugin

Create a new file in `lupe/enrichment/`:

```python
# lupe/enrichment/my_plugin.py
from __future__ import annotations

import httpx

from lupe.enrichment.base import EnrichmentPlugin, EnrichmentResult
from lupe.models import IOC, IOCType


class MyPlugin(EnrichmentPlugin):
    name = "my_plugin"
    supported_ioc_types = {IOCType.ipv4, IOCType.domain}
    requires_api_key = False

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        resp = await client.get(f"https://api.example.com/{ioc.value}")
        if resp.status_code != 200:
            return None
        data = resp.json()
        return EnrichmentResult(
            source=self.name,
            raw=data,
            summary=f"Found {len(data.get('results', []))} results",
        )
```

Then register it in `lupe/enrichment/__init__.py` by adding it to the `_build_plugins()` function.

## Multi-LLM

Lupe CTI supports multiple LLM providers for AI-powered threat analysis. Set `LUPE_LLM_PROVIDER` to select one.

| Provider | Best For | Cost | Setup |
|---|---|---|---|
| `ollama` | Local analysis, air-gapped environments | Free | Install Ollama, pull a model |
| `openai` | High-quality analysis | Paid | Set `LUPE_OPENAI_API_KEY` |
| `anthropic` | Detailed reasoning | Paid | Set `LUPE_ANTHROPIC_API_KEY` |
| `openrouter` | Access to many models with a single key | Freemium | Set `LUPE_OPENROUTER_API_KEY` and `LUPE_OPENROUTER_MODEL` |

```bash
# Example: Use OpenAI for analysis
export LUPE_LLM_PROVIDER=openai
export LUPE_OPENAI_API_KEY=sk-...
lupe enrich 8.8.8.8

# Example: Use local Ollama (default)
export LUPE_LLM_PROVIDER=ollama
lupe enrich 8.8.8.8

# Example: Use OpenRouter (pick a model your account can access)
export LUPE_LLM_PROVIDER=openrouter
export LUPE_OPENROUTER_API_KEY=sk-or-v1-...
export LUPE_OPENROUTER_MODEL=deepseek/deepseek-chat
lupe enrich 8.8.8.8
```

> **OpenRouter model ids get retired.** `LUPE_OPENROUTER_MODEL` must name a model your account can access; browse them at [openrouter.ai/models](https://openrouter.ai/models). If a request fails, the provider logs the HTTP status and the message OpenRouter returned (for example `No endpoints found for model`) instead of silently returning an empty analysis. If you see no AI analysis, check `lupe config show` for the resolved provider and model, then the logs for an `OpenRouter request failed` warning.

## MISP Integration

Lupe CTI can pull and push indicators to/from [MISP](https://www.misp-project.org/) instances.

```bash
# Configure MISP
export LUPE_MISP_URL=https://misp.example.com
export LUPE_MISP_KEY=your-misp-api-key

# Pull indicators from the last 7 days
lupe misp pull --days 7

# Pull with tag filter
lupe misp pull --tag osint --days 30

# Push an IOC to MISP
lupe misp push 8.8.8.8 --tags suspicious,investigation
```

## Security

### Threat Model

Lupe CTI processes untrusted network data (IOC values, API responses) and handles sensitive credentials (API keys). The security model addresses:

- **Credential exposure**: All API keys are redacted in logs and CLI output
- **Transport security**: HTTPS-only for all external requests (except localhost Ollama)
- **Input validation**: IOC values are length-checked and type-validated before processing
- **Rate limiting**: Token-bucket rate limiter prevents API abuse
- **Config security**: Config directory has restricted permissions (chmod 700 on Linux)

### Hardening Applied

- Secret redaction in log output (`lupe/security/redact.py`)
- IOC input validation with per-type max lengths (`lupe/security/validation.py`)
- HTTPS-only transport enforcement (`lupe/security/https_only.py`)
- Token-bucket rate limiter for plugin concurrency (`lupe/security/rate_limit.py`)
- Pre-commit hooks: gitleaks (secrets), ruff (lint/format), bandit (security)
- CI pipeline: bandit, pip-audit, mypy, CodeQL analysis

### Credential storage

API keys have exactly one store: the environment or `.env`. Nothing is duplicated into a second file, because two copies widen the attack surface and let a stale value win silently.

- The desktop Settings panel writes to `.env` atomically (temporary file plus `os.replace`) and preserves every unrelated line and comment. A blank form field never deletes a stored key.
- Before each write a timestamped backup is kept, and the file is restricted to `0600` where the platform supports it. Only variable names are ever logged, never values.
- The panel never displays a stored secret back: `load_settings()` returns secret fields empty. To see *which* keys are configured, use `lupe config show` or `configured_fields()` in the app.
- `lupe.toml` is no longer used for secrets. If you have one from an older version, its keys are ignored; move them into `.env`.
- **Short-lived API tokens are cached between runs.** Providers such as Spamhaus issue a 24-hour JWT and ask clients to request only one per window, so the token is stored in `token-cache.json` inside the user config directory, not in the repository. The cache holds only the token — never the password — and its entry key is a salted hash, so the file does not reveal which account it belongs to. It is written `0600` and atomically; a corrupt or missing file simply means "log in again". On Windows POSIX modes do not apply, so these files rely on the per-user configuration directory (`%LOCALAPPDATA%`), which other users cannot read.
- If you installed Lupe from a wheel while developing, run `pip install -e .` so the app runs the code in your working copy instead of a stale copy in `site-packages`.

### Reporting Vulnerabilities

Please report security vulnerabilities via [GitHub Security Advisories](https://github.com/Alexso9410/lupe-cti/security/advisories/new). Do **not** open a public issue for security reports.

We aim to acknowledge reports within 48 hours and provide a fix timeline within 7 days.

## Architecture

Lupe CTI follows a layered architecture:

```
lupe/
  cli.py              # Typer CLI entry point
  config.py           # Settings singleton (pydantic-settings + platformdirs)
  ioc_detect.py       # IOC type detection (regex-based)
  models.py           # Core data models (IOC, EnrichmentResult)
  analysis.py         # Multi-LLM analysis orchestrator
  db.py               # SQLite persistence layer
  migrate.py          # Legacy Centinela migration
  enrichment/         # Plugin system (25+ plugins)
    base.py           # EnrichmentPlugin ABC
    __init__.py       # Plugin registry + parallel runner
    *.py              # Individual plugins
  llm/                # Multi-LLM provider system
    base.py           # LLMProvider ABC
    registry.py       # Provider factory
    ollama.py         # Ollama provider
    openai.py         # OpenAI provider
    anthropic.py      # Anthropic provider
    openrouter.py     # OpenRouter provider
  security/           # Security hardening
    redact.py         # Secret redaction
    validation.py     # IOC input validation
    https_only.py     # HTTPS transport enforcement
    rate_limit.py     # Token-bucket rate limiter
  integrations/       # External integrations
    misp.py           # MISP REST client
  export/             # Export formats
    obsidian.py       # Obsidian Markdown
    json_export.py    # JSON
    pdf_report.py     # PDF (ReportLab)
  flet/               # Desktop app (Flet)
    app.py            # Main Flet application
    theme.py          # Color palette
    views/            # App views (Home, Enrich, Settings, MISP, Plugins, Cases)
```

For detailed design documentation, see [openspec/changes/lupe-cti-v1/design.md](openspec/changes/lupe-cti-v1/design.md).

## Development

```bash
# Clone and install dev dependencies
git clone https://github.com/Alexso9410/lupe-cti.git
cd lupe
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=lupe --cov-report=term-missing

# Lint
ruff check lupe/ tests/

# Format
ruff format lupe/ tests/

# Type check
mypy lupe/

# Security scan
bandit -r lupe/
pip-audit

# All checks at once
make all
```

### Adding a Plugin

See the [Contributing Guide](CONTRIBUTING.md) for a step-by-step tutorial on writing enrichment plugins.

### Coding Standards

- **TDD**: Tests first, implementation second
- **Conventional Commits**: All commit messages follow the [Conventional Commits](https://www.conventionalcommits.org/) specification
- **Ruff**: Code formatting and linting via [Ruff](https://github.com/astral-sh/ruff)
- **Type hints**: All public functions must have type annotations
- **Async**: All enrichment plugins use `async/await` with `httpx.AsyncClient`

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Roadmap

- [ ] Multi-MISP consumer support
- [ ] Additional enrichment plugins (GreyNoise Community, Shodan InternetDB)
- [ ] Web dashboard
- [ ] STIX/TAXII export
- [ ] Automated threat scoring
- [ ] Plugin marketplace
- [ ] Docker image for containerized deployment

## License

Lupe CTI is released under the [MIT License](LICENSE).

## Acknowledgments

Lupe CTI stands on the shoulders of the open-source threat intelligence community:

- [abuse.ch](https://abuse.ch/) — ThreatFox, URLhaus, MalwareBazaar
- [MISP Project](https://www.misp-project.org/) — Threat intelligence sharing platform
- [Flet](https://flet.dev/) — Desktop app framework (Material Design 3)
- [Typer](https://typer.tiangolo.com/) — CLI framework
- [httpx](https://www.python-httpx.org/) — Async HTTP client
- [platformdirs](https://github.com/platformdirs/platformdirs) — Cross-platform directory resolution
- The forensic Linux distribution community for inspiring security-first tooling
