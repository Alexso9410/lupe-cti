# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **PyPI publishing is gated behind a repository variable.** The `publish-pypi` job runs only when `vars.PUBLISH_TO_PYPI` is `true`; until a PyPI account exists with a trusted publisher registered, it is skipped instead of failing every release. The 1.2.0 artifacts are already attached to the GitHub Release as wheel and sdist.

## [1.2.0] - 2026-12-15

### Added

- **Persistent token cache** (`lupe/token_cache.py`): Spamhaus issues a 24-hour JWT and asks clients to request only one token per window, but the CLI is a short-lived process, so every invocation logged in again and risked throttling. Tokens are now cached between runs in `token-cache.json` inside the user config directory, `0600`, written atomically. Only the token is stored, never the password or the account identifier (entries are keyed by a salted hash), and a corrupt cache just triggers a fresh login.
- **YARAify** plugin (hash) — YARA scan tasks and metadata for a sample, using the same abuse.ch Auth-Key as the other abuse.ch sources.
- **Shodan InternetDB** plugin (IP) — open ports, CVEs, hostnames and tags. No API key required.
- **RDAP** plugin (domain, IP) — machine-readable registration data over HTTPS, following the rdap.org bootstrap redirect. No API key required, and a more reliable replacement for the raw-socket whois lookup.
- **Per-source failure reporting**: enrichment now distinguishes *the query failed* from *the source found nothing*. `lupe enrich` prints a second table listing each failed source with its status and reason: `HTTP` rejections (`401`/`403`/`429`/`5xx`), transport failures (`ConnectTimeout`, `ConnectError`, DNS errors that never produce a response), and provider-level rejections returned inside a `200` (`success: false` plus the provider message). A `404` deliberately counts as *no data*: it means the source does not know the indicator, not that the query broke. Failure reasons are redacted, so URLs carrying API keys never reach the console or a log file.
- **`LUPE_ABUSECH_KEY`**: new setting for the abuse.ch Auth-Key, shown by `lupe config show` and documented in `README.md`.
- `run_enrichment_detailed()`, returning an `EnrichmentReport` with `results` and `failures`, plus the `SourceFailure` and `EnrichmentReport` models.
- **`LUPE_OPENROUTER_MODEL`**: the OpenRouter model id is now configurable instead of hardcoded, and `openrouter` provider failures are logged with the HTTP status and the provider's own error message. A retired model id, or a key without access to that model, used to return an empty analysis with no explanation.

### Changed

- **CI: `python-docx` added to the `dev` extra and `pip` upgraded before `pip-audit`.** The DOCX export tests import python-docx while the workflow installs only `.[dev]`, so ten tests failed in any clean environment (pre-existing, unrelated to this branch). The Security job also audited the runner's bundled pip, which reported twelve known pip vulnerabilities; the job now runs `python -m pip install --upgrade pip` first, after which `pip-audit` reports no known vulnerabilities.
- **Dependency: `flet` is constrained to `<1.0`.** The package declared `flet>=0.21` with no upper bound, so a clean install (and the CI matrix) picked flet 1.1.4, where `ft.Colors.WHITE70` and other constants were renamed and the deprecated controls this UI uses were removed: 73 tests failed and 30 errored at collection. The desktop UI is written against Flet 0.x (verified on 0.85.3); migrating to the 1.x API is a separate task.
- **MalwareBazaar, ThreatFox and URLhaus now require an abuse.ch Auth-Key.** abuse.ch made authentication mandatory on 2025-06-30; the plugins were still sending no credentials, so every request was answered with `401 Unauthorized`. They now send the `Auth-Key` header and are only loaded when `LUPE_ABUSECH_KEY` is configured. These three moved from *free, no key required* to *keyed*.

### Fixed

- **`lupe --version` did not exist.** Running it printed Typer's "No such option" error panel. There is now a `--version` flag, and `lupe.__version__` is derived from the installed package metadata instead of a hardcoded string that had drifted (the package claimed 1.0.0 while `pyproject.toml` said 1.1.0). Run `pip install -e .` after bumping the version so the metadata matches.
- **Hybrid Analysis was dead for current API keys.** It queried `POST /api/v2/search/hash` on the `www` host. That endpoint was withdrawn in API 2.35.0 and now answers `410 Gone` for keys created afterwards, and `www` only redirects to the bare domain. It now uses the supported per-hash lookup, `GET https://hybrid-analysis.com/api/v2/overview/<sha256>`, with the `User-Agent: Falcon Sandbox` header the API requires. Only SHA256 is advertised, because that endpoint is keyed by SHA256. A retired endpoint is now reported as a failure instead of looking like "no data".
- **Spamhaus queries use the `history` mode** instead of `live`: a live-only query returned nothing for C2 infrastructure whose listing had rotated out, which is precisely what an investigation needs to see. Each hit now reports dataset, botnet family, first-seen date, validity window, ASN and country, and severity distinguishes a currently valid listing (`high`, marked `VIGENTE`) from a historical one (`medium`).
- **Spamhaus never worked.** The plugin queried `api.spamhaus.org/api/v2/intel/ipv4/<ip>` and `/intel/domain/<domain>`, endpoints that do not exist in Spamhaus's API, so it could only ever return nothing. It now uses the documented Intelligence API: a login with username/password (`POST /api/v1/login`, realm `intel`) returns a 24-hour JWT, and lookups go to `/api/intel/v1/byobject/cidr/<DATASET>/listed/live/<IP>`. Spamhaus asks clients to request only one token per 24-hour window, so the token is cached at module level; a `403` drops the cached token and reports an authentication failure. Domain reputation needs a different endpoint and is no longer advertised until it is verified against the live API.
- **URLhaus sent its request body as JSON while the abuse.ch v1 endpoint expects form data.** Every lookup was answered with `200 OK` and an empty body, so the plugin crashed on `response.json()` and never returned a result — with or without an API key. The three lookups (`url/`, `host/`, `payload/`) now post form-encoded bodies. ThreatFox is the opposite case and correctly keeps its JSON body; MalwareBazaar already used form data.
- Transport failures (`ConnectTimeout`, DNS `ConnectError`) were swallowed by `except httpx.RequestError: return None` in every plugin and produced no HTTP response, so nothing could observe them. They are now recorded per source.
- Provider rejections inside a `200` response (e.g. IPQualityScore `success: false` with "insufficient credits") were silently turned into `None`; the provider message is now reported.
- Authentication and rate-limit failures were swallowed into `None`, making a dead or unauthenticated integration look identical to a clean result. A `429` from VirusTotal's free tier looked the same as "no detections".
- API keys could reach logs and error messages through request URLs; failure reasons now redact any URL.

### Security

- **Credentials have a single store.** The desktop Settings panel used to write API keys to `lupe.toml`, a file nothing in the application reads: the panel appeared to save keys that the enrichment pipeline never saw. It now merges them into `.env` (or the environment), which is what `Settings` actually loads. No secret is duplicated into a second file.
- **Atomic, backed-up, permission-restricted writes.** The credential file is written through a temporary file plus `os.replace`, so an interruption cannot truncate it; unrelated lines and comments are preserved, a blank form field never erases a stored key, a timestamped backup is kept, and the file is set to `0600` where the platform supports it. Only variable *names* are ever logged.
- **Stored secrets are no longer displayed.** `load_settings()` returns secret fields empty, so the desktop app cannot show a stored credential on screen (or into a screenshot or crash report). `configured_fields()` reports only *which* fields are set.
- The desktop Settings panel now exposes `abusech_key`, `spamhaus_key`, `phishtank_key`, `pulsedive_key`, `googlesb_key`, `emailrep_key` and `openrouter_model`; every field maps explicitly to a `LUPE_*` variable, and a test enforces that mapping.

### Compatibility

- `run_enrichment(ioc, settings) -> list[EnrichmentResult]` keeps its exact signature and behaviour, so the CLI, the email analyzer and the Flet views are unaffected.
- `lupe enrich --json` still emits a plain array of results.

## [1.0.0] - 2026-06-21

### Added

- **Rebrand**: Renamed package from `centinela` to `lupe-cti`, CLI from `centinela` to `lupe`
- **Multi-LLM Analysis**: Strategy pattern with 4 providers — Ollama (local), OpenAI, Anthropic, OpenRouter
- **Terminal UI**: Interactive TUI built with Textual featuring 6 screens (Home, Enrich, Settings, MISP, Plugins, Cases)
- **TUI Settings Panel**: Visual API key editor with live validation, signup links, and secure persistence (chmod 600)
- **MISP Integration**: Pull/push indicators to MISP instances via raw REST API (`lupe misp pull/push`)
- **5 New Enrichment Plugins**:
  - Blocklist.de — IP reputation (free, no key)
  - Spamhaus — IP/domain reputation (free with key)
  - crt.sh — Certificate transparency for domains (free, no key)
  - Hybrid Analysis — Hash/URL sandbox analysis (freemium)
  - Censys — IP/domain/certificate intelligence (freemium)
- **Security Hardening**:
  - Secret redaction in log output (`lupe/security/redact.py`)
  - IOC input validation with per-type max lengths (`lupe/security/validation.py`)
  - HTTPS-only transport enforcement (`lupe/security/https_only.py`)
  - Token-bucket rate limiter for plugin concurrency (`lupe/security/rate_limit.py`)
  - Pre-commit hooks: gitleaks, ruff, bandit
- **CI/CD Pipeline**:
  - Matrix CI: Ubuntu 22.04/24.04, Debian 12, Windows, Python 3.10-3.12
  - PyPI release workflow with cibuildwheel and trusted publishing
  - CodeQL analysis (weekly + PR)
  - Dependency review on PRs
  - Dependabot configuration
  - PR and issue templates
- **XDG-Compliant Paths**: `platformdirs` integration for cross-platform data/config/cache directories
- **Migration Command**: `lupe migrate-from-centinela` with automatic backup
- **Logo Assets**: SVG logo (primary + mono variant), .desktop file, groff manpage
- **Export Formats**: Obsidian Markdown (with MITRE ATT&CK tags), JSON, PDF reports
- **Email Analysis**: .eml parser with SPF/DKIM/DMARC validation, phishing score
- **Ruff Configuration**: Code formatting and linting with zero errors across the entire codebase

### Changed

- Package name: `centinela` → `lupe-cti`
- CLI command: `centinela` → `lupe`
- Desktop command: `centinela-desktop` → `lupe-desktop`
- Environment variable prefix: `CENTINELA_*` → `LUPE_*`
- Database path: `~/.centinela/centinela.db` → XDG-compliant `~/.local/share/lupe/lupe.db`
- Config path: `~/.centinela/` → `~/.config/lupe/`
- AI analysis: from hardcoded Ollama to pluggable multi-LLM architecture
- Desktop UI: from pywebview (WebView) to Textual (terminal-native TUI)
- Plugin concurrency: configurable semaphore limit (default: 5)

### Deprecated

Nothing — this is a clean-slate rebrand with no backward compatibility layer.

### Removed

- **pywebview Desktop Frontend**: Replaced by Textual TUI
- **`centinela_kimi_frontend.html`**: Legacy web frontend eliminated
- **`centinela-desktop.py`**: Legacy standalone launcher eliminated
- **`CENTINELA_*` Environment Variables**: All replaced by `LUPE_*` equivalents
- **Backward Compatibility**: No aliases or shims for old names (intentional hard cut)

### Fixed

- Ruff lint errors: 247 errors across 97 files resolved (I001, E501, F841, F401, W293, W291, N806, N999)
- Plugin test coverage gaps in legacy plugins
- Input validation for IOC values with per-type length limits
- Transport security: all external HTTP calls now enforce HTTPS

### Security

- HTTPS-only transport for all external API calls (localhost Ollama exempted)
- IOC input validation with per-type max lengths (IPv4=15, domain=253, SHA256=64, URL=2048, absolute max=4096)
- Secret redaction in CLI output and log formatters
- Token-bucket rate limiter with configurable `max_requests` / `per_seconds`
- Pre-commit hooks enforce gitleaks (secret detection), ruff (lint + format), bandit (security)
- CI pipeline runs bandit, pip-audit, mypy, and CodeQL on every PR
- Config directory permissions restricted to 700 on Linux
- Config file permissions restricted to 600 on Linux (TUI settings persistence)

[1.0.0]: https://github.com/Alexso9410/lupe-cti/releases/tag/v1.0.0
