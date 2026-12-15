# AI Scan alerts remediation

Feature: fix the 9 confirmed-real GitHub AI Scan alerts in one PR and track the triage of 5 pending alerts.
Status: work units committed on fix/ai-scan-alerts (native review pending).

## Specs

- S1 (alert #26, ai-scan/cwe-732, lupe/cli.py:1167): "The config set command writes the credential file without restricting its permissions. If the config directory exists with normal 0755 permissions and the file is newly created under a 022 umask, API keys saved there are readable by other local users." Fix: write the credential file with owner-only permissions (0600) and ensure the config directory is owner-only (0700), without breaking existing files or values.
- S2 (alert #14, ai-scan/cwe-693, lupe/email_parser.py:252): "Reply-To is absent from PERSISTED_HEADERS, so this condition is always false and every parsed email has reply_to=None. Consequently, compute_phishing_score can never execute its Reply-To versus From domain mismatch check, and neither reports nor the AI receive the reply destination." Fix: persist/parse Reply-To so reply_to is populated and the mismatch check is reachable.
- S3 (alert #13, ai-scan/cwe-20, lupe/email_parser.py:460): "The email parser removes entire HTML tags, including href and src values, and prefers any text/plain alternative over the HTML part. A phishing email can put a malicious URL only in an anchor target or HTML alternative, leaving it absent from parsed.body_text." Fix: preserve/extract URLs from anchor href and src attributes so HTML-only destinations are not lost.
- S4 (alert #21, ai-scan/cwe-345, lupe/email_parser.py:312): "The parser accepts the first Authentication-Results header without verifying that its authserv-id belongs to a trusted receiving server. A malicious email can include fabricated SPF, DKIM, and DMARC pass results... Received-SPF is similarly accepted without establishing its source." Fix: verify the Authentication-Results authserv-id against a trusted local receiving server identity before trusting results (and likewise do not blindly trust Received-SPF from unverified sources).
- S5 (alert #18, ai-scan/cwe-1333, lupe/email_parser.py:513): "The complete decoded HTML body is passed to _strip_html_tags before MAX_BODY_LENGTH is applied. Its regular expression <[^>]+> takes quadratic work on a body consisting of many opening angle brackets without a closing bracket..." Fix: bound the HTML input before tag stripping and/or replace the quadratic regex so pathological HTML cannot cause quadratic CPU.
- S6 (alert #22, ai-scan/cwe-693, lupe/email_parser.py:576): "Only MIME parts with an explicit attachment disposition are analyzed. An attacker can provide an executable file as a named inline part or omit its disposition, causing its hash and executable status to be omitted and avoiding the phishing score penalty." Fix: analyze named/inline/undispositioned attachment parts too so their hash and executable status are reported.
- S7 (alert #19, ai-scan/cwe-359, lupe/email_analyzer.py:428): "The parser stores the complete Authentication-Results smtp.mailfrom value as spf_domain, which commonly contains a full mailbox address rather than just a domain. The phishing prompt includes that value verbatim outside the header-redaction path even when llm_redact_pii is enabled." Fix: never send the full mailbox to the LLM; extract only the domain and/or apply the same redaction path used for email headers.
- S8 (alert #25, ai-scan/cwe-400, lupe/email_analyzer.py:700): "An email body can contain hundreds of distinct URLs and domains, and analysis starts enrichment for all of them at once. Each IOC creates its own plugin concurrency limit and HTTP clients, so a crafted email can cause thousands of concurrent outbound requests..." Fix: bound the enrichment fan-out (cap the number of IOCs enriched per email analysis) so a crafted email cannot cause unbounded concurrent requests.
- S9 (alert #24, ai-scan/cwe-200, lupe/enrichment/virustotal.py:56): "When a VirusTotal key is configured, every URL extracted from an analyzed email is submitted to the VirusTotal scan endpoint rather than only queried for an existing report. Password-reset links, invitation URLs, and other bearer-token URLs can thereby be visited and shared through VirusTotal..." Fix: stop automatic URL submission to the VirusTotal scan endpoint; only query for existing URL reports (lookup) without submitting URLs for scanning.
- S10 (alert #23, ai-scan/cwe-200, lupe/flet/views/enrich.py:236): "The desktop enrichment view sends IOC values and raw enrichment data directly to the selected LLM provider without the secret redaction used by the normal analysis path. A URL IOC containing an API key or token in its query string is therefore disclosed to a cloud provider even when llm_redact_pii is enabled." Fix: apply the same secret redaction as lupe/analysis.py (redact_secrets from lupe/security/redact.py) to the desktop AI prompt when llm_redact_pii is enabled.
- S11 (alert #20, ai-scan/cwe-116, lupe/flet/views/enrich.py:237): "The AI analysis prompt embeds third-party enrichment summaries and raw_data (e.g. WHOIS, threat feed text controlled by adversaries), and the raw LLM response is assigned directly to an ft.Markdown control. Indirect prompt injection can cause the model to emit Markdown images whose URLs encode the IOC and enrichment context, which the renderer fetches automatically..." Fix: sanitize the LLM Markdown output before assigning it to the ft.Markdown control (strip/neutralize Markdown image and remote-image constructs) and state in the prompt that enrichment data is untrusted data, not instructions.
- S12 (alert #17, ai-scan/cwe-116, lupe/flet/views/email.py:258): "Attacker-controlled email headers and attachment filenames are interpolated into Markdown without escaping and displayed using ft.Markdown. An email with a Subject such as ![preview](https://attacker.example/tracker.png) causes the report renderer to load an attacker-controlled remote image when the analyst analyzes the file..." Fix: Markdown-escape untrusted email values (subject, from, to, attachment filenames) before interpolation into the report.
- S13 (alert #16, ai-scan/cwe-918, lupe/enrichment/whats_my_name.py:181): "The username plugin interpolates uri_check values from the downloaded WhatsMyName dataset directly into outbound HEAD requests without validating scheme, host, or resolved addresses. Dataset integrity pinning is inactive and cached entries are also trusted without validation." Fix: validate each uri_check URL with lupe/security/https_only.py enforce_safe_url before making the HEAD request (including entries read from cache), and skip entries that fail validation.
- S14 (alert #15, ai-scan/cwe-732, lupe/db.py:97): "The SQLite database and its parent data directories are created without restrictive permissions. On POSIX systems using umask 022 and a traversable home directory, the database is readable by other local users, while ensure_dirs restricts only the separate configuration directory." Fix: on POSIX (skip on Windows as in lupe/integrations/token_cache.py) restrict the database parent directory to 0700 and the database file to 0600 when created.

## Tasks

- T1 | S1 | route: bounded writer (lupe/cli.py + tests) | commit: 23708eb
- T2 | S2 | route: bounded writer (lupe/email_parser.py + tests) | commit: 93e5d08
- T3 | S3 | route: bounded writer (lupe/email_parser.py + tests) | commit: 93e5d08
- T4 | S4 | route: bounded writer (lupe/email_parser.py + tests) | commit: 93e5d08
- T5 | S5 | route: bounded writer (lupe/email_parser.py + tests) | commit: 93e5d08
- T6 | S6 | route: bounded writer (lupe/email_parser.py + tests) | commit: 93e5d08
- T7 | S7 | route: bounded writer (lupe/email_analyzer.py + tests) | commit: 60031e8
- T8 | S8 | route: bounded writer (lupe/email_analyzer.py + tests) | commit: 60031e8
- T9 | S9 | route: bounded writer (lupe/enrichment/virustotal.py + tests) | commit: 2a86017
- T10 | triage | route: read-only explorer (5 pending AI Scan alerts: flet/views/enrich.py:236, :237; flet/views/email.py:258; enrichment/whats_my_name.py:181; db.py:97) | commit: none (done: triage closed, all 5 REAL)
- T11 | S10, S11 | route: bounded writer (lupe/flet/views/enrich.py + tests) | commit: cfec76a
- T12 | S12 | route: bounded writer (lupe/flet/views/email.py + shared markdown sanitizer + tests) | commit: cfec76a
- T13 | S13 | route: bounded writer (lupe/enrichment/whats_my_name.py + tests) | commit: c7e60e2
- T14 | S14 | route: bounded writer (lupe/db.py + tests) | commit: 76dcc27

## Log

- L1 (user, verbatim):
como anda el perfil ahora? sigamos con lo que quedo pendiente en la otra sesion  Al volver, seguimos con esto

 1. Confirmar que los subagentes ya salen con opencode-go.
 2. Cerrar el triaje de las 5 alertas de AI Scan que quedaron sin verificar
    (flet/views/enrich.py:236 y :237, flet/views/email.py:258, whats_my_name.py:181, db.py:97).
 3. Arreglar en un PR las 9 alertas ya confirmadas como reales.

 Un dato práctico: esta conversación ya va por el 78% del contexto, así que arrancar una sesión
 nueva también me deja más espacio para el trabajo de arreglos.
- L2 (user decision, verbatim): "Sí, las 5 también en este PR"
- L3 (evidence): triage of the 5 pending alerts closed — all 5 confirmed REAL (#23 enrich.py:236 secret redaction missing; #20 enrich.py:237 unsanitized LLM Markdown; #17 views/email.py:258 unescaped Markdown; #16 whats_my_name.py uri_check SSRF; #15 db.py:97 DB permissions). Scope decision: fix all 14 alerts in the same PR.
- L4 (evidence): all 7 work units implemented test-first (RED/GREEN/PRESERVE observed per unit); full suite `python -m pytest -q`: 774 passed, 8 skipped; `python -m ruff check lupe/ tests/`: All checks passed.
