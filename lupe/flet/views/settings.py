"""Settings view — API key configuration with validation and persistence."""

from __future__ import annotations

import functools
import logging

import flet as ft

from lupe.flet.theme import CYAN, MATRIX_GREEN, TEXT_SECONDARY

logger = logging.getLogger(__name__)

# Provider signup URLs for help text
SIGNUP_URLS: dict[str, str] = {
    "openai": "https://platform.openai.com/signup",
    "anthropic": "https://console.anthropic.com/signup",
    "openrouter": "https://openrouter.ai/signup",
    "virustotal": "https://www.virustotal.com/gui/join-us",
    "abuseipdb": "https://www.abuseipdb.com/register",
    "shodan": "https://account.shodan.io/register",
    "otx": "https://otx.alienvault.com/signup",
    "urlscan": "https://urlscan.io/user/signup/",
    "hibp": "https://haveibeenpwned.com/API/Key",
    "greynoise": "https://www.greynoise.io/signup",
    "ipqs": "https://www.ipqualityscore.com/create-account",
    "numverify": "https://numverify.com/signup",
    "misp": "https://www.misp-project.org/",
    "censys": "https://censys.io/register",
    "hybrid_analysis": "https://www.hybrid-analysis.com/signup",
    "abusech": "https://auth.abuse.ch/",
    "spamhaus": "https://www.spamhaus.org/",
    "phishtank": "https://www.phishtank.com/register.php",
    "pulsedive": "https://pulsedive.com/register",
    "googlesb": "https://developers.google.com/safe-browsing/v4/get-started",
    "gemini": "https://aistudio.google.com/app/apikey",
}

# Field definitions: (key, label, is_password)
FIELDS: list[tuple[str, str, bool]] = [
    ("llm_provider", "LLM Provider (ollama / openai / anthropic / openrouter / gemini)", False),
    ("ollama_url", "Ollama URL", False),
    ("openai_key", "OpenAI API Key", True),
    ("anthropic_key", "Anthropic API Key", True),
    ("openrouter_key", "OpenRouter API Key", True),
    ("openrouter_model", "OpenRouter Model (e.g. deepseek/deepseek-chat)", False),
    ("gemini_key", "Gemini API Key", True),
    ("virustotal_key", "VirusTotal Key", True),
    ("abuseipdb_key", "AbuseIPDB Key", True),
    ("abusech_key", "abuse.ch Auth-Key (MalwareBazaar / ThreatFox / URLhaus / YARAify)", True),
    ("shodan_key", "Shodan Key", True),
    ("otx_key", "OTX Key", True),
    ("urlscan_key", "URLScan Key", True),
    ("hibp_key", "HaveIBeenPwned Key", True),
    ("greynoise_key", "GreyNoise Key", True),
    ("ipqs_key", "IPQS Key", True),
    ("numverify_key", "NumVerify Key", True),
    ("spamhaus_key", "Spamhaus Key", True),
    ("spamhaus_username", "Spamhaus API Username (API profile, may be generated)", False),
    ("spamhaus_password", "Spamhaus API Password (from the same profile)", True),
    ("phishtank_key", "PhishTank Key", True),
    ("pulsedive_key", "Pulsedive Key", True),
    ("googlesb_key", "Google Safe Browsing Key", True),
    ("emailrep_key", "EmailRep Key (optional)", True),
    ("misp_url", "MISP URL", False),
    ("misp_key", "MISP API Key", True),
    ("censys_id", "Censys ID", False),
    ("censys_secret", "Censys Secret", True),
    ("hybrid_analysis_key", "Hybrid Analysis Key", True),
]


async def open_signup_url(page: ft.Page, provider: str) -> None:
    """Open a provider's signup page in the user's browser.

    ``Page.launch_url`` is a coroutine: calling it without awaiting silently did
    nothing, so the button looked dead. It is deprecated in favour of
    ``UrlLauncher`` from Flet 0.90 onward; migrate then, with a GUI run.
    """
    url = SIGNUP_URLS.get(provider, "")
    if not url:
        return
    await page.launch_url(url)


def _get_config_path() -> str:
    """Legacy TOML path.

    Kept only so older builds keep importing; secrets are no longer written
    there because nothing in the application reads that file. ``.env`` and the
    environment are the single source of truth.
    """
    from lupe.config import get_config_dir

    return str(get_config_dir() / "lupe.toml")


# Field key -> environment variable. Secrets live only in .env / the environment.
FIELD_ENV_VARS: dict[str, str] = {
    "llm_provider": "LUPE_LLM_PROVIDER",
    "ollama_url": "LUPE_OLLAMA_BASE_URL",
    "openai_key": "LUPE_OPENAI_API_KEY",
    "anthropic_key": "LUPE_ANTHROPIC_API_KEY",
    "openrouter_key": "LUPE_OPENROUTER_API_KEY",
    "openrouter_model": "LUPE_OPENROUTER_MODEL",
    "gemini_key": "LUPE_GEMINI_API_KEY",
    "virustotal_key": "LUPE_VIRUSTOTAL_KEY",
    "abuseipdb_key": "LUPE_ABUSEIPDB_KEY",
    "abusech_key": "LUPE_ABUSECH_KEY",
    "shodan_key": "LUPE_SHODAN_KEY",
    "otx_key": "LUPE_OTX_KEY",
    "urlscan_key": "LUPE_URLSCAN_KEY",
    "hibp_key": "LUPE_HIBP_KEY",
    "greynoise_key": "LUPE_GREYNOISE_KEY",
    "ipqs_key": "LUPE_IPQS_KEY",
    "numverify_key": "LUPE_NUMVERIFY_KEY",
    "spamhaus_key": "LUPE_SPAMHAUS_KEY",
    "spamhaus_username": "LUPE_SPAMHAUS_USERNAME",
    "spamhaus_password": "LUPE_SPAMHAUS_PASSWORD",
    "phishtank_key": "LUPE_PHISHTANK_KEY",
    "pulsedive_key": "LUPE_PULSEDIVE_KEY",
    "googlesb_key": "LUPE_GOOGLESB_KEY",
    "emailrep_key": "LUPE_EMAILREP_KEY",
    "misp_url": "LUPE_MISP_URL",
    "misp_key": "LUPE_MISP_KEY",
    "censys_id": "LUPE_CENSYS_ID",
    "censys_secret": "LUPE_CENSYS_SECRET",
    "hybrid_analysis_key": "LUPE_HYBRID_ANALYSIS_KEY",
}

# Field key -> Settings attribute, where the names differ.
_FIELD_ATTR: dict[str, str] = {
    "ollama_url": "ollama_base_url",
}


def validate_key_format(provider: str, value: str) -> bool:
    """Validate an API key format for the given provider.

    Returns True if the key appears valid, False otherwise.
    """
    if not value or not value.strip():
        return False

    value = value.strip()

    # URL validation for url fields
    if provider in ("ollama_url", "misp_url"):
        return value.startswith("http://") or value.startswith("https://")

    # Provider-specific prefix validation
    prefix_rules: dict[str, str] = {
        "openai": "sk-",
        "anthropic": "sk-ant-",
        "openrouter": "sk-or-",
    }

    if provider in prefix_rules:
        return value.startswith(prefix_rules[provider]) and len(value) > 10

    # Generic: non-empty is sufficient
    return len(value) > 0


def save_settings(settings: dict[str, str]) -> None:
    """Persist settings to `.env`, the single store for credentials.

    Secrets used to be written to ``lupe.toml``, which nothing in the
    application reads: the panel looked like it stored keys that the enrichment
    pipeline never saw. Values are merged atomically, never echoed back, and the
    file is permission-restricted.
    """
    from lupe.env_file import default_env_path, update_env_file

    updates: dict[str, str] = {}
    for field, value in settings.items():
        env_var = FIELD_ENV_VARS.get(field)
        if env_var is None:
            logger.warning("Ignoring unknown setting: %s", field)
            continue
        if not value or not str(value).strip():
            continue  # a blank field must never erase a stored secret
        updates[env_var] = str(value).strip()

    update_env_file(default_env_path(), updates)


def configured_fields() -> set[str]:
    """Return the fields that already hold a value, without exposing values."""
    from lupe.config import get_settings

    current = get_settings()
    configured: set[str] = set()
    for field, _label, _is_secret in FIELDS:
        attr = _FIELD_ATTR.get(field, field)
        if getattr(current, attr, None):
            configured.add(field)
    return configured


def load_settings() -> dict[str, str]:
    """Return the non-secret settings currently in effect.

    Secret fields are deliberately returned EMPTY: the desktop app must never
    display a stored credential back to the screen (or into a screenshot, or a
    crash report). Use :func:`configured_fields` to show whether one is set.
    """
    from lupe.config import get_settings

    current = get_settings()
    values: dict[str, str] = {}
    for field, _label, is_secret in FIELDS:
        if is_secret:
            continue
        attr = _FIELD_ATTR.get(field, field)
        value = getattr(current, attr, None)
        if value:
            values[field] = str(value)
    return values


def build_settings_view(page: ft.Page) -> ft.Control:
    """Build the settings view with API key inputs.

    Args:
        page: The Flet page (for launch_url).

    Returns:
        A Flet Column control for the settings view.
    """
    # Load existing settings
    existing = load_settings()

    # Track input controls by key
    inputs: dict[str, ft.TextField] = {}

    async def on_signup_click(e: object, provider: str) -> None:
        """Open the provider's signup page in the browser."""
        await open_signup_url(page, provider)

    def on_save_click() -> None:
        """Save all settings."""
        settings: dict[str, str] = {}
        for key, _, _ in FIELDS:
            tf = inputs.get(key)
            if tf and tf.value and tf.value.strip():
                settings[key] = tf.value.strip()
        save_settings(settings)
        status_text.value = "Settings saved successfully!"
        status_text.color = MATRIX_GREEN
        page.update()

    def on_test_click() -> None:
        """Validate key formats."""
        invalid = []
        for key, label, _ in FIELDS:
            tf = inputs.get(key)
            if tf and tf.value and tf.value.strip():
                if not validate_key_format(key, tf.value):
                    invalid.append(label)
        if invalid:
            status_text.value = f"Invalid format: {', '.join(invalid)}"
            status_text.color = "#ff5555"
        else:
            status_text.value = "All keys appear valid."
            status_text.color = MATRIX_GREEN
        page.update()

    status_text = ft.Text("", size=14)

    # Build field groups
    llm_fields: list[ft.Control] = [
        ft.Text("LLM Provider", size=16, color=CYAN, weight=ft.FontWeight.BOLD),
    ]
    enrichment_fields: list[ft.Control] = [
        ft.Text("Enrichment API Keys", size=16, color=CYAN, weight=ft.FontWeight.BOLD),
    ]
    misp_fields: list[ft.Control] = [
        ft.Text("MISP", size=16, color=CYAN, weight=ft.FontWeight.BOLD),
    ]

    llm_keys = {
        "llm_provider",
        "ollama_url",
        "openai_key",
        "anthropic_key",
        "openrouter_key",
        "gemini_key",
    }
    misp_keys = {"misp_url", "misp_key", "censys_id", "censys_secret", "hybrid_analysis_key"}

    for key, label, is_password in FIELDS:
        # Determine signup provider
        base_name = (
            key.replace("_key", "").replace("_url", "").replace("_id", "").replace("_secret", "")
        )
        suffix_controls: list[ft.Control] = []
        if base_name in SIGNUP_URLS:
            suffix_controls.append(
                ft.IconButton(
                    icon=ft.Icons.OPEN_IN_NEW,
                    tooltip=f"Get a key: {SIGNUP_URLS[base_name]}",
                    icon_color=CYAN,
                    icon_size=18,
                    on_click=functools.partial(on_signup_click, provider=base_name),
                )
            )

        tf = ft.TextField(
            label=label,
            value=existing.get(key, ""),
            password=is_password,
            can_reveal_password=is_password,
            border_color=MATRIX_GREEN,
            focused_border_color=CYAN,
            text_style=ft.TextStyle(color=ft.Colors.WHITE),
            label_style=ft.TextStyle(color=ft.Colors.WHITE70),
            suffix=suffix_controls[0] if suffix_controls else None,
            expand=True,
        )
        inputs[key] = tf

        if key in llm_keys:
            llm_fields.append(tf)
        elif key in misp_keys:
            misp_fields.append(tf)
        else:
            enrichment_fields.append(tf)

    return ft.Column(
        controls=[
            ft.Text(
                "Settings",
                size=24,
                color=CYAN,
                weight=ft.FontWeight.BOLD,
            ),
            ft.Text(
                "Configure API keys and provider settings.",
                color=TEXT_SECONDARY,
                size=14,
            ),
            ft.Container(
                content=ft.Column(
                    controls=[
                        *llm_fields,
                        ft.Divider(color=ft.Colors.WHITE24),
                        *enrichment_fields,
                        ft.Divider(color=ft.Colors.WHITE24),
                        *misp_fields,
                        ft.Divider(color=ft.Colors.WHITE24),
                        ft.Row(
                            controls=[
                                ft.ElevatedButton(
                                    "Save",
                                    icon=ft.Icons.SAVE,
                                    bgcolor=MATRIX_GREEN,
                                    color=ft.Colors.BLACK,
                                    on_click=on_save_click,
                                ),
                                ft.ElevatedButton(
                                    "Test Keys",
                                    icon=ft.Icons.CHECK_CIRCLE,
                                    bgcolor=CYAN,
                                    color=ft.Colors.BLACK,
                                    on_click=on_test_click,
                                ),
                            ],
                            spacing=12,
                        ),
                        status_text,
                    ],
                    spacing=8,
                    scroll=ft.ScrollMode.AUTO,
                ),
                expand=True,
                padding=ft.Padding(top=8, bottom=8),
            ),
        ],
        spacing=8,
        expand=True,
    )


# Class alias for import compatibility
SettingsView = type("SettingsView", (), {"build": staticmethod(build_settings_view)})
