"""Email parser for phishing analysis module.

This module provides functionality to parse .eml files and extract
security-relevant information for phishing analysis.

Uses only Python stdlib - zero external dependencies.
"""

from __future__ import annotations

import email
import email.header
import email.parser
import email.policy
import hashlib
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

# =============================================================================
# Data Structures
# =============================================================================


@dataclass
class ParsedHeaders:
    """Extracted email headers relevant for security analysis."""

    from_addr: str
    to_addr: list[str]
    subject: str
    date: str
    reply_to: str | None
    message_id: str | None
    x_mailer: str | None


@dataclass
class ReceivedHop:
    """A single hop in the email delivery chain."""

    raw: str
    from_host: str | None
    by_host: str | None
    timestamp: str | None
    country_code: str | None = None
    is_suspicious: bool = False  # True if private IP embedded in external hop


@dataclass
class AuthResults:
    """Authentication results from SPF, DKIM, and DMARC checks."""

    spf: str  # "pass" | "fail" | "softfail" | "neutral" | "none" | "permerror"
    dkim: str  # "pass" | "fail" | "none"
    dmarc: str  # "pass" | "fail" | "none"
    spf_domain: str | None
    dkim_domain: str | None


@dataclass
class AttachmentInfo:
    """Information about an email attachment."""

    filename: str
    mime_type: str
    size_bytes: int
    sha256: str
    is_executable: bool


@dataclass
class ParsedEmail:
    """Complete parsed email structure for phishing analysis."""

    file_path: str
    headers: ParsedHeaders
    auth: AuthResults
    received_chain: list[ReceivedHop]
    body_text: str  # plain text, max 10000 chars
    attachments: list[AttachmentInfo]


# =============================================================================
# Constants
# =============================================================================

# Executable extensions that warrant attention in phishing analysis
EXECUTABLE_EXTENSIONS: set[str] = {
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".doc",
    ".docm",
    ".xls",
    ".xlsm",
    ".ppt",
    ".pptm",
    ".zip",
    ".7z",
    ".rar",
    ".iso",
    ".img",
}

# Maximum body text size to store (prevents memory issues with large emails)
MAX_BODY_LENGTH = 10000

# Maximum HTML body size processed for tag stripping / URL extraction.
# Anything larger adds no analytic value (body_text is truncated to
# MAX_BODY_LENGTH anyway) but does add CPU cost on pathological input
# (S5 / alert #18).
MAX_HTML_LENGTH = 100_000

# Whitelist of header names that the parser is allowed to extract from the
# raw email message (CRITICAL #2 — PII redaction defense in depth).
# Anything outside this set is dropped to avoid leaking X-Forwarded-For,
# X-Originating-IP, Bcc, etc. into the persisted ParsedHeaders structure
# where it could be accidentally forwarded to an LLM provider.
#
# Note: SPF / DKIM / DMARC / Received are handled by separate extractors
# (_extract_auth_results, _extract_received_chain) and are not part of
# ParsedHeaders. Return-Path is acknowledged here but not currently
# stored in the dataclass; reserved for future use.
#
# Reply-To is also not listed here on purpose (the whitelist contents are
# pinned by tests/test_pii_redaction.py), but unlike the headers above it IS
# a declared ParsedHeaders field and is extracted field-by-field in
# _extract_headers (S2 / alert #14). Its PII exposure downstream is covered
# by lupe.security.redact.redact_pii_headers, which maps Reply-To to
# [REDACTED_EMAIL] before anything reaches an LLM provider.
PERSISTED_HEADERS: frozenset[str] = frozenset(
    {
        "Subject",
        "Date",
        "From",
        "To",
        "Return-Path",
        "Received",
        "SPF",
        "DKIM",
        "DMARC",
        "Message-ID",
    }
)

# Receiving server identities whose Authentication-Results (and
# Received-SPF) verdicts may be trusted (S4 / alert #21). An attacker can
# inject a fabricated ``Authentication-Results: mx.attacker.example;
# spf=pass dkim=pass dmarc=pass`` header, so results are only accepted
# when the authserv-id (the token before the first ``;``) belongs to a
# trusted local receiving server. Matching is case-insensitive.
#
# The default set is empty: with no trust anchor configured, NOTHING is
# trusted and unverified authentication stays "none" (R3-001). The trust
# anchor always comes from OUTSIDE the message under analysis — a
# message-supplied ``Received: ... by attacker.example`` header paired
# with a matching fabricated Authentication-Results header must never
# become one, so the receiving identity is never derived from the email
# itself.
#
# Configuration points, all defined outside the message:
#
# 1. Assign the deployment's own MX identities to this constant, e.g.
#        lupe.email_parser.TRUSTED_AUTHSERV_IDS = frozenset({"mx.example.com"})
# 2. Or set LUPE_TRUSTED_AUTHSERV_IDS (comma-separated) in the environment
#    or .env, resolved through :class:`lupe.config.Settings`.
# 3. Or pass ``trusted_authserv_ids=...`` to :func:`parse_eml` per call
#    (authoritative; replaces the default for that call).
#
# Received-SPF carries no authserv-id, so it is only consulted when the
# most recent Received hop's ``by`` host matches a trusted identity (the
# MTA that evaluated SPF is the receiver of that hop); with no trusted
# configured identity, Received-SPF is never trusted.
TRUSTED_AUTHSERV_IDS: frozenset[str] = frozenset()


# =============================================================================
# Header Extraction
# =============================================================================


def _extract_email_from_header(header_value: str) -> str:
    """Extract email address from a header value.

    Handles formats like:
    - "user@example.com"
    - "Name <user@example.com>"
    - "\"Name\" <user@example.com>"
    """
    if not header_value:
        return ""

    # Try to extract from angle brackets first
    match = re.search(r"<([^>]+)>", header_value)
    if match:
        return match.group(1).strip()

    # Otherwise return the whole string, stripped
    return header_value.strip()


def _decode_header_value(header_value: str) -> str:
    """Decode an email header value, handling encoded words.

    Handles RFC 2047 encoded words like =?UTF-8?B?...?= or =?ISO-8859-1?Q?...?=
    """
    if not header_value:
        return ""

    try:
        decoded_parts = email.header.decode_header(header_value)
        result_parts: list[str] = []

        for part, charset in decoded_parts:
            if isinstance(part, bytes):
                try:
                    result_parts.append(part.decode(charset or "utf-8", errors="replace"))
                except (LookupError, UnicodeDecodeError):
                    # Unknown charset or decode error, try utf-8 with replacement
                    result_parts.append(part.decode("utf-8", errors="replace"))
            else:
                result_parts.append(part)

        return "".join(result_parts)
    except Exception:
        # Fallback: return original if decoding fails
        return header_value


def _extract_headers(msg: email.message.Message) -> ParsedHeaders:
    """Extract relevant headers from an email message.

    Only headers in :data:`PERSISTED_HEADERS` are read from the message,
    plus one deliberate field-level exception: ``Reply-To`` (see below).
    Any other header (e.g. ``X-Forwarded-For``, ``X-Mailer``) is
    intentionally ignored to keep the persisted structure minimal and
    safe to forward downstream (CRITICAL #2).

    Args:
        msg: The email message object to parse.

    Returns:
        ParsedHeaders with extracted and decoded header values. Fields
        whose underlying header is not in :data:`PERSISTED_HEADERS` are
        always ``None``, except ``reply_to`` which is always populated
        when the message carries a Reply-To header (S2 / alert #14).
    """
    # from_addr (From) — in PERSISTED_HEADERS
    if "From" in PERSISTED_HEADERS:
        try:
            from_addr_raw = msg.get("From", "")
            from_addr = _extract_email_from_header(_decode_header_value(from_addr_raw))
        except Exception:
            from_addr = ""
    else:
        from_addr = ""

    # to_addr (To) — in PERSISTED_HEADERS
    if "To" in PERSISTED_HEADERS:
        try:
            to_addr_raw = msg.get("To", "")
            to_decoded = _decode_header_value(to_addr_raw)
            to_addr = [addr.strip() for addr in to_decoded.split(",") if addr.strip()]
        except Exception:
            to_addr = []
    else:
        to_addr = []

    # subject (Subject) — in PERSISTED_HEADERS
    if "Subject" in PERSISTED_HEADERS:
        try:
            subject_raw = msg.get("Subject", "")
            subject = _decode_header_value(subject_raw)
        except Exception:
            subject = ""
    else:
        subject = ""

    # date (Date) — in PERSISTED_HEADERS
    if "Date" in PERSISTED_HEADERS:
        try:
            date = msg.get("Date", "")
        except Exception:
            date = ""
    else:
        date = ""

    # reply_to (Reply-To) — deliberate field-level extraction (S2, alert #14).
    # Reply-To is intentionally absent from PERSISTED_HEADERS (its contents
    # are pinned by tests/test_pii_redaction.py), but it is a declared
    # ParsedHeaders field: without it the Reply-To vs From domain mismatch
    # check in compute_phishing_score is unreachable. Downstream PII
    # exposure is handled by redact_pii_headers ([REDACTED_EMAIL]).
    reply_to: str | None = None
    try:
        reply_to_raw = msg.get("Reply-To")
        if reply_to_raw:
            reply_to = _extract_email_from_header(_decode_header_value(reply_to_raw)) or None
    except Exception:
        reply_to = None

    # message_id (Message-ID) — in PERSISTED_HEADERS
    if "Message-ID" in PERSISTED_HEADERS:
        try:
            message_id = msg.get("Message-ID")
        except Exception:
            message_id = None
    else:
        message_id = None

    # x_mailer (X-Mailer) — NOT in PERSISTED_HEADERS → always None
    x_mailer: str | None = None
    if "X-Mailer" in PERSISTED_HEADERS:
        try:
            x_mailer = msg.get("X-Mailer")
        except Exception:
            x_mailer = None

    return ParsedHeaders(
        from_addr=from_addr,
        to_addr=to_addr,
        subject=subject,
        date=date,
        reply_to=reply_to,
        message_id=message_id,
        x_mailer=x_mailer,
    )


# =============================================================================
# Authentication Results Extraction
# =============================================================================


def _parse_trusted_id_list(raw: str) -> frozenset[str]:
    """Parse a comma-separated authserv-id list (LUPE_TRUSTED_AUTHSERV_IDS)."""
    return frozenset(part.strip().lower() for part in raw.split(",") if part.strip())


def _configured_trusted_authserv_ids() -> frozenset[str]:
    """Return the trusted receiving-server identities from configuration.

    The trust anchor must come from OUTSIDE the message under analysis:
    a message-supplied ``Received`` header must never become one
    (S4 / alert #21, R3-001). Reads ``LUPE_TRUSTED_AUTHSERV_IDS``
    (comma-separated) through :class:`lupe.config.Settings`; an empty or
    unavailable configuration resolves to an empty set — trust nothing.
    """
    try:
        from lupe.config import get_settings

        return _parse_trusted_id_list(get_settings().trusted_authserv_ids)
    except Exception:
        return frozenset()


def _resolve_trusted_authserv_ids(
    trusted_authserv_ids: Iterable[str] | None,
) -> frozenset[str]:
    """Resolve the effective trusted authserv-id set for a parse.

    An explicit ``trusted_authserv_ids`` argument is authoritative and
    replaces the default entirely. Otherwise the trusted set is the union
    of :data:`TRUSTED_AUTHSERV_IDS` and the ``LUPE_TRUSTED_AUTHSERV_IDS``
    setting — both defined outside the message under analysis. An empty
    configuration resolves to an empty set: nothing is trusted.
    """
    if trusted_authserv_ids is not None:
        return frozenset(
            str(x).strip().lower() for x in trusted_authserv_ids if x and str(x).strip()
        )
    return TRUSTED_AUTHSERV_IDS | _configured_trusted_authserv_ids()


def _extract_auth_results(
    msg: email.message.Message,
    trusted_authserv_ids: Iterable[str] | None = None,
) -> AuthResults:
    """Extract SPF, DKIM, and DMARC authentication results.

    Authentication-Results headers are only trusted when the authserv-id
    (the token before the first ``;``) matches a trusted receiving server
    identity (see :data:`TRUSTED_AUTHSERV_IDS`, the
    ``LUPE_TRUSTED_AUTHSERV_IDS`` setting and the
    ``trusted_authserv_ids`` parameter). Untrusted or unidentifiable
    headers are ignored entirely, so a malicious sender cannot fabricate
    pass results; unknown auth stays "none".

    The trust anchor always comes from OUTSIDE the message: with no
    configured trust anchor (the default) NOTHING is trusted, because a
    message can carry both a ``Received: ... by attacker.example`` header
    and a matching fabricated Authentication-Results header — the
    receiving identity is never derived from the email itself (R3-001).

    Falls back to Received-SPF only when the most recent Received hop's
    ``by`` host is itself a trusted identity, because Received-SPF carries
    no authserv-id and cannot be attributed to a source otherwise.

    Args:
        msg: The email message object to parse.
        trusted_authserv_ids: Optional collection of trusted authserv-ids
            for this parse. ``None`` (default) uses
            :data:`TRUSTED_AUTHSERV_IDS`.

    Returns:
        AuthResults with parsed authentication status.
    """
    trusted = _resolve_trusted_authserv_ids(trusted_authserv_ids)

    # ``trusted`` holds the effective set of identities whose verdicts may
    # be trusted; it is empty by default, in which case nothing is trusted
    # (the message is never its own trust anchor — R3-001).

    spf = "none"
    dkim = "none"
    dmarc = "none"
    spf_domain: str | None = None
    dkim_domain: str | None = None

    # Authentication-Results: only headers issued by a trusted authserv-id
    # are accepted; the first trusted header wins.
    try:
        for auth_results in msg.get_all("Authentication-Results") or []:
            if not isinstance(auth_results, str):
                auth_results = str(auth_results)
            authserv_id = auth_results.split(";", 1)[0].strip().lower()
            if not authserv_id or authserv_id not in trusted:
                continue

            # Extract SPF result
            spf_match = re.search(r"spf=(\w+)", auth_results, re.IGNORECASE)
            if spf_match:
                spf = spf_match.group(1).lower()

            # Extract DKIM result
            dkim_match = re.search(r"dkim=(\w+)", auth_results, re.IGNORECASE)
            if dkim_match:
                dkim = dkim_match.group(1).lower()

            # Extract DMARC result
            dmarc_match = re.search(r"dmarc=(\w+)", auth_results, re.IGNORECASE)
            if dmarc_match:
                dmarc = dmarc_match.group(1).lower()

            # Extract SPF domain
            spf_domain_match = re.search(r"smtp\.mailfrom=([^\s;]+)", auth_results, re.IGNORECASE)
            if spf_domain_match:
                spf_domain = spf_domain_match.group(1)

            # Extract DKIM domain
            dkim_domain_match = re.search(r"header\.d=([^\s;]+)", auth_results, re.IGNORECASE)
            if dkim_domain_match:
                dkim_domain = dkim_domain_match.group(1)

            break
    except Exception:
        pass

    # Fallback: Received-SPF, only from an established (trusted) source.
    if spf == "none" and trusted:
        try:
            received_spf_headers = msg.get_all("Received-SPF") or []
            if received_spf_headers:
                hops = _extract_received_chain(msg)
                # by_host may capture trailing punctuation of the Received
                # header (e.g. "mx.local.example;"); strip it for comparison.
                by_host = (hops[0].by_host or "").strip().lower().rstrip(";,") if hops else ""
                if by_host and by_host in trusted:
                    received_spf = received_spf_headers[0]
                    if not isinstance(received_spf, str):
                        received_spf = str(received_spf)
                    # First word after the colon is typically the result
                    spf_match = re.search(r"^\s*(\w+)", received_spf)
                    if spf_match:
                        spf = spf_match.group(1).lower()
        except Exception:
            pass

    return AuthResults(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        spf_domain=spf_domain,
        dkim_domain=dkim_domain,
    )


# =============================================================================
# Received Chain Extraction
# =============================================================================


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP address string represents a private address.

    Args:
        ip_str: String that may contain an IP address.

    Returns:
        True if the string contains a valid private IP address.
    """
    # Extract IP from possible hostname:port or other formats
    ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", ip_str)
    if not ip_match:
        return False

    try:
        addr = ipaddress.ip_address(ip_match.group(1))
        return addr.is_private
    except ValueError:
        return False


def _extract_received_chain(msg: email.message.Message) -> list[ReceivedHop]:
    """Extract the chain of MTA hops from Received headers.

    The hops are returned in the order they appear in the headers,
    which is typically most recent first.

    Args:
        msg: The email message object to parse.

    Returns:
        List of ReceivedHop objects with parsed hop information.
    """
    hops: list[ReceivedHop] = []

    try:
        received_headers = msg.get_all("Received") or []
    except Exception:
        return hops

    for hop_raw in received_headers:
        try:
            hop_str = hop_raw if isinstance(hop_raw, str) else str(hop_raw)

            # Extract from host
            from_match = re.search(r"from\s+(\S+)", hop_str, re.IGNORECASE)
            from_host = from_match.group(1) if from_match else None

            # Extract by host
            by_match = re.search(r"by\s+(\S+)", hop_str, re.IGNORECASE)
            by_host = by_match.group(1) if by_match else None

            # Extract timestamp (typically after last semicolon)
            timestamp = None
            if ";" in hop_str:
                timestamp = hop_str.split(";")[-1].strip()

            # Check for suspicious private IP in from_host
            is_suspicious = False
            if from_host:
                is_suspicious = _is_private_ip(from_host)

            hops.append(
                ReceivedHop(
                    raw=hop_str,
                    from_host=from_host,
                    by_host=by_host,
                    timestamp=timestamp,
                    is_suspicious=is_suspicious,
                )
            )
        except Exception:
            # Skip malformed hops but continue processing others
            continue

    return hops


# =============================================================================
# Body Extraction
# =============================================================================


_HTML_ATTR_URL_RE = re.compile(
    r"""(?:\bhref|\bsrc)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
    re.IGNORECASE,
)


def _extract_html_urls(html_text: str) -> list[str]:
    """Extract URLs from ``href``/``src`` attributes of an HTML body.

    A phishing email can place its only destination URL inside an anchor
    target or an image source; the tag stripper removes those values, so
    they must be collected separately (S3 / alert #13).

    Args:
        html_text: Raw HTML content (bounded to MAX_HTML_LENGTH).

    Returns:
        List of URL strings in document order, possibly empty.
    """
    urls: list[str] = []
    for match in _HTML_ATTR_URL_RE.finditer(html_text[:MAX_HTML_LENGTH]):
        value = next((g for g in match.groups() if g), "")
        value = value.strip()
        if value:
            urls.append(value)
    return urls


def _strip_html_tags(html_text: str) -> str:
    """Strip HTML tags from text and normalize whitespace.

    The input is bounded to :data:`MAX_HTML_LENGTH` before processing and
    tags are removed with a linear scan instead of the quadratic
    ``<[^>]+>`` regex: on a body made of many opening angle brackets
    without a closing bracket, the old regex backtracked at every ``<``
    position and took quadratic CPU (S5 / alert #18). The result is
    equivalent to the old behavior for normal (closed-tag) HTML.

    Args:
        html_text: HTML content to clean.

    Returns:
        Plain text with HTML tags removed and whitespace normalized.
    """
    # Bound the input: body_text is truncated to MAX_BODY_LENGTH downstream,
    # so anything beyond MAX_HTML_LENGTH adds no analytic value.
    if len(html_text) > MAX_HTML_LENGTH:
        html_text = html_text[:MAX_HTML_LENGTH]

    # Linear scan: each character is visited a constant number of times.
    parts: list[str] = []
    pos = 0
    n = len(html_text)
    while pos < n:
        lt = html_text.find("<", pos)
        if lt == -1:
            parts.append(html_text[pos:])
            break
        if lt > pos:
            parts.append(html_text[pos:lt])
        gt = html_text.find(">", lt + 1)
        if gt == -1:
            # Unterminated tag: the old regex kept such a fragment as
            # literal text, so keep it too.
            parts.append(html_text[lt:])
            break
        # Replace the tag with a single space, like the old regex did.
        parts.append(" ")
        pos = gt + 1
    text = "".join(parts)

    # Normalize whitespace (multiple spaces/newlines to single space)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _extract_body(msg: email.message.Message) -> str:
    """Extract plain text body from email message.

    Prefers text/plain content. Falls back to text/html with tag stripping.
    URLs found in HTML ``href``/``src`` attributes are always preserved and
    appended to the body so HTML-only destinations are not lost, even when
    a text/plain alternative is preferred for the visible text
    (S3 / alert #13). Returns empty string if no readable body is found.

    Args:
        msg: The email message object to parse.

    Returns:
        Plain text body content (plus extracted HTML URLs), truncated to
        MAX_BODY_LENGTH.
    """
    text_content: str | None = None
    html_content: str | None = None

    # Walk through all message parts
    for part in msg.walk():
        content_type = part.get_content_type()
        content_disposition = part.get_content_disposition() or ""

        # Skip attachments - only process inline content
        if "attachment" in content_disposition:
            continue

        if content_type == "text/plain" and text_content is None:
            try:
                raw = part.get_payload(decode=True)
                if isinstance(raw, bytes) and raw:
                    charset = part.get_content_charset() or "utf-8"
                    text_content = raw.decode(charset, errors="replace")
                    # Keep scanning: a text/html alternative may still carry
                    # URLs that only exist in its attributes (S3).
            except Exception:
                continue

        elif content_type == "text/html" and html_content is None:
            try:
                raw = part.get_payload(decode=True)
                if isinstance(raw, bytes) and raw:
                    charset = part.get_content_charset() or "utf-8"
                    html_content = raw.decode(charset, errors="replace")
            except Exception:
                continue

    # Prefer plain text, fall back to HTML
    base_text = ""
    if text_content:
        base_text = text_content
    elif html_content:
        base_text = _strip_html_tags(html_content)

    # Preserve HTML-only destinations (anchor href, img src) even when the
    # visible text came from a text/plain alternative (S3 / alert #13).
    if html_content:
        # Dedupe first and scan only the bounded text so the work stays
        # linear however large the plain-text part or the URL list is (R4-002).
        base_text = base_text[:MAX_BODY_LENGTH]
        extra = [
            url
            for url in dict.fromkeys(_extract_html_urls(html_content))
            if url not in base_text
        ]
        if extra:
            url_block = "\n" + "\n".join(extra)
            # Reserve room for the URL block so it survives the final
            # MAX_BODY_LENGTH truncation.
            base_text = base_text[: max(0, MAX_BODY_LENGTH - len(url_block))] + url_block

    return base_text[:MAX_BODY_LENGTH]


# =============================================================================
# Attachment Extraction
# =============================================================================


def _get_filename(part: email.message.Message) -> str:
    """Extract filename from a message part.

    Args:
        part: The MIME message part.

    Returns:
        The filename or "unnamed" if not specified.
    """
    filename = part.get_filename()
    if filename:
        return filename

    # Try Content-Disposition params
    content_disp = part.get("Content-Disposition", "")
    fname_match = re.search(r'filename="?([^";]+)"?', content_disp)
    if fname_match:
        return fname_match.group(1)

    return "unnamed"


def _is_executable_file(filename: str) -> bool:
    """Check if a filename has an executable extension.

    Args:
        filename: The filename to check.

    Returns:
        True if the file extension is in the executable list.
    """
    name_lower = filename.lower()
    for ext in EXECUTABLE_EXTENSIONS:
        if name_lower.endswith(ext):
            return True
    return False


def _extract_attachments(msg: email.message.Message) -> list[AttachmentInfo]:
    """Extract attachment information from email.

    A part is analyzed when it carries a real filename or when its content
    disposition is ``attachment`` or ``inline``. Named inline parts and
    parts whose disposition was omitted are included too, so an executable
    cannot hide behind a missing ``Content-Disposition`` and avoid the
    hash / executable-status report and the phishing score penalty
    (S6 / alert #22). Multipart containers and plain body parts without a
    filename are not attachments.

    Args:
        msg: The email message object to parse.

    Returns:
        List of AttachmentInfo with metadata and SHA256 hashes.
    """
    attachments: list[AttachmentInfo] = []

    for part in msg.walk():
        try:
            if part.get_content_maintype() == "multipart":
                continue

            content_disposition = part.get_content_disposition()
            filename = _get_filename(part)
            is_named = bool(part.get_filename())

            if not is_named and content_disposition not in ("attachment", "inline"):
                continue

            mime_type = part.get_content_type()

            # Get payload bytes
            raw_payload = part.get_payload(decode=True)
            payload: bytes = raw_payload if isinstance(raw_payload, bytes) else b""

            size_bytes = len(payload)
            sha256_hash = hashlib.sha256(payload).hexdigest()
            is_executable = _is_executable_file(filename)

            attachments.append(
                AttachmentInfo(
                    filename=filename,
                    mime_type=mime_type,
                    size_bytes=size_bytes,
                    sha256=sha256_hash,
                    is_executable=is_executable,
                )
            )
        except Exception:
            # Skip malformed attachments but continue processing
            continue

    return attachments


# =============================================================================
# Main Parser
# =============================================================================


def parse_eml(
    file_path: Path | str,
    *,
    trusted_authserv_ids: Iterable[str] | None = None,
) -> ParsedEmail:
    """Parse an .eml file and return complete structure for phishing analysis.

    This function uses email.policy.compat32 for robust parsing of malformed
    emails commonly encountered in phishing samples.

    Args:
        file_path: Path to the .eml file to parse.
        trusted_authserv_ids: Receiving server identities whose
            Authentication-Results / Received-SPF verdicts may be trusted
            (S4 / alert #21). ``None`` (default) resolves the trusted set
            from configuration outside the message:
            :data:`TRUSTED_AUTHSERV_IDS` plus the
            ``LUPE_TRUSTED_AUTHSERV_IDS`` setting. With nothing configured
            the trusted set is empty and verdicts from every authserv-id
            are reported as "none" instead of being trusted (R3-001: the
            message is never its own trust anchor).

    Returns:
        ParsedEmail with all extracted information. Never raises exceptions;
        if parsing fails, returns a structure with error information in body_text.
    """
    path = Path(file_path)

    # Default structures for error case
    default_headers = ParsedHeaders(
        from_addr="",
        to_addr=[],
        subject="",
        date="",
        reply_to=None,
        message_id=None,
        x_mailer=None,
    )
    default_auth = AuthResults(
        spf="none",
        dkim="none",
        dmarc="none",
        spf_domain=None,
        dkim_domain=None,
    )

    try:
        # Read file bytes
        file_bytes = path.read_bytes()

        # Parse with compat32 policy for robust handling of malformed emails
        msg = email.message_from_bytes(file_bytes, policy=email.policy.compat32)

        # Extract all components
        headers = _extract_headers(msg)
        auth = _extract_auth_results(msg, trusted_authserv_ids)
        received_chain = _extract_received_chain(msg)
        body_text = _extract_body(msg)
        attachments = _extract_attachments(msg)

        return ParsedEmail(
            file_path=str(path.resolve()),
            headers=headers,
            auth=auth,
            received_chain=received_chain,
            body_text=body_text,
            attachments=attachments,
        )

    except FileNotFoundError:
        return ParsedEmail(
            file_path=str(path),
            headers=default_headers,
            auth=default_auth,
            received_chain=[],
            body_text=f"Error: File not found: {path}",
            attachments=[],
        )
    except PermissionError:
        return ParsedEmail(
            file_path=str(path),
            headers=default_headers,
            auth=default_auth,
            received_chain=[],
            body_text=f"Error: Permission denied reading file: {path}",
            attachments=[],
        )
    except Exception as e:
        # Generic error handling - never raise, always return structure
        return ParsedEmail(
            file_path=str(path),
            headers=default_headers,
            auth=default_auth,
            received_chain=[],
            body_text=f"Error parsing email: {type(e).__name__}: {e}",
            attachments=[],
        )
