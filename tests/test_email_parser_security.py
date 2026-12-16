"""Security regression tests for lupe.email_parser.

Covers the AI Scan alerts remediated in the ai-scan-alerts ODD feature:

- S2 (alert #14): Reply-To must be parsed/persisted so the Reply-To vs
  From domain mismatch check in the phishing score is reachable.
- S3 (alert #13): URLs from HTML anchor href / src attributes must be
  preserved even when a text/plain alternative exists.
- S4 (alert #21): Authentication-Results are only trusted when the
  authserv-id belongs to a trusted receiving server identity configured
  OUTSIDE the message (LUPE_TRUSTED_AUTHSERV_IDS or the explicit
  parse_eml parameter); Received-SPF is not trusted without an
  established source either. By default nothing is trusted (R3-001):
  the message is never its own trust anchor.
- S5 (alert #18): HTML tag stripping must not take quadratic CPU on a
  body with many unclosed '<' characters.
- S6 (alert #22): named inline parts and parts without disposition must
  be analyzed like attachments (hash + executable status).
"""

from __future__ import annotations

import base64
import hashlib
import time
from pathlib import Path

import pytest

from lupe.config import get_settings
from lupe.email_analyzer import compute_phishing_score
from lupe.email_parser import _strip_html_tags, parse_eml

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse(tmp_path: Path, raw: str, name: str = "sample.eml", **kwargs):
    """Write an .eml file into the pytest tmp dir and parse it."""
    path = tmp_path / name
    path.write_bytes(raw.encode("utf-8"))
    return parse_eml(path, **kwargs)


# ---------------------------------------------------------------------------
# S2 — Reply-To parsing (alert #14)
# ---------------------------------------------------------------------------


class TestReplyToParsing:
    """S2: Reply-To must be parsed so reply_to is populated."""

    def test_reply_to_header_is_persisted(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "To: bob@example.com\r\n"
            "Subject: Verify your account\r\n"
            "Date: Mon, 1 Jan 2024 12:00:00 +0000\r\n"
            "Reply-To: reply@evil.example\r\n"
            "Message-ID: <id@bank.example>\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.headers.reply_to == "reply@evil.example"

    def test_reply_to_display_name_extracts_address(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Reply-To: Payments Team <reply@evil.example>\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.headers.reply_to == "reply@evil.example"

    def test_reply_to_mismatch_reaches_phishing_score(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Reply-To: update@evil.example\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        score = compute_phishing_score(parsed, parsed.body_text)
        assert score.breakdown.get("reply_to_mismatch") == 1.0
        assert any("Reply-To" in ind for ind in score.indicators)

    def test_missing_reply_to_stays_none(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.headers.reply_to is None


# ---------------------------------------------------------------------------
# S3 — HTML href/src URL extraction (alert #13)
# ---------------------------------------------------------------------------


class TestHtmlUrlExtraction:
    """S3: URLs only present in HTML attributes must not be lost."""

    def test_html_only_anchor_href_is_extracted(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            '<p>Click here to verify: <a href="https://evil.example/steal">Verify</a></p>\r\n'
        )
        parsed = _parse(tmp_path, raw)
        assert "https://evil.example/steal" in parsed.body_text

    def test_text_plain_alternative_does_not_hide_html_urls(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="BOUND"\r\n'
            "\r\n"
            "--BOUND\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Hello, your account needs attention.\r\n"
            "--BOUND\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            '<p>Hello</p><a href="https://evil.example/steal">Verify</a>\r\n'
            "--BOUND--\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert "Hello" in parsed.body_text
        assert "https://evil.example/steal" in parsed.body_text

    def test_img_src_is_extracted(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            '<img src="https://track.example/pixel.png">Tracking pixel\r\n'
        )
        parsed = _parse(tmp_path, raw)
        assert "https://track.example/pixel.png" in parsed.body_text

    def test_urls_not_duplicated_when_already_in_plain_text(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="BOUND"\r\n'
            "\r\n"
            "--BOUND\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Visit https://bank.example/login today.\r\n"
            "--BOUND\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            '<p>Visit <a href="https://bank.example/login">here</a></p>\r\n'
            "--BOUND--\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.body_text.count("https://bank.example/login") == 1

    def test_html_only_body_url_is_observable_for_ioc_extraction(
        self, tmp_path: Path
    ) -> None:
        """The extracted URL must be reachable by the body IOC extractor."""
        from lupe.email_analyzer import extract_iocs_from_body

        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            '<a href="https://evil.example/steal">Click</a>\r\n'
        )
        parsed = _parse(tmp_path, raw)
        urls = [i.value for i in extract_iocs_from_body(parsed.body_text, "bank.example")]
        assert "https://evil.example/steal" in urls


# ---------------------------------------------------------------------------
# S4 — Authentication-Results authserv-id trust (alert #21)
# ---------------------------------------------------------------------------


class TestAuthResultsTrust:
    """S4: A-R / Received-SPF results are only trusted from verified sources."""

    def test_untrusted_authserv_id_results_are_ignored(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.attacker.example;"
            " spf=pass dkim=pass dmarc=pass\r\n"
            " smtp.mailfrom=bank.example\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "none"
        assert parsed.auth.dkim == "none"
        assert parsed.auth.dmarc == "none"
        assert parsed.auth.spf_domain is None

    def test_fabricated_pass_never_reaches_the_score(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.attacker.example;"
            " spf=pass dkim=pass dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        score = compute_phishing_score(parsed, parsed.body_text)
        # A fabricated pass must not be displayed; unknown auth stays neutral
        # ("none" carries neither penalty nor pass bonus).
        assert parsed.auth.spf != "pass"
        assert "spf_fail" not in score.breakdown

    def test_trusted_authserv_id_results_are_accepted(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.local.example;"
            " spf=pass smtp.mailfrom=bank.example\r\n"
            " dkim=pass header.d=bank.example dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(
            tmp_path, raw, trusted_authserv_ids={"mx.local.example"}
        )
        assert parsed.auth.spf == "pass"
        assert parsed.auth.spf_domain == "bank.example"
        assert parsed.auth.dkim == "pass"
        assert parsed.auth.dkim_domain == "bank.example"
        assert parsed.auth.dmarc == "pass"

    def test_authserv_id_matching_is_case_insensitive(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: MX.LOCAL.Example; spf=softfail\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        assert parsed.auth.spf == "softfail"

    def test_trusted_failure_still_penalizes_the_score(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.local.example; spf=fail\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        score = compute_phishing_score(parsed, parsed.body_text)
        assert score.breakdown.get("spf_fail") == 2.0

    def test_untrusted_header_does_not_shadow_a_trusted_one(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.attacker.example; spf=pass\r\n"
            "Authentication-Results: mx.local.example; spf=fail\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        assert parsed.auth.spf == "fail"

    def test_received_spf_ignored_without_established_source(
        self, tmp_path: Path
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Received: from mail.attacker.example by untrusted.example;"
            " Mon, 1 Jan 2024 12:00:00 +0000\r\n"
            "Received-SPF: pass (sender IP is trusted)\r\n"
            "\r\n"
            "Body text\r\n"
        )
        # The receiving hop ("untrusted.example") is not in the configured
        # trusted set, so Received-SPF stays untrusted. By default nothing
        # is trusted either — pinned by TestDefaultTrustsNothing.
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        assert parsed.auth.spf == "none"

    def test_received_spf_accepted_from_trusted_receiving_hop(
        self, tmp_path: Path
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Received: from mail.bank.example by mx.local.example;"
            " Mon, 1 Jan 2024 12:00:00 +0000\r\n"
            "Received-SPF: pass (sender IP is trusted)\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        assert parsed.auth.spf == "pass"

    def test_received_spf_ignored_when_no_received_chain(
        self, tmp_path: Path
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Received-SPF: pass (sender IP is trusted)\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.local.example"})
        assert parsed.auth.spf == "none"


TRUSTED_ID = "mx.local.example"


@pytest.fixture
def configured_trusted_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point LUPE_TRUSTED_AUTHSERV_IDS at the deployment's own MX identity."""
    monkeypatch.setenv("LUPE_TRUSTED_AUTHSERV_IDS", TRUSTED_ID)
    get_settings.cache_clear()
    yield
    # Empty the cache before monkeypatch restores the env var so the next
    # test recomputes settings without the fixture's value.
    get_settings.cache_clear()


class TestConfiguredTrustAnchor:
    """S4: the trust anchor is configured outside the message under analysis."""

    def test_configured_id_accepts_genuine_results(
        self, tmp_path: Path, configured_trusted_ids: None
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.local.example;"
            " spf=pass smtp.mailfrom=bank.example\r\n"
            " dkim=pass header.d=bank.example dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "pass"
        assert parsed.auth.spf_domain == "bank.example"
        assert parsed.auth.dkim == "pass"
        assert parsed.auth.dkim_domain == "bank.example"
        assert parsed.auth.dmarc == "pass"

    def test_configured_id_ignores_other_authserv_id(
        self, tmp_path: Path, configured_trusted_ids: None
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.attacker.example;"
            " spf=pass dkim=pass dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "none"
        assert parsed.auth.dkim == "none"
        assert parsed.auth.dmarc == "none"

    def test_configured_spf_fail_still_penalizes_the_score(
        self, tmp_path: Path, configured_trusted_ids: None
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.local.example; spf=fail\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "fail"
        score = compute_phishing_score(parsed, parsed.body_text)
        assert score.breakdown.get("spf_fail") == 2.0

    def test_explicit_parameter_beats_configuration(
        self, tmp_path: Path, configured_trusted_ids: None
    ) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: mx.other.example; spf=pass\r\n"
            "Authentication-Results: mx.local.example; spf=fail\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw, trusted_authserv_ids={"mx.other.example"})
        assert parsed.auth.spf == "pass"


class TestDefaultTrustsNothing:
    """S4 / R3-001: by default nothing is trusted — the message under
    analysis is never its own trust anchor."""

    def test_message_supplied_by_host_is_not_a_trust_anchor(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Received: from mail.bank.example by attacker.example;"
            " Mon, 1 Jan 2024 12:00:00 +0000\r\n"
            "Authentication-Results: attacker.example;"
            " spf=pass dkim=pass dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "none"
        assert parsed.auth.dkim == "none"
        assert parsed.auth.dmarc == "none"

    def test_message_supplied_received_spf_never_trusted(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Received: from mail.bank.example by attacker.example;"
            " Mon, 1 Jan 2024 12:00:00 +0000\r\n"
            "Received-SPF: pass (sender IP is trusted)\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "none"

    def test_message_without_received_chain_reports_none(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Authentication-Results: anything.example;"
            " spf=pass dkim=pass dmarc=pass\r\n"
            "\r\n"
            "Body text\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.auth.spf == "none"
        assert parsed.auth.dkim == "none"
        assert parsed.auth.dmarc == "none"


# ---------------------------------------------------------------------------
# S5 — bounded HTML tag stripping (alert #18)
# ---------------------------------------------------------------------------


class TestBoundedHtmlStripping:
    """S5: pathological HTML with many unclosed '<' must not cause quadratic CPU."""

    def test_strip_html_tags_bounded_on_pathological_input(self) -> None:
        # 30000 unclosed '<' chars: with the old quadratic <[^>]+> regex this
        # takes multiple seconds; the fixed linear scan must stay well below
        # the time bound.
        html = "a" + "<" * 30000
        start = time.perf_counter()
        result = _strip_html_tags(html)
        elapsed = time.perf_counter() - start
        assert isinstance(result, str)
        assert elapsed < 1.0, f"tag stripping took {elapsed:.2f}s (quadratic?)"

    def test_parse_eml_with_pathological_html_under_time_bound(
        self, tmp_path: Path
    ) -> None:
        pathological = "a" + "<" * 30000
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            f"{pathological}\r\n"
        )
        start = time.perf_counter()
        parsed = _parse(tmp_path, raw)
        elapsed = time.perf_counter() - start
        assert isinstance(parsed.body_text, str)
        assert elapsed < 1.0, f"parse_eml took {elapsed:.2f}s (quadratic tag strip?)"

    def test_strip_html_tags_equivalent_for_normal_html(self) -> None:
        html = (
            '<p>Hello <b>world</b></p> '
            '<a href="https://x.example">link</a>'
            '<!-- comment -->tail'
        )
        assert _strip_html_tags(html) == "Hello world link tail"

    def test_strip_html_tags_keeps_unterminated_tag_as_literal(self) -> None:
        # The old regex left an unterminated '<...' fragment as literal text;
        # the bounded stripper must keep the same result for this input.
        assert _strip_html_tags("a<b") == "a<b"


# ---------------------------------------------------------------------------
# S6 — named inline / undispositioned parts analyzed as attachments (alert #22)
# ---------------------------------------------------------------------------


class TestNamedAndInlineAttachments:
    """S6: attachment analysis must cover named inline and undispositioned parts."""

    def test_named_part_without_disposition_is_analyzed(self, tmp_path: Path) -> None:
        payload = b"%PDF-1.7 malicious invoice"
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="BOUND"\r\n'
            "\r\n"
            "--BOUND\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "See the attached invoice.\r\n"
            "--BOUND\r\n"
            'Content-Type: application/pdf; name="invoice.pdf"\r\n'
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            + base64.b64encode(payload).decode() + "\r\n"
            "--BOUND--\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert len(parsed.attachments) == 1
        att = parsed.attachments[0]
        assert att.filename == "invoice.pdf"
        assert att.sha256 == hashlib.sha256(payload).hexdigest()
        assert att.size_bytes == len(payload)

    def test_inline_named_executable_is_analyzed_and_penalized(
        self, tmp_path: Path
    ) -> None:
        payload = b"MZ executable payload"
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="BOUND"\r\n'
            "\r\n"
            "--BOUND\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Open the attached file.\r\n"
            "--BOUND\r\n"
            'Content-Type: application/octet-stream; name="payload.exe"\r\n'
            "Content-Disposition: inline; filename=\"payload.exe\"\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            + base64.b64encode(payload).decode() + "\r\n"
            "--BOUND--\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert len(parsed.attachments) == 1
        att = parsed.attachments[0]
        assert att.filename == "payload.exe"
        assert att.is_executable is True
        assert att.sha256 == hashlib.sha256(payload).hexdigest()
        score = compute_phishing_score(parsed, parsed.body_text)
        assert score.breakdown.get("executable_attachments") == 2.0

    def test_body_part_is_not_reported_as_attachment(self, tmp_path: Path) -> None:
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Just a plain message.\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert parsed.attachments == []

    def test_explicit_attachment_disposition_still_works(self, tmp_path: Path) -> None:
        payload = b"PK zip archive bytes"
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="BOUND"\r\n'
            "\r\n"
            "--BOUND\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "See attachment.\r\n"
            "--BOUND\r\n"
            "Content-Type: application/zip\r\n"
            'Content-Disposition: attachment; filename="archive.zip"\r\n'
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            + base64.b64encode(payload).decode() + "\r\n"
            "--BOUND--\r\n"
        )
        parsed = _parse(tmp_path, raw)
        assert len(parsed.attachments) == 1
        att = parsed.attachments[0]
        assert att.filename == "archive.zip"
        assert att.is_executable is True
        assert att.sha256 == hashlib.sha256(payload).hexdigest()


class TestHtmlUrlScanIsBounded:
    """R4-002: HTML URL merge must stay linear with a huge text/plain part."""

    def test_large_plain_text_with_many_repeated_html_urls(self, tmp_path: Path) -> None:
        plain = "lorem ipsum dolor sit amet " * 100_000
        repeated = (
            '<a href="https://dup.example/p">x</a><img src="https://dup.example/p">'
        ) * 5000
        html = f'<a href="https://only-html.example/login">go</a>{repeated}'
        raw = (
            "From: Alice <alice@bank.example>\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="B"\r\n'
            "\r\n"
            "--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            f"{plain}\r\n"
            "--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            f"{html}\r\n"
            "--B--\r\n"
        )
        start = time.perf_counter()
        parsed = _parse(tmp_path, raw)
        assert time.perf_counter() - start < 5
        assert "https://only-html.example/login" in parsed.body_text
        assert parsed.body_text.count("https://dup.example/p") == 1
