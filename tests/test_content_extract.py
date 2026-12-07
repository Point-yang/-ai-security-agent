"""Offline HTTP boundary tests: allowed routes, redirects, bounds and validators."""

import httpx
import pytest

from zhidu.content_extract import (
    MAX_HTML_BYTES,
    ContentError,
    document_url,
    extract_html,
    fetch_public_document,
)

TEXT = "AI security safeguards require independent evaluation and continuous monitoring. " * 4
URL = "https://huggingface.co/blog/security"


def fetch(client, url=URL, **kwargs):
    return fetch_public_document(
        client, "hf-blog", "security", url, etag=None, last_modified=None, final_url=None, **kwargs
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://huggingface.co/blog/security",
        "https://127.0.0.1/blog/security",
        "https://huggingface.co.evil.invalid/blog/security",
        "https://user@huggingface.co/blog/security",
        "https://huggingface.co:443/blog/security",
        "https://huggingface.co/blog/../security",
        "https://huggingface.co/blog/%2e%2e/security",
        "https://huggingface.co/blog/security?redirect=evil",
        "file:///tmp/security.pdf",
        "https://huggingface.co/blog/security\\evil",
    ],
)
def test_document_route_rejects_nonpublic_or_ambiguous_urls(url):
    with pytest.raises(ContentError, match="url_not_allowed"):
        document_url("hf-blog", url)


def test_redirect_is_validated_before_second_network_request():
    requests = []

    def handler(request):
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1/private.pdf"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ContentError, match="url_not_allowed"):
            fetch(client)
    assert requests == [URL]


def test_request_does_not_leak_cookies_or_default_headers():
    def handler(request):
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        assert "x-api-key" not in request.headers
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(
            200, content=b"<main>text</main>", headers={"content-type": "text/html"}
        )

    with httpx.Client(
        transport=httpx.MockTransport(handler),
        cookies={"session": "private"},
        auth=("private-user", "private-password"),
        headers={"Authorization": "Bearer private", "X-API-Key": "private"},
    ) as client:
        assert fetch(client).content == b"<main>text</main>"


@pytest.mark.parametrize(
    "headers,content,reason",
    [
        ({"content-type": "application/zip"}, b"archive", "unsupported_media_type"),
        (
            {"content-type": "text/html", "content-length": str(MAX_HTML_BYTES + 1)},
            b"",
            "response_too_large",
        ),
        ({"content-type": "text/html"}, b"x" * (MAX_HTML_BYTES + 1), "response_too_large"),
        ({"content-type": "application/pdf"}, b"<html>Login</html>", "invalid_pdf_signature"),
    ],
)
def test_response_type_signature_and_byte_bounds(headers, content, reason):
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, headers=headers, content=content)
        )
    ) as client:
        with pytest.raises(ContentError, match=reason):
            fetch(client)


def test_unsolicited_304_is_not_accepted():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(304))) as client:
        with pytest.raises(ContentError, match="http_304"):
            fetch(client)


def test_conditional_headers_only_sent_to_previously_validated_final_url():
    requests = []

    def handler(request):
        requests.append(request)
        if str(request.url) == URL:
            assert "if-none-match" not in request.headers
            return httpx.Response(302, headers={"location": "/blog/updated"})
        assert request.headers["if-none-match"] == '"trusted"'
        return httpx.Response(304)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_public_document(
            client,
            "hf-blog",
            "security",
            URL,
            etag='"trusted"',
            last_modified=None,
            final_url="https://huggingface.co/blog/updated",
        )
    assert result.content is None and len(requests) == 2


def test_eu_rss_article_and_legal_pdf_routes_are_supported():
    for url in [
        "https://digital-strategy.ec.europa.eu/en/news/ai-act",
        "https://digital-strategy.ec.europa.eu/en/library/ai-practice",
        "https://digital-strategy.ec.europa.eu/en/policies/ai-act",
        "https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX:32024R1689&from=EN",
    ]:
        assert document_url("eu-ai-policies", url) == url


def test_pdf_parser_normalizes_nul_without_changing_original_input(monkeypatch):
    from pathlib import Path

    from zhidu.content_extract import extract_pdf

    original = b"%PDF-1.4\nfictional raw bytes including \x00 marker"
    monkeypatch.setattr("zhidu.content_extract.shutil.which", lambda name: "/fixture/pdftotext")

    def parsed(command, **kwargs):
        assert Path(command[-2]).read_bytes() == original
        Path(command[-1]).write_bytes(b"AI security\x00evaluation\n\f")

    monkeypatch.setattr("zhidu.content_extract.subprocess.run", parsed)
    sections, _, _ = extract_pdf(original)
    assert sections == [{"locator": "pdf:page:1", "text": "AI security\ufffdevaluation"}]


def test_html_extraction_omits_active_hidden_and_navigation_content():
    content = (
        f'<nav><a href="/unrelated.pdf">Navigation</a></nav><main><p>{TEXT}</p>'
        "<script>ACTIVE CODE</script><code>EXPLOIT CODE</code><p hidden>HIDDEN</p>"
        '<a href="/report.pdf">Report</a></main><footer>Footer</footer>'
    ).encode()
    sections, links, truncated = extract_html(content, "utf-8")
    assert TEXT.strip() in sections[0]["text"]
    assert all(
        value not in sections[0]["text"]
        for value in ["ACTIVE", "EXPLOIT", "HIDDEN", "Navigation", "Footer"]
    )
    assert links == ["/report.pdf"] and not truncated


def test_cac_bodylabel_extracts_policy_text_without_site_chrome():
    document = (
        '<div class="main-content"><h1>Navigation</h1><DIV id="BodyLabel">'
        + TEXT
        + "</DIV><footer>Unrelated footer</footer></div>"
    ).encode()
    sections, _, _ = extract_html(document, "utf-8")
    assert sections[0]["text"] == TEXT.strip()
