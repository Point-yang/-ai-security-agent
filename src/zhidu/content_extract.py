"""Bounded extraction of public document text. No embedded resources are loaded."""

import re
import shutil
import subprocess
import sys
from contextlib import closing
from dataclasses import dataclass
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

MAX_BYTES = 15 * 1024 * 1024
MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_TEXT = 200_000
MAX_PAGES = 150
MAX_REDIRECTS = 4

_ARXIV_ID = r"(?:[0-9]{4}\.[0-9]{4,5}|[a-z-]+(?:\.[A-Z]{2})?/\d{7})(?:v[1-9]\d*)?"
_ARXIV = {"arxiv.org": rf"/(?:abs|html|pdf)/{_ARXIV_ID}(?:\.pdf)?"}
_PAPER = {
    **_ARXIV,
    "aclanthology.org": r"/(?:anthology/)?[a-zA-Z0-9][a-zA-Z0-9._-]{2,130}(?:/|\.pdf)?",
    "proceedings.mlr.press": r"/v\d+/[\w.-]+(?:/[\w.-]+\.pdf)?",
    "openaccess.thecvf.com": r"/content(?:_[a-zA-Z0-9]+)?/[\w/.-]+\.(?:html|pdf)",
}
_CELLAR_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_CELLAR_PATH = rf"/resource/cellar/({_CELLAR_UUID})\.[0-9]{{4}}\.[0-9]{{2}}/DOC_[1-9][0-9]{{0,3}}"
_NIST = {
    "nvlpubs.nist.gov": r"/nistpubs/(?:ai|SpecialPublications)/NIST\.[a-zA-Z0-9.-]+\.pdf",
    "www.nist.gov": r"/publications/[a-zA-Z0-9-]+",
    "csrc.nist.gov": r"/publications/detail/[a-zA-Z0-9/.-]+",
}
_ROUTES = {
    "eurlex-ai-acts": {"publications.europa.eu": _CELLAR_PATH},
    "arxiv": _ARXIV,
    "crossref": _PAPER,
    "nist-ai-rmf": _NIST,
    "nist-ai-publications": _NIST,
    "hf-blog": {"huggingface.co": r"/blog/(?:[a-zA-Z0-9_-]+|assets/[\w/.-]+\.pdf)"},
    "federal-register-ai": {
        "www.federalregister.gov": r"/documents/\d{4}/\d{2}/\d{2}/\d{4}-\d{4,6}/[a-zA-Z0-9-]+",
        "www.govinfo.gov": r"/content/pkg/FR-\d{4}-\d{2}-\d{2}/pdf/\d{4}-\d{4,6}\.pdf",
    },
    "cac-ai-policies": {
        "www.cac.gov.cn": r"/\d{4}-\d{2}/\d{2}/(?:c_\d+\.htm|[a-zA-Z0-9_.-]+\.pdf)"
    },
    "eu-ai-policies": {
        "eur-lex.europa.eu": r"/eli/(?:reg|reg_impl|dir|dec)/\d{4}/\d+/(?:oj|eng)(?:/[a-z]{2,3})?(?:/pdf)?",
        "digital-strategy.ec.europa.eu": r"/[a-z]{2}/(?:policies|news|library)/[a-zA-Z0-9-]+",
    },
}
CONTENT_SOURCES = frozenset(_ROUTES)


class ContentError(ValueError):
    def __init__(self, reason: str, *, retryable: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.retryable = retryable


def document_url(source_id: str, url: str, *, external_id: str = "") -> str:
    """Check each hop against the native public document routes for this source."""
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 2000
        or re.search(r"[\s\\%\x00-\x1f\x7f]", url)
    ):
        raise ContentError("url_not_allowed")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ContentError("url_not_allowed") from exc
    if parts.scheme != "https" or parts.netloc != parts.hostname or "//" in parts.path:
        raise ContentError("url_not_allowed")
    if {"..", "."}.intersection(parts.path.split("/")):
        raise ContentError("url_not_allowed")
    pattern = _ROUTES.get(source_id, {}).get(parts.hostname)
    eu_pdf = (
        source_id == "eu-ai-policies"
        and parts.netloc == "eur-lex.europa.eu"
        and parts.path == "/legal-content/EN/TXT/PDF/"
        and re.fullmatch(r"uri=CELEX:3[0-9]{4}[RLD][0-9]{4}(?:&from=EN)?", parts.query)
    )
    if not eu_pdf and (parts.query or not pattern or not re.fullmatch(pattern, parts.path)):
        raise ContentError("url_not_allowed")
    if (
        source_id == "federal-register-ai"
        and external_id
        and not (
            external_id in parts.path.split("/") or parts.path.endswith("/" + external_id + ".pdf")
        )
    ):
        raise ContentError("url_not_allowed")
    return urlunsplit(parts._replace(fragment=""))


def cellar_documents(raw, external_id):
    """Bind all English manifestations to the exact native CELEX/work identity.

    The upstream SPARQL query names XHTML items and PDF-family items explicitly.
    Their extensionless DOC_N URLs alone are not format declarations.
    """

    def value(name):
        binding = raw.get(name)
        if binding is None:
            return None
        if not isinstance(binding, dict) or not isinstance(binding.get("value"), str):
            raise ContentError("metadata_unverifiable")
        return binding["value"]

    if not isinstance(raw, dict) or value("celex") != external_id:
        raise ContentError("metadata_identity_mismatch")
    work = value("work")
    match = re.fullmatch(
        rf"https?://publications\.europa\.eu/resource/cellar/({_CELLAR_UUID})", work or ""
    )
    if not match:
        raise ContentError("metadata_identity_mismatch")
    documents = {}
    for names, declared_format in ((("items", "item"), "xhtml"), (("pdfs", "pdf"), "pdf")):
        for name in names:
            for native_uri in (value(name) or "").split():
                url = document_url("eurlex-ai-acts", native_uri.replace("http://", "https://", 1))
                item = re.fullmatch(_CELLAR_PATH, urlsplit(url).path)
                if item.group(1) != match.group(1):
                    raise ContentError("metadata_identity_mismatch")
                declaration = {
                    "celex": external_id,
                    "work_uri": work,
                    "native_uri": native_uri,
                    "binding": name,
                    "format": declared_format,
                }
                if url in documents and documents[url]["format"] != declared_format:
                    raise ContentError("metadata_format_conflict")
                # A native HTTP URI stays in provenance; only its transport is HTTPS.
                documents.setdefault(url, declaration)
    return documents


def pdf_url(url: str) -> bool:
    path = urlsplit(url).path
    return path.casefold().endswith((".pdf", "/pdf", "/pdf/")) or (
        urlsplit(url).hostname == "arxiv.org" and path.startswith("/pdf/")
    )


@dataclass(frozen=True)
class FetchedContent:
    url: str
    content: bytes | None
    media_type: str | None
    encoding: str | None
    etag: str | None
    last_modified: str | None


def fetch_public_document(
    client,
    source_id,
    external_id,
    url,
    *,
    etag,
    last_modified,
    final_url,
    declared_format=None,
    declared_pdf_formats=(),
):
    initial = document_url(source_id, url, external_id=external_id)
    if source_id == "eurlex-ai-acts" and declared_format not in {"xhtml", "pdf"}:
        raise ContentError("document_format_unverified")
    pdf_formats = sorted(set(declared_pdf_formats))
    if any(
        not isinstance(value, str) or not re.fullmatch(r"pdf[a-z0-9._-]{0,30}", value)
        for value in pdf_formats
    ):
        raise ContentError("document_format_unverified")
    if declared_format == "xhtml":
        accept = "application/xhtml+xml"
    elif declared_format == "pdf":
        # Cellar negotiates PDF/A via a media-type parameter. A bare application/pdf
        # may return 406 even when the exact source-declared representation is public.
        # Aggregate native declarations are a candidate set, not a per-URI guess.
        accept = (
            ",".join(
                "application/pdf" if value == "pdf" else "application/pdf;type=" + value
                for value in pdf_formats
            )
            or "application/pdf"
        )
    else:
        accept = "text/html,application/xhtml+xml,application/pdf"
    current = initial
    deadline = monotonic() + 45
    for _ in range(MAX_REDIRECTS + 1):
        if monotonic() > deadline:
            raise ContentError("fetch_timeout", retryable=True)
        headers = {
            "Accept": accept,
            "Accept-Encoding": "identity",
        }
        conditional = current == final_url and (etag or last_modified)
        if conditional:
            if etag:
                headers["If-None-Match"] = etag
            if last_modified:
                headers["If-Modified-Since"] = last_modified
        try:
            # Explicit Request bypasses the client's cookie jar and default headers.
            response = client.send(
                httpx.Request(
                    "GET",
                    current,
                    headers={**headers, "User-Agent": "Zhidu-Public-Documents/1.0"},
                    extensions={"timeout": {"connect": 5, "read": 8, "write": 5, "pool": 5}},
                ),
                stream=True,
                auth=None,
                follow_redirects=False,
            )
            with closing(response):
                status = response.status_code
                if status in {301, 302, 303, 307, 308}:
                    if source_id == "eurlex-ai-acts":
                        raise ContentError("document_identity_redirect")
                    location = response.headers.get("location")
                    if not location:
                        raise ContentError("redirect_without_location")
                    current = document_url(
                        source_id, urljoin(current, location), external_id=external_id
                    )
                    continue
                validator = response.headers.get("etag")
                modified = response.headers.get("last-modified")
                validator = validator if validator and len(validator) <= 300 else None
                modified = modified if modified and len(modified) <= 100 else None
                if status == 304 and conditional:
                    return FetchedContent(
                        current, None, None, None, validator or etag, modified or last_modified
                    )
                if status != 200:
                    raise ContentError(
                        f"http_{status}", retryable=status >= 500 or status in {408, 425, 429}
                    )
                media_type = (
                    response.headers.get("content-type", "").partition(";")[0].strip().lower()
                )
                if declared_format == "pdf" and pdf_formats:
                    content_type = Message()
                    content_type["content-type"] = response.headers.get("content-type", "")
                    profile = content_type.get_param("type") or "pdf"
                    if media_type != "application/pdf" or profile not in pdf_formats:
                        raise ContentError("declared_media_type_mismatch")
                if media_type not in {"application/pdf", "text/html", "application/xhtml+xml"}:
                    if media_type not in {"", "application/octet-stream"} or not (
                        pdf_url(current) or declared_format == "pdf"
                    ):
                        raise ContentError("unsupported_media_type")
                    media_type = "application/pdf"
                if declared_format and (
                    (declared_format == "pdf") != (media_type == "application/pdf")
                ):
                    raise ContentError("declared_media_type_mismatch")
                maximum = MAX_BYTES if media_type == "application/pdf" else MAX_HTML_BYTES
                size = response.headers.get("content-length")
                if size and size.isdecimal() and int(size) > maximum:
                    raise ContentError("response_too_large")
                if response.headers.get("content-encoding", "identity").casefold() != "identity":
                    raise ContentError("unsupported_content_encoding")
                content = bytearray()
                for data in response.iter_bytes(chunk_size=64 * 1024):
                    if monotonic() > deadline:
                        raise ContentError("fetch_timeout", retryable=True)
                    content.extend(data)
                    if len(content) > maximum:
                        raise ContentError("response_too_large")
                if media_type == "application/pdf" and not content.startswith(b"%PDF-"):
                    raise ContentError("invalid_pdf_signature")
                return FetchedContent(
                    current, bytes(content), media_type, response.encoding, validator, modified
                )
        except (httpx.TransportError, httpx.DecodingError) as exc:
            raise ContentError("transport_error", retryable=True) from exc
    raise ContentError("redirect_limit")


_OMIT = frozenset(
    {
        "script",
        "style",
        "template",
        "svg",
        "nav",
        "aside",
        "footer",
        "form",
        "head",
        "pre",
        "code",
        "noscript",
        "iframe",
        "object",
        "canvas",
    }
)
_VOID = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_BLOCK = frozenset(
    {
        "p",
        "br",
        "hr",
        "li",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "dt",
        "dd",
        "td",
        "section",
        "div",
        "blockquote",
    }
)
_BODY_IDS = frozenset(
    {
        "fulltext_content_area",
        "document1",
        "main-content",
        "maincontent",
        "content",
        "article",
        "contenttext",
        "content-text",
        "con_txt",
        "ucapcontent",
        "bodylabel",
    }
)
_BODY_CLASSES = frozenset(
    {"document-body", "article-content", "article-body", "fr-document", "ltx_document", "prose"}
)


class _Article(HTMLParser):
    def __init__(self, *, document_body=False):
        super().__init__(convert_charrefs=True)
        self.document_body = document_body
        self.stack = []
        self.blocks = {}
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if (
            tag == "meta"
            and (attrs.get("name") or "").casefold() == "citation_pdf_url"
            and attrs.get("content")
        ):
            self.links.append(attrs["content"])
        # Tolerate implicit closing for common HTML document blocks.
        if tag in {"p", "li", "dt", "dd", "td", "tr"} and self.stack and self.stack[-1][0] == tag:
            self.handle_endtag(tag)
        prior = self.stack[-1] if self.stack else ("", 0, False)
        hidden = (
            prior[2]
            or tag in _OMIT
            or "hidden" in attrs
            or attrs.get("aria-hidden") == "true"
            or bool(
                re.search(
                    r"(?:display\s*:\s*none|visibility\s*:\s*hidden)",
                    attrs.get("style") or "",
                    re.I,
                )
            )
        )
        priority = prior[1]
        if not hidden:
            if (attrs.get("id") or "").lower() in _BODY_IDS or _BODY_CLASSES.intersection(
                (attrs.get("class") or "").split()
            ):
                priority = max(priority, 3)
            elif tag == "article":
                priority = max(priority, 2)
            elif (
                tag == "main"
                or attrs.get("role") == "main"
                or (tag == "body" and self.document_body)
            ):
                priority = max(priority, 1)
            if tag == "a" and priority > 0 and attrs.get("href"):
                self.links.append(attrs["href"])
            if tag in _BLOCK:
                self._append(priority, "\n\n")
        if tag not in _VOID:
            if len(self.stack) >= 512:
                raise ContentError("html_nesting_limit")
            self.stack.append((tag, priority, hidden))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                _, priority, hidden = self.stack[i]
                if not hidden and tag in _BLOCK:
                    self._append(priority, "\n\n")
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.stack:
            _, priority, hidden = self.stack[-1]
            if not hidden:
                self._append(priority, data)

    def _append(self, priority, data):
        for level in range(1, priority + 1):
            self.blocks.setdefault(level, []).append(data)


def _clean(text):
    # PostgreSQL text cannot store NUL. Preserve its location visibly rather
    # than silently concatenating adjacent words; original bytes stay in BlobStore.
    text = text.replace("\x00", "\ufffd")
    return re.sub(r"\n{3,}", "\n\n", re.sub(r"[^\S\n]+", " ", text)).strip()


def extract_html(content, encoding, *, document_body=False):
    parser = _Article(document_body=document_body)
    try:
        decoded = content.decode(encoding or "utf-8", errors="replace")
    except LookupError:
        decoded = content.decode("utf-8", errors="replace")
    parser.feed(decoded)
    parser.close()
    for priority in sorted(parser.blocks, reverse=True):
        text = _clean("".join(parser.blocks[priority]))
        if len(text) >= 80 and text.count("\ufffd") < len(text) / 20:
            # Keep each source field small enough for deterministic context navigation.
            sections = [
                {"locator": "html:main", "text": text[start : min(start + 15_000, MAX_TEXT)]}
                for start in range(0, min(len(text), MAX_TEXT), 15_000)
            ]
            return sections, parser.links, len(text) > MAX_TEXT
    raise ContentError("article_text_unavailable")


# The child sets resource limits before exec without a preexec_fn in the worker.
_PDF_EXEC = """
import os, resource, sys
resource.setrlimit(resource.RLIMIT_FSIZE, (1500000, 1500000))
resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
if sys.platform.startswith('linux'):
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024 * 1024,) * 2)
os.execv(sys.argv[1], sys.argv[1:])
"""


def extract_pdf(content):
    executable = shutil.which("pdftotext")
    if not executable:
        raise ContentError("pdf_parser_unavailable", retryable=True)
    with TemporaryDirectory(prefix="zhidu-pdf-") as directory:
        pdf = Path(directory) / "input.pdf"
        output = Path(directory) / "output.txt"
        pdf.write_bytes(content)
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    _PDF_EXEC,
                    executable,
                    "-f",
                    "1",
                    "-l",
                    str(MAX_PAGES + 1),
                    "-enc",
                    "UTF-8",
                    "-eol",
                    "unix",
                    str(pdf),
                    str(output),
                ],
                check=True,
                timeout=12,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            pages = output.read_bytes().decode("utf-8").split("\f")
        except subprocess.TimeoutExpired as exc:
            raise ContentError("pdf_parse_timeout") from exc
        except (subprocess.CalledProcessError, OSError, UnicodeError) as exc:
            raise ContentError("pdf_parse_failed") from exc
    pages = pages[:-1] if pages and not pages[-1].strip() else pages
    sections, remaining, truncated = [], MAX_TEXT, len(pages) > MAX_PAGES
    for index, page in enumerate(pages[:MAX_PAGES], start=1):
        text = _clean(page)
        if text and remaining:
            sections.append({"locator": f"pdf:page:{index}", "text": text[:remaining]})
        if len(text) > remaining:
            truncated = True
        remaining = max(0, remaining - len(text))
    if not sections:
        raise ContentError("pdf_text_unavailable")
    return sections, [], truncated
