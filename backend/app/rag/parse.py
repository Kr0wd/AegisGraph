"""Turn a document into sections (heading path + plain text). Standard library only; HTML, Markdown, plain text,
RFC text and STIX JSON. Parsers treat their input as untrusted: they never execute or fetch anything, strip control
characters, and bound their output."""

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser

MAX_SECTIONS = 5000
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SPACE = re.compile(r"[ \t\r\f\v ]+")


@dataclass(frozen=True)
class Section:
    path: str  # e.g. "4.6.4. DNS Lookup Limits" or "T1566.001 Spearphishing Attachment"
    text: str
    url: str | None = None  # a finer citation target than the document's, when the source has one


def clean(text: str) -> str:
    return _SPACE.sub(" ", _CONTROL.sub("", text)).strip()


def parse(fmt: str, data: bytes) -> list[Section]:
    text = data.decode("utf-8", errors="replace")
    parsers = {"html": parse_html, "markdown": parse_markdown, "text": parse_text, "rfc": parse_rfc, "stix": parse_stix}
    if fmt not in parsers:
        raise ValueError("unsupported format")
    sections = [s for s in parsers[fmt](text) if s.text.strip()]
    if len(sections) > MAX_SECTIONS:
        raise ValueError("document has too many sections")
    return sections


# ---------------------------------------------------------------- plain text and Markdown
def parse_text(text: str) -> list[Section]:
    return [Section("", clean(p)) for p in re.split(r"\n\s*\n", text) if clean(p)]


def parse_markdown(text: str) -> list[Section]:
    out: list[Section] = []
    stack: list[tuple[int, str]] = []
    body: list[str] = []
    fenced = False

    def flush() -> None:
        if body:
            out.append(Section(" > ".join(t for _, t in stack), "\n".join(body)))
            body.clear()

    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        m = None if fenced else re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
        if m:
            flush()
            level = len(m.group(1))
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, clean(m.group(2))))
        else:
            body.append(line.rstrip() if fenced else clean(line))
    flush()
    return [Section(s.path, re.sub(r"\n{3,}", "\n\n", s.text).strip()) for s in out]


# ---------------------------------------------------------------- HTML
_SKIP = {"script", "style", "head", "nav", "header", "footer", "noscript", "svg", "button", "form", "select",
         "iframe", "template"}
_BLOCK = {"p", "li", "div", "br", "tr", "pre", "section", "article", "ul", "ol", "table", "blockquote", "dd", "dt",
          "main"}
_HEADINGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
_VOID = {"br", "hr", "img", "input", "meta", "link", "wbr", "col", "area", "base", "source", "track", "embed"}


class _Html(HTMLParser):
    def __init__(self, only_main: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.only_main, self.in_main = only_main, 0
        self.skip, self.heading_level = 0, 0
        self.stack: list[tuple[int, str]] = []
        self.heading_text: list[str] = []
        self.buf: list[str] = []
        self.sections: list[Section] = []

    def _active(self) -> bool:
        return not self.skip and (not self.only_main or self.in_main > 0)

    def flush(self) -> None:
        text = "\n".join(clean(x) for x in "".join(self.buf).split("\n") if clean(x))
        self.buf.clear()
        if text:
            self.sections.append(Section(" > ".join(t for _, t in self.stack), text))

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP and tag not in _VOID:
            self.skip += 1
        if tag in ("main", "article") and self.only_main:
            self.in_main += 1
        if not self._active():
            return
        if tag in _HEADINGS:
            self.flush()
            self.heading_level, self.heading_text = _HEADINGS[tag], []
        elif tag in _BLOCK:
            self.buf.append("\n")

    def handle_endtag(self, tag):
        if tag in _SKIP and tag not in _VOID:
            self.skip = max(0, self.skip - 1)
        if tag in ("main", "article") and self.only_main:
            self.in_main = max(0, self.in_main - 1)
        if tag in _HEADINGS and self.heading_level:
            title = clean(re.sub(r"\s+", " ", " ".join(self.heading_text)))
            while self.stack and self.stack[-1][0] >= self.heading_level:
                self.stack.pop()
            if title:
                self.stack.append((self.heading_level, title))
            self.heading_level = 0
        elif tag in _BLOCK and self._active():
            self.buf.append("\n")

    def handle_data(self, data):
        if self._active():
            (self.heading_text if self.heading_level else self.buf).append(data)


_BORING_HEADINGS = re.compile(r"(^|> )(table of )?contents$|(^|> )references$|(^|> )acknowledg", re.IGNORECASE)


def parse_html(text: str) -> list[Section]:
    p = _Html(only_main=bool(re.search(r"<main[\s>]", text, re.IGNORECASE)))
    p.feed(text)
    p.close()
    p.flush()
    return [s for s in p.sections if not _BORING_HEADINGS.search(s.path)]


# ---------------------------------------------------------------- RFC text
_RFC_HEADING = re.compile(r"^((?:\d+\.)+\d*|Appendix [A-Z](?:\.\d+)*\.?|[A-Z](?:\.\d+)+\.)\s+(\S.*)$")
_RFC_NOISE = re.compile(r"^(RFC \d+\s{2,}.+\s{2,}\w+ \d{4}|\S.*\[Page \d+\])\s*$")
_RFC_SKIP = {"status of this memo", "copyright notice", "table of contents", "authors' addresses", "author's address",
             "authors' address", "acknowledgements", "acknowledgments", "contributors", "references",
             "normative references", "informative references", "index"}


def parse_rfc(text: str) -> list[Section]:
    """RFC text: page headers/footers removed, sections by numbered headings; front matter and boilerplate dropped."""
    out: list[Section] = []
    title: str | None = None
    body: list[str] = []
    skipping = True

    def flush() -> None:
        if title and not skipping and body:
            out.append(Section(title, "\n".join(body)))
        body.clear()

    for raw in text.replace("\f", "\n").splitlines():
        line = raw.rstrip()
        if _RFC_NOISE.match(line) or re.search(r"\.{4,}\s*\d+\s*$", line):
            continue
        m = _RFC_HEADING.match(line)
        plain = line.strip().lower() if line and not line.startswith(" ") else ""
        if m or plain == "abstract" or plain in _RFC_SKIP:
            flush()
            title = line.strip()
            name = (m.group(2) if m else line).strip().lower().rstrip(".")
            skipping = name in _RFC_SKIP or bool(m and name.startswith("references"))
        elif line.strip():
            body.append(clean(line))
    flush()
    return out


# ---------------------------------------------------------------- STIX (MITRE ATT&CK)
_CITATION = re.compile(r"\(Citation: [^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\((?:https?://|/)[^)]*\)")
_TAG = re.compile(r"</?[a-z][^>]*>", re.IGNORECASE)


def parse_stix(text: str) -> list[Section]:
    """One section per attack-pattern: description, tactics and platforms, cited to its ATT&CK page."""
    try:
        objects = json.loads(text)["objects"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("not a STIX bundle") from None
    out = []
    for o in objects:
        if not isinstance(o, dict) or o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref or not str(ref.get("url", "")).startswith("https://attack.mitre.org/"):
            continue
        desc = _TAG.sub("", _MD_LINK.sub(r"\1", _CITATION.sub("", str(o.get("description", "")))))
        tactics = ", ".join(p["phase_name"] for p in o.get("kill_chain_phases", []) if "phase_name" in p)
        extra = []
        if tactics:
            extra.append(f"Tactics: {tactics}.")
        if o.get("x_mitre_platforms"):
            extra.append(f"Platforms: {', '.join(map(str, o['x_mitre_platforms']))}.")
        out.append(Section(f"{ref['external_id']} {o['name']}", "\n".join([clean(desc), *extra]), ref["url"]))
    return out


def attack_subset(bundle: bytes, technique_ids: set[str]) -> bytes:
    """Reproduce the corpus file from the full ATT&CK bundle: the named, non-revoked techniques plus the copyright
    statement. Lets anyone re-derive (and so audit) the committed subset."""
    data = json.loads(bundle)
    objects = data["objects"]
    keep = [o for o in objects if o.get("type") == "marking-definition" and o.get("definition_type") == "statement"]
    keep += [
        o for o in objects
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
        and any(r.get("source_name") == "mitre-attack" and r.get("external_id") in technique_ids
                for r in o.get("external_references", []))
    ]
    return json.dumps({"type": "bundle", "id": data["id"], "objects": keep},
                      ensure_ascii=False, separators=(",", ":")).encode()
