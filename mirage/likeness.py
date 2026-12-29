"""Inventing more of a site from the pages one client has seen of it.

`Likeness` is built from what a client was already given (mirage.seen) and answers, for
an address he has not seen, with a page or a record that could have come from the same
app. A page is one of his own pages with everything around the content left as it is and
the content thrown anew: texts change places with others of the same kind, numbers get
other digits, links lead further on. So the layout, the styles and the language are
right without anything having to be known about the app.

Nothing here can tell him something new. Every word comes from a page he has read; the
rest is dice (mirage.variety). Scripts are left out of invented pages: they carry the
data of the page they came from.
"""
from __future__ import annotations

import html
import json
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

from .seen import Given
from .variety import Dice

_MAX_SAMPLES = 12
_MAX_SAMPLE = 256 * 1024
_MIN_TEXTS = 4              # a page with fewer texts than this, menu included, is a shell filled in by scripts
_MAX_DEPTH = 40

# What surrounds the content: it stays as it is.
_FRAME = frozenset({"nav", "header", "footer", "button", "label", "select", "svg", "style", "noscript", "title"})
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_SIGN_IN = re.compile(r"log-?in|sign-?in|prihlas|anmeld|einloggen|connexion|iniciar-sesion|entrar|accedi|logowanie|zaloguj")
_PASSWORD = {"cs": "Heslo", "sk": "Heslo", "de": "Passwort", "fr": "Mot de passe", "es": "Contraseña", "it": "Password",
             "pl": "Hasło", "nl": "Wachtwoord", "pt": "Senha", "hu": "Jelszó", "sv": "Lösenord", "da": "Adgangskode"}
_USER_LABELS = ("E-mail", "Email", "Login", "E-mail / login", "Mail", "ID")
_USER_FIELDS = ("email", "login", "user", "username", "mail", "account", "j_username")
_PASSWORD_FIELDS = ("password", "pass", "pwd", "passwd", "secret", "j_password")
_NUMBER = re.compile(r"\d+")
_YEAR = re.compile(r"(?:19|20)\d\d")
_DATE = re.compile(r"((?:19|20)\d\d)-(\d\d)-(\d\d)")


@dataclass
class _Sample:
    path: str
    text: str
    given: Given
    texts: int = 0


class Likeness:
    def __init__(self, given: tuple[Given, ...], dice: Dice):
        self._dice = dice
        self._texts: dict[tuple[str, str], list[str]] = {}      # (tag, class) -> texts found there
        self._linked: dict[str, str] = {}                       # address -> the text of the link to it
        self._about: dict[str, dict[tuple[str, str], list[str]]] = {}   # address -> texts beside the link to it
        self._values: dict[str, list] = {}                      # JSON field -> values seen in it
        self._objects: dict[tuple[str, object], dict] = {}      # (collection, id) -> what he saw of it
        self._pages: list[_Sample] = []
        self.shell: Given | None = None     # the page of an app that builds itself with scripts
        self._records: list[tuple[str, object, Given]] = []
        self._assets: set[str] = set()                          # styles and scripts his pages asked for
        self.bare = False       # he has only seen this site say no: its frame is known, no content is
        recent = [one for one in reversed(given) if one.status == 200 and len(one.body) <= _MAX_SAMPLE]
        for one in [one for one in recent if "html" in one.kind][:_MAX_SAMPLES]:
            sample = _Sample(one.path, one.body.decode("utf-8", "replace"), one)
            _Reader(self, sample).run()
            if sample.texts >= _MIN_TEXTS:
                self._pages.append(sample)
            elif self.shell is None:
                self.shell = one
        for one in [one for one in recent if "json" in one.kind][:_MAX_SAMPLES]:
            try:
                document = json.loads(one.body)
            except (ValueError, RecursionError):
                continue
            self._records.append((one.path, document, one))
            self._learn(document, one.path, 0)
        if not self._pages and self.shell is None:
            self._from_refusals(given)
        self._shapes = {}       # /product/{n} -> the link texts seen for addresses of that shape
        for path, text in self._linked.items():
            if _NUMBER.search(path):
                self._shapes.setdefault(_shape(path), []).append(text)
        self._parents = sorted({path.rpartition("/")[0] for path in self._linked if path != "/"})
        if self._pages:
            self.shell = None

    def _from_refusals(self, given: tuple[Given, ...]) -> None:
        """A page that says no still shows the header, the menu and the styles."""
        for one in reversed(given):
            if one.status != 200 and "html" in one.kind and len(one.body) <= _MAX_SAMPLE:
                sample = _Sample(one.path, one.body.decode("utf-8", "replace"), one)
                _Reader(self, sample).run()
                if self._linked:
                    self._pages.append(sample)
                    self.bare = True
                    self._texts.clear()         # words of an error, not of a page
                    return

    def asset(self, path: str) -> bool:
        """Did a page of his ask the browser for this file?"""
        return path in self._assets

    @property
    def pages(self) -> bool:
        return bool(self._pages)

    @property
    def records(self) -> bool:
        return bool(self._records)

    def title(self, path: str) -> str:
        return self._title(path) or ""

    def signs_in(self, path: str) -> bool:
        """Is this where one signs in, by its address or by the links to it?"""
        return _SIGN_IN.search(_slug(path + " " + self.title(path))) is not None

    def page(self, path: str) -> tuple[str, Given] | None:
        """A page for an address one of his pages links to, or one of the same shape."""
        title = self._title(path)
        return None if title is None else self.dressed(path, title)

    def dressed(self, path: str, title: str, content: str | None = None) -> tuple[str, Given] | None:
        """A page of this site with that title, whatever the address. Without a title it
        keeps the heading of the page it is made from. `content` replaces what is
        under the heading."""
        if not self._pages:
            return None
        alike = [sample for sample in self._pages if _shape(sample.path) == _shape(path)]
        inner = [sample for sample in self._pages if sample.path != "/"]
        sample = self._dice.pick(alike or inner or self._pages, "sample", path)
        return _Writer(self, sample, path, title, content).run(), sample.given

    def _instead(self, path: str, title: str) -> str | None:
        """The content of a page no page of his resembles: a sign-in, or a few paragraphs.
        None: a listing like the ones he knows will do."""
        if self.signs_in(path) or _SIGN_IN.search(_slug(title)):
            return self._form(title)
        if any(link.startswith(path + "/") for link in self._linked):
            return None
        said = sorted({text for (tag, _), texts in self._texts.items() if tag in ("p", "li", "dd", "blockquote")
                       for text in texts if len(text.split()) > 2 and not _NUMBER.search(text)})
        if not said:
            return None
        parts = [self._dice.some(said, 1 + self._dice.number(3, path, part), path, part)
                 for part in range(2 + self._dice.number(3, path, "parts"))]
        return "".join(f"<p>{html.escape(' '.join(part))}</p>" for part in parts)

    def record(self, path: str) -> tuple[object, Given] | None:
        """A JSON answer for an address of the same shape as one he has asked for, or
        for one item of a collection he has read."""
        for seen_path, document, given in self._records:
            if _NUMBER.search(seen_path) and _shape(seen_path) == _shape(path):
                return self._thrown(document, path, "", _last_number(path), 0), given
        parent, _, last = path.rpartition("/")
        if last.isdecimal():
            example = next(((one, given) for seen_path, document, given in self._records if seen_path == parent
                            for one in _items(document)), None)
            if example is not None:
                seen = self._objects.get((parent, int(last)), {})
                return {**self._thrown(example[0], parent, "", int(last), 0), **seen}, example[1]
        return None

    def _form(self, title: str) -> str:
        """A sign-in in the language of the site."""
        dice = self._dice
        language = next((found[1].lower() for sample in self._pages
                         if (found := re.search(r"<html[^>]*\blang=[\"']?([a-zA-Z]{2})", sample.text))), "")
        box, inside = dice.pick(("p", "div", "fieldset"), "form box"), dice.number(4, "form labels")
        rows = []
        for label, kind, name in ((dice.pick(_USER_LABELS, "form label"), dice.pick(("text", "email"), "form kind"), dice.pick(_USER_FIELDS, "form user")),
                                  (_PASSWORD.get(language, "Password"), "password", dice.pick(_PASSWORD_FIELDS, "form password"))):
            field = f'<input type="{kind}" name="{name}"'
            rows.append((f'{field} placeholder="{label}">', f"<label>{label}<br>{field}></label>",
                         f'<label for="{name}">{label}</label> {field} id="{name}">', f"{label}<br>{field}>")[inside])
        rows.append(f"<button>{html.escape(title)}</button>")
        return '<form method="post">' + "".join(f"<{box}>{row}</{box}>" for row in rows) + "</form>"

    # --- reading ---------------------------------------------------------------

    def _learn(self, value: object, path: str, depth: int) -> None:
        if depth > _MAX_DEPTH:
            return
        if isinstance(value, dict):
            if type(value.get("id")) is int:
                self._objects.setdefault((path, value["id"]), value)
            for key, inner in value.items():
                if isinstance(inner, (dict, list)):
                    self._learn(inner, path, depth + 1)
                else:
                    self._values.setdefault(key, []).append(inner)
        elif isinstance(value, list):
            for inner in value:
                self._learn(inner, path, depth + 1)

    # --- throwing --------------------------------------------------------------

    def _title(self, path: str) -> str | None:
        if path in self._linked:
            return _name(self._linked[path])
        if path == "/":
            return ""
        texts = self._shapes.get(_shape(path)) if _NUMBER.search(path) else None
        if texts:
            # Some numbers lead nowhere, as they do in an app that deletes things.
            return _name(self._dice.pick(texts, "title", path)) if self._dice.number(10, "gone", path) else None
        found = re.fullmatch(r"(.*)/([a-z0-9-]+)-(\d+)", path)
        if found and found[1] in self._parents and int(found[3]) == self._check(found[1], found[2]):
            return next((text for text in self._linked.values() if _slug(text) == found[2]),
                        found[2].replace("-", " ").capitalize())
        return None

    def _check(self, parent: str, slug: str) -> int:
        """The number at the end of an address we made up. It follows from the rest, so
        such an address is known again without being remembered."""
        return 100 + self._dice.number(9_000_000, "address", parent, slug)

    def _further(self, path: str, *what: object) -> str:
        """An address like this one that he has not been to."""
        if _NUMBER.search(path):
            for turn in range(8):
                # Mostly a longer number: with short ones alone a small shop would run out
                # of goods, and a crawler would be done with it.
                longer = "0" * self._dice.number(4, "longer", *what, turn)
                other = _NUMBER.sub(lambda found: self._digits(found[0] + longer, *what, turn, found.start()), path)
                if self._title(other) is not None:
                    return other
            return path
        parent = path.rpartition("/")[0]
        texts = [text for link, text in self._linked.items() if link.rpartition("/")[0] == parent and _slug(text)]
        if not texts or parent not in self._parents or not self._dice.number(3, *what, "stay"):
            return path
        slug = _slug(self._dice.pick(texts, *what, "slug"))
        return f"{parent}/{slug}-{self._check(parent, slug)}"

    def _digits(self, digits: str, *what: object) -> str:
        """Another number that looks like this one."""
        if _YEAR.fullmatch(digits):
            return digits
        thrown = str(self._dice.number(10 ** min(len(digits), 18), "digits", *what)).zfill(len(digits))
        if digits[0] != "0" and thrown[0] == "0":
            thrown = str(1 + self._dice.number(9, "first digit", *what)) + thrown[1:]
        return thrown

    def _near(self, digits: str, *what: object) -> str:
        """A number of about the same size, with the same ending: prices stay prices."""
        if _YEAR.fullmatch(digits) or len(digits) > 15 or digits[0] == "0":
            return digits
        if len(digits) == 1:
            return str(1 + self._dice.number(9, "near", *what))
        moved = int(digits) * (75 + self._dice.number(51, "near", *what)) // 100
        return str(max(moved // 10, 1)) + digits[-1]

    def _text(self, place: tuple[str, str], text: str, about: str, turn: int) -> str:
        """Another text from the same kind of place, with the space around it kept.
        `about` is the address the text is about, so a price beside a link is the price on
        the page behind it. What he has read about that address stays true."""
        bare = text.strip()
        said = self._about.get(about, {}).get(place, [])
        if turn < len(said):
            other = said[turn]
        else:
            other = self._dice.pick(self._texts.get(place) or [bare], "text", about, place, turn)
            other = _NUMBER.sub(lambda found: self._near(found[0], about, place, turn, found.start()), other)
        return text.replace(bare, html.escape(other, quote=False), 1)

    def _thrown(self, value: object, path: str, key: str, about: object, depth: int) -> object:
        """A JSON value of the same shape with other contents. `about` is the id of the
        object it belongs to: the same field of the same object is always the same."""
        if depth > _MAX_DEPTH:
            return value
        if isinstance(value, dict):
            number = value.get("id")
            if type(number) is int and depth:
                about = int(self._digits(str(abs(number)), path, about, key, "id"))
            fields = {name: self._thrown(inner, path, name, about, depth + 1) for name, inner in value.items()}
            return {**fields, "id": about} if type(number) is int and type(about) is int else fields
        if isinstance(value, list):
            return [self._thrown(inner, path, key, (about, index), depth + 1) for index, inner in enumerate(value)]
        value = self._dice.pick(self._values.get(key) or [value], "value", key, about)
        if type(value) is int:
            return int(self._near(str(abs(value)), key, about)) * (-1 if value < 0 else 1) if abs(value) > 9 else value
        if type(value) is float:
            return float(_NUMBER.sub(lambda found: self._near(found[0], key, about, found.start()), repr(value))
                         ) if "e" not in repr(value) and value == value and abs(value) != float("inf") else value
        if type(value) is str and _DATE.match(value):
            return _DATE.sub(lambda found: f"{found[1]}-{1 + self._dice.number(12, 'month', key, about):02d}"
                                           f"-{1 + self._dice.number(28, 'day', key, about):02d}", value, count=1)
        return value


class _Reader(HTMLParser):
    """Collects the texts, the links and their titles of one page."""

    def __init__(self, likeness: Likeness, sample: _Sample):
        super().__init__(convert_charrefs=False)
        self._likeness, self._sample = likeness, sample
        self._places: list[tuple[str, str]] = []
        self._frame = self._silent = 0
        self._link: str | None = None
        self._beside: str | None = None     # the last link in the content: the texts after it are about it

    def run(self) -> None:
        self.feed(self._sample.text)
        self.close()

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in ("link", "script", "img"):
            self._likeness._assets.add(local_path(self._sample.path, attributes.get("href") or attributes.get("src")) or "")
        if tag == "a":
            self._link = local_path(self._sample.path, attributes.get("href"))
            if self._link is not None:
                self._likeness._linked.setdefault(self._link, "")
                self._beside = None if self._frame or self._link in self._likeness._about else self._link
        if tag in _VOID:
            return
        self._places.append((tag, attributes.get("class") or ""))
        self._frame += tag in _FRAME
        self._silent += tag in ("script", "style", "template")

    def handle_startendtag(self, tag, attrs):
        pass

    def handle_endtag(self, tag):
        if tag == "a":
            self._link = None
        while any(place[0] == tag for place in self._places):
            closed = self._places.pop()[0]
            self._frame -= closed in _FRAME
            self._silent -= closed in ("script", "style", "template")
            if closed == tag:
                break

    def handle_data(self, data):
        text = html.unescape(data).strip()
        if not text or self._silent:
            return
        if self._link is not None and any(char.isalpha() for char in text):
            if not self._likeness._linked[self._link]:
                self._likeness._linked[self._link] = text[:120]
        self._sample.texts += 1
        if not self._frame and self._places:
            if self._beside is not None and self._link is None:
                self._likeness._about.setdefault(self._beside, {}).setdefault(self._places[-1], []).append(text)
            self._likeness._texts.setdefault(self._places[-1], []).append(text)


class _Writer(HTMLParser):
    """Writes one page out again with its content thrown anew."""

    def __init__(self, likeness: Likeness, sample: _Sample, path: str, title: str, content: str | None):
        super().__init__(convert_charrefs=False)
        self._likeness, self._sample, self._path, self._title, self._content = (
            likeness, sample, path, title, content)
        self._out: list[str] = []
        self._places: list[tuple[str, str]] = []
        self._frame = self._skip = self._count = 0
        self._naming: str | None = None         # the title of the link we are inside of
        self._titled = False
        self._heading = ""
        self._led_on = False
        self._subject = path                        # what the texts are about: this page, or the link before them
        self._turns: dict[tuple[str, str], int] = {}

    def run(self) -> str:
        found = re.search(r"<h1\b[^>]*>(.*?)</h1>", self._sample.text, re.IGNORECASE | re.DOTALL)
        self._heading = html.unescape(re.sub(r"<[^>]+>", "", found[1])).strip() if found else ""
        self._title = self._title or self._heading
        self.feed(self._sample.text)
        self.close()
        page = "".join(self._out)
        if self._content is not None:
            return self._with_content(page, self._content)
        if _shape(self._sample.path) != _shape(self._path):
            page = self._with_content(page, self._likeness._instead(self._path, self._title))
        return page if self._led_on else self._with_links(page)

    def _with_content(self, page: str, content: str | None) -> str:
        start = page.find("</h1>") + len("</h1>")
        end = next((at for at in (page.rfind("</main"), page.rfind("<footer"), page.rfind("</body")) if at > start), -1)
        if content is None or start < len("</h1>") or end < 0:
            return page
        self._led_on = "<form" in content or 'href="' in content
        return page[:start] + content + page[end:]

    def _with_links(self, page: str) -> str:
        """Something related under a page whose content links nowhere. Otherwise only the
        menu would lead on, and a crawler would be through with the site in a minute."""
        known = sorted(self._likeness._about) or sorted(link for link in self._likeness._linked if link != "/")
        links = dict.fromkeys(self._likeness._further(link, self._path, "added", index) for index, link in enumerate(
            self._likeness._dice.some(known, 2 + self._likeness._dice.number(3, "related"), self._path, "related")))
        added = "".join(f'<p><a href="{html.escape(link, quote=True)}">{html.escape(self._likeness._title(link) or "")}</a></p>'
                        for link in links)
        spot = next((at for at in (page.rfind("</main"), page.find("<footer"), page.rfind("</body")) if at >= 0), len(page))
        return page[:spot] + added + page[spot:]

    def _put(self, text: str) -> None:
        if not self._skip:
            self._out.append(text)

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._skip += 1
        source = self.get_starttag_text() or ""
        if tag == "a" and not self._frame:
            link = local_path(self._sample.path, dict(attrs).get("href"))
            if link in self._likeness._linked:
                self._count += 1
                target = self._likeness._further(link, self._path, self._count)
                self._naming = self._likeness._title(target)
                source = _with_href(source, target)
                self._led_on = True
                self._subject, self._turns = target, {}
        self._put(source)
        if tag not in _VOID:
            self._places.append((tag, dict(attrs).get("class") or ""))
            self._frame += tag in _FRAME

    def handle_startendtag(self, tag, attrs):
        self._put(self.get_starttag_text() or "")

    def handle_endtag(self, tag):
        self._put(f"</{tag}>")
        if tag == "script" and self._skip:
            self._skip -= 1
        if tag == "a":
            self._naming = None
        while any(place[0] == tag for place in self._places):
            closed = self._places.pop()[0]
            self._frame -= closed in _FRAME
            if closed == tag:
                break

    def handle_data(self, data):
        place = self._places[-1] if self._places else ("", "")
        if not data.strip() or place[0] in ("style", "script"):
            return self._put(data)
        if place[0] == "title":
            old = self._heading
            text = html.unescape(data)
            if old and old in text:
                text = text.replace(old, self._title)
            elif self._title and self._title != old:
                text = f"{self._title} – {text.strip()}"
            return self._put(html.escape(text, quote=False))
        if self._frame:
            return self._put(data)
        if any(tag == "h1" for tag, _ in self._places):
            text, self._titled = "" if self._titled else html.escape(self._title, quote=False), True
            return self._put(text)
        self._count += 1
        if self._naming is not None and any(char.isalpha() for char in data):
            name, self._naming = self._naming, None
            return self._put(data.replace(data.strip(), html.escape(name, quote=False), 1))
        turn = self._turns.get(place, 0)
        self._turns[place] = turn + 1
        self._put(self._likeness._text(place, data, self._subject, turn))

    def handle_entityref(self, name):
        self._put(f"&{name};")

    def handle_charref(self, name):
        self._put(f"&#{name};")

    def handle_comment(self, data):
        pass        # notes for developers, and our own marks from the page he got

    def handle_decl(self, decl):
        self._put(f"<!{decl}>")


def local_path(page: str, href: str | None) -> str | None:
    """The path a link on that page leads to on this same site."""
    if not href or href.startswith(("#", "//")):
        return None
    try:
        parts = urlsplit(href)
        if parts.scheme or parts.netloc:
            return None
        return unquote(urlsplit(urljoin("http://x" + (page or "/"), href)).path) or "/"
    except ValueError:
        return None


def _with_href(tag: str, path: str) -> str:
    return re.sub(r"""(\shref\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+)""",
                  lambda found: found[1] + '"' + html.escape(path, quote=True) + '"', tag, count=1, flags=re.IGNORECASE)


def _name(text: str) -> str:
    """A link text as a title; the number of a page or an arrow is none."""
    return text if any(char.isalpha() for char in text) else ""


def _shape(path: str) -> str:
    return _NUMBER.sub("0", path)


def _last_number(path: str) -> object:
    numbers = _NUMBER.findall(path)
    return int(numbers[-1][:18]) if numbers else path


def _slug(text: str) -> str:
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60].strip("-")


def _items(document: object) -> list[dict]:
    """The records of a collection: a list of objects, on its own or inside an envelope."""
    lists = [document] if isinstance(document, list) else list(document.values()) if isinstance(document, dict) else []
    return next((found for found in lists if isinstance(found, list) and found
                 and all(isinstance(one, dict) for one in found)), [])
