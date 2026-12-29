"""Reads links and embedded files from HTML."""

from dataclasses import dataclass
from functools import lru_cache

import httpx
from bs4 import BeautifulSoup, Tag

from wsa.models import Page

EMBEDDED = (
    ("script", "src"),
    ("iframe", "src"),
    ("link", "href"),
    ("object", "data"),
    ("form", "action"),
    ("img", "src"),
    ("audio", "src"),
    ("video", "src"),
    ("source", "src"),
)
LOADING_LINK_TYPES = {"stylesheet", "icon", "preload", "modulepreload", "manifest"}


@dataclass(frozen=True)
class Embed:
    """A file that a page loads, or an address that a form submits to."""

    tag: str
    url: httpx.URL
    has_integrity: bool


@lru_cache(maxsize=256)
def parse(page: Page) -> BeautifulSoup:
    return BeautifulSoup(page.body, "html.parser")


def links(page: Page) -> list[httpx.URL]:
    return [url for tag in parse(page).find_all("a") if (url := _resolve(page, tag, "href"))]


def embeds(page: Page) -> list[Embed]:
    found = []
    for name, attribute in EMBEDDED:
        for tag in parse(page).find_all(name):
            if name == "link" and not LOADING_LINK_TYPES & set(tag.get_attribute_list("rel")):
                continue
            url = _resolve(page, tag, attribute)
            if url:
                found.append(Embed(tag=name, url=url, has_integrity=bool(tag.get("integrity"))))
    return found


def meta_content(page: Page, attribute: str, value: str) -> list[str]:
    """Return the content of each matching <meta> tag."""
    return [
        str(tag.get("content", ""))
        for tag in parse(page).find_all("meta")
        if str(tag.get(attribute, "")).lower() == value
    ]


def _resolve(page: Page, tag: Tag, attribute: str) -> httpx.URL | None:
    value = tag.get(attribute)
    if not isinstance(value, str) or not value.strip():
        return None
    base = parse(page).find("base", href=True)
    try:
        start = httpx.URL(page.url)
        if isinstance(base, Tag):
            start = start.join(str(base["href"]))
        url = start.join(value.strip())
    except (httpx.InvalidURL, ValueError):
        return None
    return url if url.scheme in {"http", "https"} and url.host else None
