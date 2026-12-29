"""Collects what the checks need, with as few requests as possible."""

from collections import deque
from dataclasses import dataclass
from secrets import token_hex

import httpx

from wsa import page_content
from wsa.client import FetchError, ScopedClient, url_for_report
from wsa.models import Certificate, OldTlsAttempt, Page, SiteSnapshot, Unavailable
from wsa.scope import DEFAULT_PORTS, Target
from wsa.tls import read_certificate, try_old_versions

MAX_SCRIPTS = 10
UNKNOWN_ORIGIN = "https://wsa-cors-check.example"


@dataclass
class Collected:
    site: SiteSnapshot
    blocked_redirects: tuple[str, ...]


class Collector:
    def __init__(self, client: ScopedClient, target: Target, max_pages: int) -> None:
        self._client = client
        self._target = target
        self._max_pages = max_pages
        self._pages: list[Page] = []
        self._responses: list[Page] = []
        self._scripts: list[Page] = []
        self._blocked: list[str] = []

    def collect(self) -> Collected:
        target = self._target.url
        root = target.copy_with(raw_path=b"/", fragment=None)
        home = self._visit(target)
        first = self._responses[0] if self._responses else home

        certificate: Certificate | Unavailable | None = None
        if target.scheme == "https":
            certificate = read_certificate(self._client, target)

        missing_page: Page | Unavailable
        cross_origin: Page | Unavailable
        if isinstance(home, Page):
            self._crawl(home)
            missing_page = self._try(root.copy_with(path=f"/wsa-missing-{token_hex(8)}"))
            cross_origin = self._try(target, headers={"Origin": UNKNOWN_ORIGIN})
        else:
            missing_page = cross_origin = home

        plain_http: Page | Unavailable | None = None
        https: Page | Unavailable | None = None
        if self._target.port in DEFAULT_PORTS.values():
            if target.scheme == "https":
                plain_http, https = self._try(_with_scheme(root, "http"), follow=False), first
            else:
                plain_http, https = first, self._try(_with_scheme(root, "https"), follow=False)

        old_tls: tuple[OldTlsAttempt, ...] = ()
        if target.scheme == "https":
            old_tls = try_old_versions(self._client, target)

        site = SiteSnapshot(
            target=url_for_report(target),
            home=home,
            pages=tuple(self._pages),
            responses=tuple(self._responses),
            scripts=tuple(self._scripts),
            missing_page=missing_page,
            cross_origin=cross_origin,
            plain_http=plain_http,
            https=https,
            certificate=certificate,
            old_tls=old_tls,
        )
        return Collected(site=site, blocked_redirects=tuple(dict.fromkeys(self._blocked)))

    def _crawl(self, home: Page) -> None:
        """Visit linked pages breadth first, then read the scripts they load."""
        self._pages.append(home)
        seen = {_path(self._target.url), _path(httpx.URL(home.url))}
        queue = deque(self._new_urls(page_content.links(home), seen))
        requests = 1
        while queue and requests < self._max_pages and not self._client.stopped:
            page = self._visit(queue.popleft())
            requests += 1
            if isinstance(page, Page) and page.is_html:
                self._pages.append(page)
                queue.extend(self._new_urls(page_content.links(page), seen))

        script_urls = [
            embed.url
            for page in self._pages
            for embed in page_content.embeds(page)
            if embed.tag == "script"
        ]
        # A page may also link to a script, so reuse the file if the crawl already has it.
        received = {_path(httpx.URL(page.url)): page for page in self._responses}
        for url in self._new_urls(script_urls, set())[:MAX_SCRIPTS]:
            script = received.get(_path(url)) or self._visit(url)
            if isinstance(script, Page) and script.status_code == 200:
                self._scripts.append(script)

    def _new_urls(self, urls: list[httpx.URL], seen: set[str]) -> list[httpx.URL]:
        """Keep one URL per path, so a page with many query strings is visited once."""
        fresh = []
        for url in urls:
            if _path(url) not in seen and self._client.allows(url):
                seen.add(_path(url))
                fresh.append(url.copy_with(fragment=None))
        return fresh

    def _visit(self, url: httpx.URL) -> Page | Unavailable:
        try:
            reply = self._client.get(url)
        except FetchError as error:
            return Unavailable(reason=str(error), refused=error.refused)
        self._responses += [*reply.hops, reply.page]
        if reply.blocked_redirect is not None:
            self._blocked.append(reply.blocked_redirect)
        return reply.page

    def _try(
        self, url: httpx.URL, *, follow: bool = True, headers: dict[str, str] | None = None
    ) -> Page | Unavailable:
        """Send a single special request whose reply only one check needs."""
        try:
            return self._client.get(url, follow=follow, headers=headers).page
        except FetchError as error:
            return Unavailable(reason=str(error), refused=error.refused)


def _with_scheme(url: httpx.URL, scheme: str) -> httpx.URL:
    return url.copy_with(scheme=scheme, port=None)


def _path(url: httpx.URL) -> str:
    return url.path or "/"
