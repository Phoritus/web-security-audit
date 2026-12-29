"""Checks JavaScript libraries against a list of known vulnerable versions."""

import re
from functools import cache
from importlib.resources import files
from itertools import zip_longest

from pydantic import BaseModel, TypeAdapter

from wsa.checks.references import SUPPLY_CHAIN, wstg
from wsa.client import url_for_report
from wsa.models import CheckInfo, Confidence, Finding, Severity, SiteSnapshot, Status, Unavailable
from wsa.page_content import embeds

LIBRARIES = CheckInfo(
    id="LIB-01",
    title="JavaScript libraries have no known vulnerabilities",
    problem="JavaScript libraries with known vulnerabilities",
    why_it_matters=(
        "Attackers look for old libraries because the problems and the attacks are public. "
        "A known problem matters only if your site uses the affected feature."
    ),
    how_to_fix="Update each listed library to a supported version, then test your pages.",
    how_to_retest="Run the scan again and compare the versions.",
    reference=(
        SUPPLY_CHAIN,
        wstg("05-Information_Gathering/08-Fingerprint_Web_Application_Framework"),
        "https://retirejs.github.io/retire.js/",
    ),
)

VERSION = r"([0-9][0-9.a-z_\-]*)"


class Vulnerability(BaseModel):
    at_or_above: str | None
    below: str
    excludes: list[str]
    severity: Severity
    ids: list[str]

    def affects(self, version: str) -> bool:
        return (
            is_older(version, self.below)
            and version not in self.excludes
            and (self.at_or_above is None or not is_older(version, self.at_or_above))
        )


class Library(BaseModel):
    name: str
    uri: list[str]
    filename: list[str]
    filecontent: list[str]
    vulnerabilities: list[Vulnerability]


class Match(BaseModel):
    """A library version that was recognised in a file or a URL."""

    name: str
    version: str
    url: str
    vulnerabilities: list[Vulnerability]

    def describe(self) -> str:
        ids = list(dict.fromkeys(i for problem in self.vulnerabilities for i in problem.ids))
        problems = f": {', '.join(ids)}" if ids else ": no known problem"
        return f"{self.name} {self.version} ({self.url}){problems}"


def check_libraries(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return LIBRARIES.finding(Status.NOT_TESTED, url=site.target, evidence=site.home.reason)

    from_content = [m for script in site.scripts for m in _find_in_content(script.body, script.url)]
    read = {script.url for script in site.scripts}
    linked = dict.fromkeys(
        url_for_report(embed.url)
        for page in site.pages
        for embed in embeds(page)
        if embed.tag == "script"
    )
    unread = [url for url in linked if url not in read]
    from_urls = [match for url in unread for match in _find_in_url(url)]

    confirmed = [match for match in from_content if match.vulnerabilities]
    if confirmed:
        return _report(site, Status.FAIL, confirmed, Confidence.MEDIUM)
    suspected = [match for match in from_urls if match.vulnerabilities]
    if suspected:
        return _report(site, Status.NEEDS_REVIEW, suspected, Confidence.LOW)

    if not read and not unread:
        return LIBRARIES.finding(
            Status.NOT_APPLICABLE, url=site.target, evidence="The pages load no script files."
        )
    if unread:
        return LIBRARIES.finding(
            Status.NOT_TESTED,
            url=site.target,
            evidence="These scripts were not read, because they are on another site or over the "
            "limit:\n" + "\n".join(unread),
        )
    if not from_content:
        return LIBRARIES.finding(
            Status.NOT_TESTED,
            url=site.target,
            evidence=f"{len(read)} scripts were read, but no known library was recognised.",
        )
    return _report(site, Status.PASS, from_content, Confidence.MEDIUM)


def _report(
    site: SiteSnapshot, status: Status, matches: list[Match], confidence: Confidence
) -> Finding:
    severities = [problem.severity for match in matches for problem in match.vulnerabilities]
    return LIBRARIES.finding(
        status,
        url=matches[0].url,
        evidence="\n".join(dict.fromkeys(match.describe() for match in matches)),
        severity=max(severities, key=list(Severity).index, default=Severity.INFO),
        confidence=confidence,
    )


def _find_in_content(content: str, url: str) -> list[Match]:
    return [
        _match(library, found[1], url)
        for library in _database()
        if (found := _first(library.filecontent, content))
    ]


def _find_in_url(url: str) -> list[Match]:
    file_name = url.rpartition("/")[2]
    return [
        _match(library, found[1], url)
        for library in _database()
        if (found := _first(library.uri, url) or _first(library.filename, file_name))
    ]


def _first(patterns: list[str], text: str) -> re.Match[str] | None:
    return next((found for p in patterns if (found := re.search(p, text))), None)


def _match(library: Library, version: str, url: str) -> Match:
    version = version.removesuffix(".min").rstrip(".-")
    problems = [problem for problem in library.vulnerabilities if problem.affects(version)]
    return Match(name=library.name, version=version, url=url, vulnerabilities=problems)


@cache
def _database() -> list[Library]:
    text = files("wsa").joinpath("data/libraries.json").read_text(encoding="utf-8")
    # The database marks where the version is. Its patterns already have the brackets.
    text = text.replace("(§§version§§)", VERSION.replace("\\", "\\\\"))
    return TypeAdapter(list[Library]).validate_json(text)


def is_older(version: str, limit: str) -> bool:
    """Compare versions part by part. A pre-release such as rc1 comes before its release."""
    pairs = zip_longest(re.split(r"[.-]", version), re.split(r"[.-]", limit), fillvalue="0")
    for ours, theirs in pairs:
        if ours == theirs:
            continue
        if ours.isdecimal() and theirs.isdecimal():
            if int(ours) != int(theirs):
                return int(ours) < int(theirs)
        elif ours.isdecimal() != theirs.isdecimal():
            return theirs.isdecimal()
        else:
            return ours < theirs
    return False
