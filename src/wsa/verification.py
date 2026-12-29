"""Proves that a person controls a website. An active scan of a real site needs this proof."""

from collections.abc import Callable
from datetime import datetime, timedelta
from hashlib import sha256
from secrets import token_hex

import dns.exception
import dns.resolver
from pydantic import AwareDatetime

from wsa.authorisation import Authorisation, NotAuthorised, PermissionType
from wsa.client import FetchError, ScopedClient
from wsa.models import Frozen
from wsa.scope import Target, parse_ip

WELL_KNOWN_PATH = "/.well-known/wsa-verification.txt"
VALID_FOR = timedelta(days=7)

LookUp = Callable[[str], list[str]]


class Proof(Frozen):
    """A secret that stays on this computer, and the token that the site must show.

    The token is public once it is on the site. It is a hash of the secret, so another
    person cannot copy it and claim the site.
    """

    host: str
    created_at: AwareDatetime
    secret: str

    @classmethod
    def create(cls, host: str, now: datetime) -> "Proof":
        return cls(host=host, created_at=now, secret=token_hex(16))

    @property
    def token(self) -> str:
        text = f"{self.host}|{self.created_at.isoformat()}|{self.secret}"
        return f"wsa-verification={sha256(text.encode()).hexdigest()}"

    def is_valid_for(self, host: str, now: datetime) -> bool:
        return self.host == host and timedelta(0) <= now - self.created_at <= VALID_FOR


def dns_name(host: str) -> str:
    return f"_wsa-verification.{host}"


def read_txt_records(name: str) -> list[str]:
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=10)
    except dns.exception.DNSException:
        return []
    return [b"".join(record.strings).decode("utf-8", errors="replace") for record in answer]


def find_token(client: ScopedClient, target: Target, proof: Proof, look_up: LookUp) -> str | None:
    """Return the place that shows the token, or None."""
    if parse_ip(target.host) is None and proof.token in look_up(dns_name(target.host)):
        return "DNS"
    url = target.url.copy_with(raw_path=WELL_KNOWN_PATH.encode(), fragment=None)
    try:
        page = client.get(url).page
    except FetchError:
        return None
    return WELL_KNOWN_PATH if page.status_code == 200 and page.body.strip() == proof.token else None


def needs_token(target: Target, authorisation: Authorisation | None) -> bool:
    """Tell whether an active scan needs a token. Raise NotAuthorised if it is never allowed."""
    if target.is_local:
        return False
    if authorisation is None:
        raise NotAuthorised("Every site except localhost needs an authorisation file.")
    if authorisation.type is PermissionType.BUG_BOUNTY:
        raise NotAuthorised("A bug bounty target never gets an active scan from this tool.")
    return not target.is_training


def require_control(
    client: ScopedClient,
    target: Target,
    authorisation: Authorisation | None,
    proof: Proof | None,
    now: datetime,
    look_up: LookUp | None = None,
) -> None:
    """Raise NotAuthorised unless an active scan is allowed at this moment.

    The site is asked for the token every time, so a changed local file proves nothing.
    """
    if not needs_token(target, authorisation):
        return
    if proof is None or not proof.is_valid_for(target.host, now):
        raise NotAuthorised(
            f"There is no valid proof that you control {target.host}. Run 'wsa verify' first."
        )
    if find_token(client, target, proof, look_up or read_txt_records) is None:
        raise NotAuthorised(f"The token was not found on {target.host}.")
