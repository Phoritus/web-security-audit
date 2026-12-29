"""Reads and enforces the file that says who permits a scan."""

import re
from dataclasses import replace
from datetime import date
from enum import StrEnum
from fnmatch import fnmatchcase

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from wsa.scope import Target, is_private_machine, parse_ip


class NotAuthorised(Exception):
    """The file does not permit this scan. No request may be sent."""


class PermissionType(StrEnum):
    OWN_SITE = "own_site"
    WRITTEN_PERMISSION = "written_permission"
    TRAINING = "training"
    BUG_BOUNTY = "bug_bounty"


class Publication(StrEnum):
    ALLOWED = "allowed"
    ASK_FIRST = "ask_first"
    NEVER = "never"


class Authorisation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    type: PermissionType
    program: str | None = None
    policy_url: str | None = None
    policy_read_on: date
    expires_on: date
    in_scope: tuple[str, ...] = Field(min_length=1)
    out_of_scope: tuple[str, ...] = ()
    automated_tools_allowed: bool = False
    requests_per_second: float = Field(default=1, gt=0, le=10)
    required_headers: dict[str, str] = {}
    publication: Publication = Publication.ASK_FIRST

    @field_validator("in_scope")
    @classmethod
    def _list_every_host(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        for host in hosts:
            if "*" in host:
                raise ValueError(f"list every host by name instead of {host}")
        return tuple(_host(host) for host in hosts)

    @field_validator("out_of_scope")
    @classmethod
    def _tidy_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(host.lower() if "*" in host else _host(host) for host in hosts)

    @field_validator("required_headers")
    @classmethod
    def _keep_headers_harmless(cls, headers: dict[str, str]) -> dict[str, str]:
        for name, value in headers.items():
            if not re.fullmatch(r"[A-Za-z0-9-]+", name) or re.search(r"[\r\n]", value):
                raise ValueError(f"{name!r} is not a valid header")
            if name.lower() in {"host", "origin", "content-length", "transfer-encoding"}:
                raise ValueError(f"{name} is set by the tool")
        return headers

    @model_validator(mode="after")
    def _name_the_bug_bounty_policy(self) -> "Authorisation":
        if self.type is PermissionType.BUG_BOUNTY and not (self.program and self.policy_url):
            raise ValueError("a bug bounty needs program and policy_url")
        return self


def permit(authorisation: Authorisation, target: Target, today: date) -> Target:
    """Return the target if the file permits a scan of it. Otherwise raise NotAuthorised."""
    if authorisation.policy_read_on > today:
        raise NotAuthorised("The date in policy_read_on is in the future.")
    if today > authorisation.expires_on:
        raise NotAuthorised(f"The permission expired on {authorisation.expires_on}.")
    if any(fnmatchcase(target.host, pattern) for pattern in authorisation.out_of_scope):
        raise NotAuthorised(f"{target.host} is out of scope.")
    if target.host not in authorisation.in_scope:
        raise NotAuthorised(f"{target.host} is not in scope.")
    if not authorisation.automated_tools_allowed:
        raise NotAuthorised(
            "The file does not allow automated tools. Use 'wsa checklist' and test by hand."
        )
    if authorisation.type is not PermissionType.TRAINING:
        return target
    address = parse_ip(target.host)
    if address is None or not is_private_machine(address):
        raise NotAuthorised("A training target must be a private IP address.")
    return replace(target, is_training=True)


def _host(text: str) -> str:
    url = httpx.URL(f"https://{f'[{text}]' if text.count(':') > 1 else text}/")
    if not url.host or url.port or url.path != "/" or url.userinfo or url.query:
        raise ValueError(f"{text} must be a host name, without https:// or a path")
    return url.host
