"""Looks at a site's certificate and the TLS versions it accepts."""

import ssl
import warnings
from datetime import UTC, datetime

import httpx

from wsa.client import FetchError, ScopedClient
from wsa.models import Certificate, OldTlsAttempt, OldTlsOutcome, Unavailable

OLD_VERSIONS = {"TLS 1.0": ssl.TLSVersion.TLSv1, "TLS 1.1": ssl.TLSVersion.TLSv1_1}


def read_certificate(client: ScopedClient, url: httpx.URL) -> Certificate | Unavailable:
    host = url.raw_host.decode("ascii")
    try:
        with (
            client.connect(url) as connection,
            client.certificates.wrap_socket(connection, server_hostname=host) as tls,
        ):
            details = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as error:
        return Unavailable(reason=f"The certificate is not valid: {error.verify_message}")
    except (FetchError, OSError) as error:
        return Unavailable(reason=str(error))
    return Certificate(
        not_before=_certificate_time(details["notBefore"]),
        not_after=_certificate_time(details["notAfter"]),
    )


def try_old_versions(client: ScopedClient, url: httpx.URL) -> tuple[OldTlsAttempt, ...]:
    return tuple(_try_version(client, url, name) for name in OLD_VERSIONS)


def _try_version(client: ScopedClient, url: httpx.URL, name: str) -> OldTlsAttempt:
    try:
        context = _old_tls_context(OLD_VERSIONS[name])
        with (
            client.connect(url) as connection,
            context.wrap_socket(connection, server_hostname=url.raw_host.decode("ascii")),
        ):
            return OldTlsAttempt(version=name, outcome=OldTlsOutcome.ACCEPTED)
    except ssl.SSLError as error:
        # Only an alert proves that the server said no. Any other error may come from
        # this machine or the network, so it must not count as a pass.
        refused = "ALERT" in (error.reason or "")
        outcome = OldTlsOutcome.REFUSED if refused else OldTlsOutcome.UNKNOWN
        return OldTlsAttempt(version=name, outcome=outcome, detail=error.reason or str(error))
    except (FetchError, OSError, ValueError) as error:
        return OldTlsAttempt(version=name, outcome=OldTlsOutcome.UNKNOWN, detail=str(error))


def _old_tls_context(version: ssl.TLSVersion) -> ssl.SSLContext:
    """Allow one old version, for this probe only. No page or data is requested over it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = version
        context.maximum_version = version
    return context


def _certificate_time(value: object) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(str(value)), UTC)
