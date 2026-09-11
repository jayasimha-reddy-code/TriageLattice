"""Shared constants, helpers, and SSRF validation for external integrations."""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time
from urllib.parse import urlsplit

log = logging.getLogger("sf.integrations")

#: The ceiling the prompt asks for, and the default for every call below.
DEFAULT_TIMEOUT = 2.0
#: One hour, as specified: long enough that a scanning campaign is nearly free,
#: short enough that a reputation change is visible inside a demo.
DEFAULT_TTL_SECONDS = 3600
#: The CISA catalogue changes weekly, not hourly.
KEV_TTL_SECONDS = 6 * 3600
#: How long a status-bar reading stays valid before a forced re-ping.
STATUS_TTL_SECONDS = 60
#: A *negative* result — 429, refused, timed out — is remembered for a minute.
#: Caching it for the full hour would turn one rate-limit into sixty minutes of
#: self-inflicted blindness, and retrying it per alert is how a rate-limit
#: becomes a ban.
MISS_TTL_SECONDS = 60

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

#: Signature names are not CVE identifiers.
#:
#: Suricata rules name vulnerabilities the way practitioners do — "MS17-010
#: EternalBlue", "Log4Shell", "ProxyLogon" — and the CISA catalogue indexes by
#: CVE.  Without this table the KEV integration would be correct and inert: the
#: shipped replay scenarios contain no ``CVE-`` string at all, so the badge this
#: prompt asks for could never appear.  The set is deliberately small, explicit
#: and lowercase-keyed; every match records *how* it matched so the claim is
#: auditable rather than asserted.
EXPLOIT_ALIASES: dict[str, str] = {
    "ms17-010": "CVE-2017-0144",       # EternalBlue / SMBv1
    "eternalblue": "CVE-2017-0144",
    "eternal romance": "CVE-2017-0143",
    "log4shell": "CVE-2021-44228",
    "log4j": "CVE-2021-44228",
    "proxylogon": "CVE-2021-26855",
    "proxyshell": "CVE-2021-34473",
    "bluekeep": "CVE-2019-0708",
    "citrixbleed": "CVE-2023-4966",
    "shellshock": "CVE-2014-6271",
    "zerologon": "CVE-2020-1472",
    "spring4shell": "CVE-2022-22965",
    "movesit": "CVE-2021-40539",
    "f5 big-ip icontrol": "CVE-2022-1388",
    "fortios ssl vpn": "CVE-2018-13379",
    "proxy-notshell": "CVE-2022-41040",
    "papercut": "CVE-2023-27350",
    "movere": "CVE-2023-34362",
}

_USER_AGENT = "TriageLattice/1.0 (academic micro-SOC)"


def is_private_ip(value: str) -> bool:
    """True for anything that must never be sent to a third party.

    RFC1918, loopback, link-local, CGNAT and reserved space — the prompt names
    three ranges, the correct test is the standard library's, and the enricher
    already relies on the same rule.  An unparseable value counts as private:
    we cannot know what it is, so we do not send it.
    """
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


#: Hostnames that always mean "this machine" or "this network".  A webhook
#: pointed at one of these is a request the *server* makes on the operator's
#: behalf, from inside the trust boundary, to a host the operator may not even
#: be able to reach.  See :func:`validate_webhook_url`.
BLOCKED_WEBHOOK_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)


def _host_is_internal(host: str) -> bool:
    """True when a hostname or address points inside this deployment.

    Two cases, and both matter:

    * a literal address - loopback, RFC1918, link-local (which is where
      ``169.254.169.254`` and every cloud metadata service live), CGNAT,
      multicast and reserved space;
    * a *name* that resolves to one of the above.  ``evil.example`` pointed at
      ``127.0.0.1`` passes a string check, so the name has to be resolved
      before the answer is "safe".  A name that does not resolve is treated
      as internal: the request would fail anyway, and refusing it is the
      answer that cannot be wrong.
    """
    candidate = str(host or "").strip().strip("[]").lower()
    if not candidate:
        return True
    if candidate in BLOCKED_WEBHOOK_HOSTS or candidate.endswith(".localhost"):
        return True
    if candidate.endswith(".local") or candidate.endswith(".internal"):
        # mDNS and RFC 8375 short names: the resolver will hand them to the
        # local network, never to the internet.
        return True
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        addr = None
    if addr is not None:
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        )
    try:
        infos = socket.getaddrinfo(candidate, None)
    except (OSError, UnicodeError):
        # Unresolvable: refuse.  The alternative is to allow a name whose
        # resolution could later point anywhere.
        return True
    for info in infos:
        try:
            resolved = ipaddress.ip_address(str(info[4][0]).split("%")[0])
        except (ValueError, IndexError, TypeError):
            return True
        if (
            resolved.is_private
            or resolved.is_loopback
            or resolved.is_link_local
            or resolved.is_reserved
            or resolved.is_multicast
            or resolved.is_unspecified
        ):
            return True
    return False


def validate_webhook_url(url: str) -> str:
    """Return a normalised webhook URL, or raise ``ValueError`` explaining why not.

    The webhook destination is the one URL in this deployment that an
    *operator* supplies and the *server* then dials from inside the network.
    Without a check that is a request-forgery primitive: an admin token
    (or a stolen session) could aim the server at ``169.254.169.254`` and read
    the cloud metadata, or at an internal admin console, and the deployment
    would dutifully POST the escalation payload there.

    The rules:

    * ``http`` or ``https`` only - no ``file:``, no ``gopher:``, no
      ``javascript:``;
    * a host is required, and it must not be internal - neither by literal
      address nor by resolution;
    * a port is allowed, because a self-hosted gateway is a legitimate
      destination.

    The check is on *save*, not on *send*, so a delivery attempt is never
    spent discovering that the destination was never legal.
    """
    text = str(url or "").strip()
    if not text:
        raise ValueError("webhook_url is required")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValueError(f"webhook_url is not a URL this integration can post to: {exc}") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("webhook_url must start with http:// or https://")
    host = parts.hostname or ""
    if not host:
        raise ValueError("webhook_url has no host")
    if _host_is_internal(host):
        raise ValueError(
            f"webhook_url must not point inside this network ({host} resolves to a loopback, "
            "private or link-local address). The server posts to it from inside the trust "
            "boundary, so a target on the local network turns the webhook into a request "
            "forgery primitive. Use the address of the channel's public endpoint."
        )
    return text


def _now_ms() -> float:
    return time.perf_counter() * 1000.0


__all__ = [
    "BLOCKED_WEBHOOK_HOSTS",
    "CVE_RE",
    "DEFAULT_TIMEOUT",
    "DEFAULT_TTL_SECONDS",
    "EXPLOIT_ALIASES",
    "KEV_TTL_SECONDS",
    "MISS_TTL_SECONDS",
    "STATUS_TTL_SECONDS",
    "_USER_AGENT",
    "_host_is_internal",
    "_now_ms",
    "is_private_ip",
    "log",
    "validate_webhook_url",
]
