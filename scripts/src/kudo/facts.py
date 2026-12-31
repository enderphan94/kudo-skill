"""What the saved files of all tools say."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from kudo.names import is_website
from kudo.results import Endpoint, Results
from kudo.services import Label
from kudo.tools import nmap

MOST_MENTIONS = 2_000  # of one address. A hostile server can put any number of names into its certificate


@dataclass(frozen=True)
class Mention:
    """A name that somebody has shown at an address."""

    name: str
    where: str  # such as: certificate on 443/tcp
    sources: tuple[str, ...]
    evidence: tuple[str, ...]


@dataclass
class Facts:
    """What the saved files say. Every judgement is made from here, never from a tool that is still running."""

    results: Results
    hosts: dict[str, nmap.Host] = field(default_factory=dict)
    labels: dict[tuple[str, int], Label] = field(default_factory=dict)  # names of services that Nmap does not know
    tls: dict[tuple[str, int], str] = field(default_factory=dict)  # from testssl.sh
    endpoints: dict[str, dict[str, list[Endpoint]]] = field(default_factory=dict)  # address: kind: its ports
    mentions: dict[str, dict[tuple[str, str], Mention]] = field(default_factory=dict)  # address: names that it shows
    certificates: set[Endpoint] = field(default_factory=set)  # websites whose certificate was read
    visited: set[Endpoint] = field(default_factory=set)  # websites whose start page was read, with its redirect

    def named(self, address: str, port: int, label: Label) -> None:
        """Another tool could tell what answers on a port that Nmap could not name. The first tool counts."""
        host = self.hosts.get(address)
        known = host.ports.get(("tcp", port)) if host else None
        if known and not known.named and (address, port) not in self.labels:
            self.labels[address, port] = label
            # Some databases and control programs speak HTTP too. So this alone does not say what answers there
            (host.websites if is_website(label.name) else host.elsewhere).add(port)

    def mentioned(self, address: str, name: str, where: str, sources: Iterable[str], evidence: Iterable[str]) -> None:
        """Many websites can show the same certificate. Then the first one counts."""
        known = self.mentions.setdefault(address, {})
        if (name, where) not in known and len(known) < MOST_MENTIONS:
            known[name, where] = Mention(name, where, tuple(sources), tuple(evidence))

    def has_room(self, address: str) -> bool:
        return len(self.mentions.get(address, ())) < MOST_MENTIONS

    def found(self, kind: str, endpoint: Endpoint) -> None:
        """A port that needs its own checks: tls, ssh, web or service."""
        kinds = self.endpoints.setdefault(endpoint.address, {})
        if endpoint not in kinds.setdefault(kind, []):
            kinds[kind].append(endpoint)
