"""Other names on the same address: the ones in a certificate, and the ones to which a website sends its visitors.

One address can have many websites, and a browser names the one that it wants. kudo tests only the names on the list. So
it says which other ones it has come across. It neither looks them up nor contacts them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from functools import cache
from pathlib import Path

from kudo.facts import MOST_MENTIONS, Facts
from kudo.logparts import PRIVATE
from kudo.results import INCONCLUSIVE, NOT_APPLICABLE, PARTIAL, Endpoint, Results
from kudo.targets import EntryError, Scope, Sites, check_name
from kudo.tools.nmap import Host, Proofs

KIND = "other name"  # of the observation
SHOWN = 10  # names in the text of a check. The list has all
MOST_TEXT = 200_000  # characters of one certificate, as Nmap shows it


def usable(word: str, outside: bool) -> str:
    """The name in its usual form, or nothing if it is none. From outside, nobody can reach a name such as pc1.local."""
    name = word.removeprefix("*.")
    try:
        name = check_name(name).value
    except EntryError:
        return ""
    if outside and name.rpartition(".")[2] in PRIVATE:
        return ""
    return f"*.{name}" if word.startswith("*.") else name


class Listed:
    """The names that need no hint, because they are on the list, or because the client has excluded them."""

    def __init__(self, scope: Scope):
        self.names = {row.value for row in scope.rows if row.is_name and row.rule == "include"}
        self.excluded = [row.value for row in scope.rows if row.rule == "exclude" and row.value]
        self.outside = scope.viewpoint != "internal"

    def leaves_out(self, name: str) -> bool:
        return any(name == one or name.endswith(f".{one}") for one in self.excluded)


def judge(results: Results, facts: Facts) -> None:
    listed, sites = Listed(results.scope), Sites(results.scope)
    proofs = cache(lambda folder: Proofs(results, folder))  # it reads the whole report of an attempt
    for address, host in facts.hosts.items():
        if host.status["tcp"] == "missing":
            continue
        from_nmap(facts, host, proofs)
        others, left_out, mentions = set(), set(), facts.mentions.get(address, {}).values()
        for mention in mentions:
            name = usable(mention.name, listed.outside)
            if not name or name in listed.names:
                continue
            if listed.leaves_out(name):
                left_out.add(name)
                continue
            others.add(name)
            about = {"name": name, "seen in": mention.where}
            results.observe(Endpoint(address), KIND, name, mention.sources, mention.evidence, about)
        web = sorted(facts.endpoints.get(address, {}).get("web", []), key=lambda one: one.order)
        found = {source for mention in mentions for source in mention.sources}
        sources, question = [f"nmap/{host.folder.name}", *sorted(found)], host.open_question()
        if not web:
            state = INCONCLUSIVE if question else NOT_APPLICABLE
            results.judge("INF.SITES", Endpoint(address), sources, state, f"No website was found. {question}".strip())
            continue
        points = []
        if others:
            points.append(
                f"Not on the list, so not tested: {some(others)}. Add these names if they belong to the client."
            )
        if sites.of(address) == [""]:
            points.append("No name on the list leads here, so only the website was tested that answers without a name.")
        if not facts.has_room(address):
            points.append(f"It shows more names than the {MOST_MENTIONS:,} that kudo lists.")
        if unread := [one for one in web if has_tls(facts, host, one) and one not in facts.certificates]:
            points.append(f"Nobody has read the names in the certificate of {some(map(str, unread))}.")
        if unseen := [one for one in web if one not in facts.visited]:
            why = "BBOT did not see it, or its name has several addresses."
            points.append(f"It is not certain where {some(map(str, unseen))} sends its visitors: {why}")
        text = "Every name in the certificates and redirects is on the target list."
        text += f" The client has excluded {len(left_out)} more." if left_out else ""
        detail = " ".join([*points, question]).strip() or text
        results.judge("INF.SITES", Endpoint(address), sources, PARTIAL if points or question else "complete", detail)


def some(words: Iterable[str]) -> str:
    every = sorted(words)
    return ", ".join(every[:SHOWN]) + (f" and {len(every) - SHOWN} more" if len(every) > SHOWN else "")


def has_tls(facts: Facts, host: Host, website: Endpoint) -> bool:
    port = host.ports.get(("tcp", website.port))
    label = facts.labels.get((host.address, website.port))
    seen = facts.tls.get((host.address, website.port)) == "tls"
    return seen or bool(port and port.tls) or bool(label and label.tls)


def from_nmap(facts: Facts, host: Host, proofs: Callable[[Path], Proofs]) -> None:
    """The certificate that Nmap got without naming a website. testssl.sh gives only one name of it."""
    for port in host.open("tcp"):
        subject = port.scripts.get("ssl-cert", "").partition("Issuer:")[0][:MOST_TEXT]
        names = re.findall(r"commonName=([^/\s]{1,253})", subject) + re.findall(r"DNS:([^\s,]{1,253})", subject)
        if not names:
            continue
        facts.certificates.add(Endpoint(host.address, port.number))
        if facts.has_room(host.address):
            found = proofs(port.folder or host.folder)
            sources, evidence = [found.source], [found.port(port)]
            for name in dict.fromkeys(names):
                facts.mentioned(host.address, name, f"certificate on {port.text}", sources, evidence)
