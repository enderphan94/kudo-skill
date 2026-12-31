"""The checks of an address: its open ports, and the services behind them. Several tools have to agree on a service."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from kudo import guests
from kudo.names import (
    CLEAR,
    DATABASE_PRODUCTS,
    DATABASES,
    EXPOSED,
    EXPOSED_INSIDE_UDP,
    EXPOSED_UDP,
    FORWARD_PROXY,
    FTP,
    MANAGEMENT,
    MANAGEMENT_UDP,
    ONLY_OUTSIDE,
    PROXY,
    SHARE_SERVICES,
    SHARES_UDP,
    SHELLS,
    UPGRADE,
    has_rule,
)
from kudo.results import INCONCLUSIVE, NOT_APPLICABLE, PARTIAL, Endpoint, Results
from kudo.run import SavedCommand
from kudo.run import lines_of as lines_of_file
from kudo.targets import ListError, Network, lines_of, shown
from kudo.tools.nmap import ALL_PORTS, MOST_OPEN, PRINTERS, Host, Port, Proofs, sharing_port

PORT_IN_LIST = re.compile(r"(\d{1,5})/(tcp|udp)")
STATUS_SCRIPTS = {
    "redis": "redis-info",
    "memcached": "memcached-info",
    "memcache": "memcached-info",
    "mongodb": "mongodb-info",
    "mongod": "mongodb-info",
    "cassandra": "cassandra-info",
    "couchdb": "couchdb-databases",
}
NO_LOGIN = "The settings of this scan allow no login tries."
ONLY_A_LOGIN_TELLS = {"vnc", "nuuo-vnc", "X11", "adb", "ldap", "ldaps"}  # who may use them, if their greeting does not
# How each script says that a login is needed. Any other error is no answer, and anything else was given out freely
ASKS_FOR_LOGIN = {
    "redis-info": re.compile(r"ERROR: (?:-?NOAUTH )?Authentication required"),
    "memcached-info": re.compile(r"ERROR: Authentication required"),
    "mongodb-info": re.compile(r".*\b(?:not authorized on|requires authentication|Authentication failed)\b", re.S),
    "couchdb-databases": re.compile(r".*\b(?:unauthorized|You are not a server admin)\b", re.S),
}
# A newer MongoDB does not understand the question of the script
NO_ANSWER = re.compile(r"^ERROR|Unsupported OP_QUERY|no longer supported", re.I)
SHARES = {"rsync-list-modules": "rsync", "nfs-showmount": "NFS", "iscsi-info": "iSCSI"}
NO_LIST = re.compile(
    r"\s*(?:ERROR|SMB|No NFS mounts|.*\bfailed\b)", re.I
)  # what a script says without a list of shares
NONE = re.compile(r"\s*No NFS mounts available")
# The full score: somebody who connects controls the system
CONTROL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
THROUGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"  # a way to other systems
FLOOD = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L"  # a help for an attack on others
MACHINE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
# What a SOCKS proxy says to somebody without a name, and what a time server says to a question about itself
FREE_PROXY = re.compile(r"No authentication|Connection ok", re.I)
ABOUT_ITSELF = re.compile(r"^ {0,9}(version|processor|system|stratum|refid): {0,9}(.{0,100})", re.M)
SHOWN_FILES = 10  # of a folder that everybody can read


@dataclass(frozen=True)
class Label:
    """What Nerva says about a port that Nmap could not name."""

    name: str
    source: str
    auth_required: bool | None = None
    tls: bool = False
    evidence: str = ""


class ApprovedPorts:
    """The client's list of ports that are meant to be open."""

    def __init__(self) -> None:
        self.rows: list[tuple[Network, set[tuple[int, str]]]] = []

    @classmethod
    def read(cls, text: str) -> ApprovedPorts:
        """192.0.2.10:443/tcp, or an address or range followed by its ports: 192.0.2.0/24 80/tcp,443/tcp"""
        found = cls()
        for number, line in lines_of(text):
            entry = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
            if not entry:
                continue
            one = re.fullmatch(r"\[?([0-9a-fA-F.:]+?)\]?:(\d+/\w+)", entry)
            where, _, ports = (one[1], "", one[2]) if one else entry.partition(" ")
            matches = [PORT_IN_LIST.fullmatch(part.strip()) for part in ports.split(",")]
            try:
                network = ipaddress.ip_network(where)
            except ValueError:
                network = None
            if network is None or not all(match and 0 < int(match[1]) <= ALL_PORTS for match in matches):
                raise ListError(
                    f"The list of approved ports cannot be read in line {number}: {shown(line.strip())}. "
                    "Write 192.0.2.10:443/tcp, or 192.0.2.0/24 80/tcp,443/tcp."
                )
            found.rows.append((network, {(int(match[1]), match[2]) for match in matches}))
        return found

    def allows(self, address: str, number: int, transport: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in network and (number, transport) in ports for network, ports in self.rows)


def judge(
    results: Results,
    hosts: dict[str, Host],
    approved: ApprovedPorts | None,
    tls: dict[tuple[str, int], str],
    labels: dict[tuple[str, int], Label],
    no_login: bool = False,
) -> None:
    """tls: what testssl.sh found out about a port: tls, starttls or none. no_login: nobody was allowed to try one."""
    for host in hosts.values():
        if host.folder:
            HostJudge(results, host, approved, tls, labels, NO_LOGIN if no_login else "").run()


def answers_everybody(port: Port) -> bool:
    """Whether somebody who connects to this control port can use it at once, as far as Nmap saw it."""
    about = f"{port.product} {port.extra}".lower()
    return {
        "vnc": "does not require authentication" in port.scripts.get("vnc-info", ""),
        "docker": bool(port.version) and not port.tls,  # it told its version, so it answers questions
        "docker-swarm": not port.tls,
        "jdwp": True,  # the protocol knows no login
        "adb": "auth required" not in about and bool(port.product),
        "X11": "open" in port.extra.split(),
        "fastcgi": True,  # these two run what they are told, and their protocols know no login
        "distccd": True,
    }.get(port.name, False) and port.named


def told_who_may_enter(port: Port) -> bool:
    """Whether the greeting of such a service already says if it lets everybody in, so that nobody has to try it."""
    listed = "Security types" in port.scripts.get("vnc-info", "")
    return answers_everybody(port) or listed or bool(re.search(r"access denied|auth required", port.extra))


class HostJudge:
    def __init__(
        self, results: Results, host: Host, approved: ApprovedPorts | None, tls: dict, labels: dict, untried: str
    ):
        """untried: why a question stays open that only a login can answer. Empty: a login was allowed."""
        self.results, self.host, self.approved, self.tls = results, host, approved, tls
        self.untried = untried
        self.labels = {number: label for (address, number), label in labels.items() if address == host.address}
        self.proofs = Proofs(results, host.folder)
        self.whole, self.sources = Endpoint(host.address), [self.proofs.source]
        self.open = list(host.open("tcp"))
        self.unnamed, self.question = host.unnamed(), host.open_question()
        self.outside = results.scope.viewpoint != "internal"
        # Nobody has decided yet what these names mean, so such a port could be anything
        self.strange = [port for port in self.open if self.name(port) and not has_rule(self.name(port), port.product)]

    def run(self) -> None:
        for transport, check_id in (("tcp", "NET.TCP"), ("udp", "NET.UDP")):
            self.ports(transport, check_id)
        self.names()
        checks = (self.cleartext, self.sharing, self.remote_desktop, self.shares, self.management, self.exposed)
        for check in (*checks, self.databases):
            check()

    # --- helpers

    def how_far(self, complete: bool = True) -> str:
        if self.host.status["tcp"] != "assessed":
            return INCONCLUSIVE
        return "complete" if complete and not self.question else PARTIAL

    def name(self, port: Port) -> str:
        label = self.labels.get(port.number)
        return label.name if label else port.name if port.named else ""

    def proof(self, port: Port) -> str:
        """The row of the report that shows the port, perhaps of an earlier attempt."""
        return (Proofs(self.results, port.folder) if port.folder else self.proofs).port(port)

    def called(self, names: Iterable[str]) -> list[Port]:
        return [port for port in self.open if self.name(port) in names]

    def compared(self, check_id: str, complete: bool, detail: str) -> None:
        """For a check that needs the meaning of every name."""
        if self.strange:
            names = ", ".join(f"{self.name(port)} on {port.text}" for port in self.strange)
            detail = f"{detail} kudo has no rule for {names}, so a person has to say whether it may be there."
        self.judged(check_id, self.how_far(complete and not self.strange), detail)

    def judged(self, check_id: str, how_far: str, detail: str, evidence: Iterable[str] = ()) -> None:
        sources = [*self.sources, *(label.source for label in self.labels.values())]
        unclear = how_far not in ("complete", NOT_APPLICABLE) and self.question not in detail
        text = f"{detail} {self.question}".strip() if unclear else detail
        self.results.judge(
            check_id, self.whole, dict.fromkeys(sources), how_far, text, evidence or [self.proofs.host(self.host)]
        )

    def issue(
        self,
        check_id: str,
        port: Port,
        title: str,
        observed: str,
        expected: str,
        condition: str = "",
        vector: str = "",
        proofs: Iterable[str] = (),
    ) -> None:
        """Nmap saw the port. If Nerva named the service, both tools have shown it. proofs: what shows more."""
        label = self.labels.get(port.number) if port.transport == "tcp" else None
        self.results.issue(
            check_id,
            self.whole,
            [self.proofs.source, *([label.source] if label else [])],
            title,
            observed,
            expected,
            [*proofs, *([label.evidence] if label and label.evidence else []), self.proof(port)],
            condition=condition,
            place=Endpoint(port.address, port.number, port.transport),
            vector=vector,
        )

    def describe(self, port: Port) -> str:
        label = self.labels.get(port.number) if port.transport == "tcp" else None
        name = label.name if label else f"{port.name or 'unknown'}{'' if port.named else ' (only a guess)'}"
        secure = " with TLS" if port.tls or (label and label.tls) else ""
        state = "open in an earlier attempt, silent later" if port.folder else "open"
        return ", ".join(filter(None, [state, name + secure, " ".join(filter(None, [port.product, port.version]))]))

    # --- the checks

    def ports(self, transport: str, check_id: str) -> None:
        host, status = self.host, self.host.status[transport]
        if status == "missing":
            return
        found = list(host.open(transport))
        for port in found:
            about = {
                "name": self.name(port),
                "guess": port.name,
                "product": port.product,
                "version": port.version,
                "extra": port.extra,
                "cpes": list(port.cpes),
            }
            self.results.observe(
                Endpoint(port.address, port.number, transport),
                "port",
                self.describe(port),
                self.sources,
                [self.proof(port)],
                about,
            )
        counts = host.counts[transport]
        seen = (
            f"{host.asked[transport]:,} ports asked: {counts['open']:,} open, {counts['closed']:,} closed, "
            f"{host.silent(transport):,} without an answer."
        )
        if transport == "tcp" and host.blocked:
            seen += f" {self.question}"
        proof = [self.proofs.host(host, transport)]
        if status != "assessed":
            why = {
                "no-answer": "Every port was silent. A dead host and a firewall look the same.",
                "unreachable": "The host was not reachable.",
                "timed-out": "Nmap gave up on the host.",
            }[status]
            self.results.judge(check_id, self.whole, self.sources, INCONCLUSIVE, f"{why} {seen}", proof)
        elif self.approved is None:
            names = ", ".join(port.text for port in found) or "none"
            self.results.judge(
                check_id,
                self.whole,
                self.sources,
                INCONCLUSIVE,
                f"There is no list of approved ports to compare with. Open: {names}. {seen}",
                proof,
            )
        else:
            for port in found:
                if not self.approved.allows(port.address, port.number, transport):
                    self.issue(
                        check_id,
                        port,
                        f"Port {port.text} is open and not approved",
                        self.describe(port),
                        "closed, or on the list of approved ports",
                    )
            flooded = counts["open"] > MOST_OPEN  # then found has only the well-known ones
            seen += f" {self.question}" if flooded and transport == "tcp" else ""
            unclear = host.asked["tcp"] < ALL_PORTS or host.lost or host.blocked or flooded
            complete = transport == "udp" or not unclear
            self.results.judge(check_id, self.whole, self.sources, "complete" if complete else PARTIAL, seen, proof)

    def names(self) -> None:
        if self.host.status["tcp"] == "assessed":
            known = len(self.open) - len(self.unnamed)
            detail = f"{known} of {len(self.open)} open TCP ports have a known service."
            untouched = ", ".join(port.text for port in self.unnamed if port.number in PRINTERS)
            detail += f" {untouched} was left alone, because printers print what they receive." if untouched else ""
        else:
            detail = self.question
        self.judged("SVC.NAME", self.how_far(), detail)

    def cleartext(self) -> None:
        open_points = []
        for port in self.open:
            name = self.name(port)
            if port.tls or (label := self.labels.get(port.number)) and label.tls:
                continue
            offer = self.tls.get((port.address, port.number), "")
            if name in CLEAR and not offer.endswith("tls"):
                self.issue(
                    "SVC.CLEARTEXT",
                    port,
                    f"{CLEAR[name]} sends everything as clear text",
                    self.describe(port),
                    "a service with encryption, such as SSH",
                )
            elif name in UPGRADE and offer == "none":
                self.issue(
                    "SVC.CLEARTEXT",
                    port,
                    f"{UPGRADE[name]} without encryption",
                    f"{self.describe(port)}, no TLS offered",
                    "TLS from the start or with STARTTLS",
                )
            elif name in UPGRADE and not offer:
                open_points.append(f"Whether {UPGRADE[name]} on port {port.text} offers TLS is not known.")
        self.compared(
            "SVC.CLEARTEXT",
            not open_points,
            " ".join(open_points) or "Every known service was compared with the list of services without encryption.",
        )

    def sharing(self) -> None:
        port = sharing_port(self.host)
        elsewhere = [one.text for one in self.called(["microsoft-ds", "netbios-ssn"])]
        if not port and elsewhere:
            text = f"Windows file sharing answers on {', '.join(elsewhere)}. The scripts of Nmap ask only 445 and 139."
            self.judged("SVC.SMB", INCONCLUSIVE, text)
            return
        if not port:
            self.absent("SVC.SMB", "No Windows file sharing was found.")
            return
        protocols, signing = (port.answer(script) for script in ("smb-protocols", "smb2-security-mode"))
        if "SMBv1" in protocols:
            self.issue(
                "SVC.SMB",
                port,
                "The old protocol SMB 1 is offered",
                "SMB 1 (NT LM 0.12)",
                "SMB 2 or 3 only",
                "protocol",
            )
        if re.search(r"not required|disabled", signing):
            self.issue(
                "SVC.SMB",
                port,
                "Signing of SMB messages is not required",
                " ".join(signing.split()),
                "Message signing enabled and required",
                "signing",
            )
        if protocols and signing:
            self.judged("SVC.SMB", "complete", "Protocols and signing were read.", [self.proof(port)])
        else:
            missing = "signing" if protocols else "protocols" if signing else "protocols and signing"
            self.judged(
                "SVC.SMB", PARTIAL if protocols or signing else INCONCLUSIVE, f"Nmap got no answer about {missing}."
            )

    def remote_desktop(self) -> None:
        ports = self.called(["ms-wbt-server"]) or [port for port in self.open if port.name == "ms-wbt-server"]
        if not ports:
            self.absent("SVC.RDP", "No Remote Desktop was found.")
            return
        unknown = []
        for port in ports:
            layers, _, level = port.scripts.get("rdp-enum-encryption", "").partition("RDP Encryption level")
            weak = [name for name in ("Native RDP", "SSL") if f"{name}: SUCCESS" in layers]
            if (
                "SUCCESS" in level and "Native RDP" not in weak
            ):  # the oldest servers do not know the question for layers
                weak.insert(0, "Native RDP")
            if "SUCCESS" not in layers and not weak:
                unknown.append(port.text)
            elif weak:
                kinds = " and ".join("native RDP security" if name == "Native RDP" else "TLS alone" for name in weak)
                also = "also " if "CredSSP (NLA): SUCCESS" in layers else ""
                self.issue(
                    "SVC.RDP",
                    port,
                    "Remote Desktop accepts sessions without network level authentication",
                    f"{also}accepts {kinds}, which need no network level authentication",
                    "network level authentication (CredSSP) only",
                )
        self.judged(
            "SVC.RDP",
            self.how_far() if not unknown else INCONCLUSIVE,
            f"Nmap got no answer about {', '.join(unknown)}." if unknown else "The security layers were read.",
            [self.proof(port) for port in ports],
        )

    def shares(self) -> None:
        unknown, storage = [], []
        windows = [port.text for port in self.called(["microsoft-ds", "netbios-ssn"])]
        for port in self.open:
            told = {script: port.scripts[script].strip() for script in SHARES if port.scripts.get(script, "").strip()}
            listed = {script: text for script, text in told.items() if not NO_LIST.match(text)}
            for script, text in listed.items():
                self.issue(
                    "SVC.SHARE",
                    port,
                    f"{SHARES[script]} shows its shares to everybody",
                    " ".join(text.split()),
                    "no answer without a login",
                    script,
                )
            if self.name(port) in SHARE_SERVICES and not listed and not any(map(NONE.match, told.values())):
                (storage if self.untried and self.name(port) == "iscsi" else unknown).append(port.text)
        for port in self.over_udp(SHARES_UDP):
            if SHARES_UDP[port.number] == "TFTP":
                self.issue(
                    "SVC.SHARE",
                    port,
                    "TFTP answers, and it knows no login",
                    f"{self.describe(port)}. Whoever guesses the name of a file can read it",
                    "closed, or reachable only for the devices that need it",
                )
            else:
                unknown.append(port.text)
        open_points = [f"{', '.join(unknown)} did not list its shares. It may have none, or ask for a login."] * bool(
            unknown
        )
        for kind, places in (("Windows", windows), ("iSCSI", storage)):
            if places:
                why = f"{kind} shows the shares on {', '.join(places)} only after a login attempt. {self.untried}"
                open_points.append(why.strip())
        open_points += [*self.ftp(), *filter(None, [self.silence(SHARES_UDP)])]
        self.compared(
            "SVC.SHARE", not open_points, " ".join(open_points) or "Every known service was asked for its shares."
        )

    def ftp(self) -> list[str]:
        """FTP that lets everybody in is an issue. Returns what stays open."""
        silent = []
        for port in self.called(FTP):
            command = self.proofs.commands.get(guests.name_of("ftp", port.address, port.number))
            free = guests.lets_everybody_in(command) if command else None
            if free is None:
                silent.append(port.text)
            if not free:
                continue
            files = [line for line in lines_of_file(command.stdout) if line.strip()]
            seen = f"{len(files):,} entries are visible" if files else "the list of files was empty or did not arrive"
            shown = [self.lines(command, command.stdout, files[:SHOWN_FILES])] if files else []
            words = [line for line in lines_of_file(command.stderr) if guests.LET_IN.match(line)]
            self.issue(
                "SVC.SHARE",
                port,
                "FTP lets everybody in without a password",
                f"the login as anonymous was accepted, and {seen}",
                "no login without a password, unless the files are meant for everybody",
                "anonymous",
                proofs=[self.lines(command, command.stderr, words[:3]), *shown],
            )
        why = self.untried or "The server gave no clear answer to a login as anonymous, or nobody asked it."
        return [f"Nobody knows whether FTP on {', '.join(silent)} lets everybody in. {why}"] if silent else []

    def silence(self, numbers: Iterable[int]) -> str:
        """Which of these UDP ports gave no answer. Such a service can be there all the same."""
        if self.host.status["udp"] == "missing":
            return "UDP was not scanned."
        silent = self.host.no_answer("udp", numbers)
        shown = ", ".join(f"{number}/udp" for number in silent[:3])
        more = f" and {len(silent) - 3} more UDP ports" if len(silent) > 3 else ""
        what = f"{self.how_silent(silent)} {shown}{more}, so nobody knows whether such a service is there."
        return what if silent else ""

    def how_silent(self, numbers: Iterable[int]) -> str:
        """Some scans break off before they come to a port."""
        return "No answer from" if any(self.host.state("udp", number) for number in numbers) else "Nobody asked"

    def lines(self, command: SavedCommand, file: Path, wanted: list[str]) -> str:
        """These lines of the output of a command, as evidence."""
        every = lines_of_file(file)
        number = every.index(wanted[0]) + 1 if wanted else 0
        text = "\n".join(wanted)
        return self.results.evidence(self.proofs.source, file, number, text, command=command.argv, time=command.started)

    def over_udp(self, numbers: Iterable[int]) -> list[Port]:
        return [port for port in self.host.open("udp") if port.number in numbers]

    def management(self) -> None:
        for port in self.called(SHELLS):
            self.issue(
                "SVC.MGMT",
                port,
                "A shell answers without a login",
                f"{self.name(port)}, {self.describe(port)}. This can be the trace of an attack",
                "closed. Find out who has opened it",
                "shell",
                CONTROL,
            )
        found = [(port, MANAGEMENT[self.name(port)]) for port in self.called(MANAGEMENT)]
        found += [(port, MANAGEMENT_UDP[port.number]) for port in self.over_udp(MANAGEMENT_UDP)]
        desktops = self.called(["ms-wbt-server"])
        found += [(port, "Remote Desktop") for port in desktops if self.outside]
        for port, name in found:
            free = answers_everybody(port)
            self.issue(
                "SVC.MGMT",
                port,
                f"{name} answers{' without a login' if free else ''}",
                f"{name}, {self.describe(port)}",
                "reachable only from the management network",
                vector=CONTROL if free else "",
            )
        # Devices with an old version of SNMP are silent when they are asked for version 3
        silent = self.host.no_answer("udp", MANAGEMENT_UDP)
        open_points = []
        if self.host.status["udp"] == "missing":
            open_points.append("UDP was not scanned.")
        elif silent:
            places = ", ".join(f"{MANAGEMENT_UDP[number]} ({number}/udp)" for number in silent)
            open_points.append(f"{self.how_silent(silent)} {places}, so nobody knows whether it is there.")
        untold = [port for port in self.called(ONLY_A_LOGIN_TELLS) if not told_who_may_enter(port)]
        if self.untried and untold:
            places = ", ".join(f"{self.name(port)} on {port.text}" for port in untold)
            open_points.append(f"Nobody knows whether {places} lets everybody in. {self.untried}")
        text = "SNMP, IPMI, remote desktops and other control ports were looked for. SSH has checks of its own."
        if desktops and not self.outside:
            text += f" Inside of a network, Remote Desktop on {', '.join(port.text for port in desktops)} is no issue."
        self.compared("SVC.MGMT", not open_points, " ".join(open_points) or text)

    def exposed(self) -> None:
        """Services that are a risk by themselves, such as proxies, backup programs and old services of Unix."""
        found = [(port, *EXPOSED[self.name(port)]) for port in self.called(EXPOSED)]
        found += [
            (port, "An HTTP proxy", PROXY)
            for port in self.open
            if port.name == "http-proxy" and FORWARD_PROXY.search(port.product)
        ]
        found += [(port, *EXPOSED_UDP[port.number]) for port in self.over_udp(EXPOSED_UDP)]
        normal = []
        for port, label, why in found:
            udp = port.transport == "udp"
            if not self.outside and (port.number not in EXPOSED_INSIDE_UDP if udp else self.name(port) in ONLY_OUTSIDE):
                normal.append(f"{label} on {port.text}")
                continue
            free = why == PROXY and bool(FREE_PROXY.search(port.extra))
            vector = THROUGH if free else MACHINE if why == EXPOSED["bacnet"][1] else ""
            self.issue(
                "SVC.EXPOSED",
                port,
                f"{label} answers{' without a login' if free else ''}",
                f"{self.describe(port)}. {why[0].upper()}{why[1:]}",
                "closed, or reachable only for the systems that need it",
                vector=vector,
            )
        wanted = [*EXPOSED_UDP, 53, 123] if self.outside else [*EXPOSED_INSIDE_UDP, 123]
        open_points = [*self.name_servers(), *self.time_servers(), *filter(None, [self.silence(sorted(wanted))])]
        text = "Proxies, backup programs, old services, control systems and similar risks were looked for."
        text += f" Normal inside of a network: {', '.join(normal)}." if normal else ""
        self.compared("SVC.EXPOSED", not open_points, " ".join([*open_points, text]))

    def name_servers(self) -> list[str]:
        """A name server that answers strangers helps in attacks on others. Returns what stays open."""
        servers = guests.name_servers(self.host) if self.outside else []
        if not servers:
            return []
        root = self.proofs.commands.get(guests.root_question(self.host.address))
        if root and (why := guests.why_not_from_here(root)):
            places = ", ".join(port.text for port in servers)
            return [f"Whether the name server on {places} answers strangers cannot be said from here, {why}."]
        silent = []
        for port in servers:
            command = self.proofs.commands.get(guests.name_of("dns", port.address, port.number))
            free = guests.answers_strangers(command) if command and root else None
            if free is None:
                silent.append(port.text)
            if free:
                proof = self.lines(
                    command, command.stdout, [line for line in lines_of_file(command.stdout) if line][:12]
                )
                self.issue(
                    "SVC.EXPOSED",
                    port,
                    "A name server answers everybody",
                    f"it answered a question about {guests.OTHER_DOMAIN}, so it can be used to flood others",
                    "refused, except for the own network",
                    "resolver",
                    FLOOD,
                    [proof],
                )
        text = f"The name server on {', '.join(silent)} was not asked about another domain, or gave no answer."
        return [text] if silent else []

    def time_servers(self) -> list[str]:
        """A time server that talks about itself. Returns what stays open."""
        silent = []
        for port in self.over_udp([123]):
            answer = port.scripts.get("ntp-info")
            if answer is None:
                silent.append(port.text)
            elif about := ABOUT_ITSELF.findall(answer):
                facts = ", ".join(f"{name} {text.strip()}" for name, text in about)
                self.issue(
                    "SVC.EXPOSED",
                    port,
                    "The time server tells strangers about itself",
                    f"it answers control questions (mode 6): {facts}",
                    "only the time",
                    "mode 6",
                    FLOOD if self.outside else "",
                )
        return [f"Nmap got no answer from the time server on {', '.join(silent)} about itself."] if silent else []

    def databases(self) -> None:
        unknown, closed = [], []
        caches = [port for port in self.host.open("udp") if port.number == 11211]  # a memcached that has no TCP port
        for port in [*self.open, *caches]:
            name = self.name(port) if port.transport == "tcp" else "memcached"
            product = DATABASE_PRODUCTS.search(port.product) if port.named else None
            if name not in DATABASES and not product:
                continue
            name = name if name in DATABASES else product[0].lower()  # CouchDB is only a website for Nmap
            if not (self.approved and self.approved.allows(port.address, port.number, port.transport)):
                self.issue(
                    "DB.REACHABLE",
                    port,
                    f"The database {name} can be reached",
                    self.describe(port),
                    "reachable only for the applications that need it",
                )
            script = STATUS_SCRIPTS.get(name, "")
            answer = " ".join(port.scripts.get(script, "").split())
            asks = self.labels[port.number].auth_required if port.number in self.labels else None
            if answer and script in ASKS_FOR_LOGIN and ASKS_FOR_LOGIN[script].match(answer):
                asks = True
            elif answer and not NO_ANSWER.search(answer):
                asks = False
            if asks is False:
                self.issue(
                    "DB.NOAUTH",
                    port,
                    f"The database {name} answers without a password",
                    f"{name} gave out its status: {answer[:200]}" if answer else f"{name} asks for no password",
                    "every question needs a login",
                )
            elif asks is None:
                unknown.append(f"{name} on {port.text}")
            else:
                closed.append(f"{name} on {port.text} asks for a password.")
        # memcached answers the question of Nmap. So silence means more here than for other services, but only after it
        asked, over_udp = bool(self.host.state("udp", 11211)), ""
        if self.host.status["udp"] == "missing":
            over_udp = "UDP was not scanned."
        elif self.host.no_answer("udp", [11211]):
            over_udp = f"Port 11211/udp, the one of memcached, {'gave no answer' if asked else 'was not scanned'}."
        text = "Every known service was compared with the list of databases."
        self.compared("DB.REACHABLE", asked, f"{text} {over_udp}".strip())
        detail = (
            f"Whether {', '.join(unknown)} asks for a password can only be tested with a login attempt. {self.untried}"
            if unknown
            else "Every database that was found was asked for its status."
        )
        self.compared("DB.NOAUTH", asked and not unknown, " ".join([detail.strip(), *closed, over_udp]).strip())

    def absent(self, check_id: str, detail: str) -> None:
        """There is no such service, if everything on the host is known."""
        self.judged(check_id, NOT_APPLICABLE if self.how_far() == "complete" else self.how_far(), detail)
