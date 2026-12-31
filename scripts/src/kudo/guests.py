"""Three questions that Nmap cannot ask clearly: does FTP let everybody in, does a name server answer strangers, and is
there a TFTP server?

Nmap has a script for each of them. The first two say nothing if the answer is no, and that looks like no answer at all.
The third one asks before it listens, so it misses the answer of a near server.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING

from kudo.lookup import OTHER_DOMAIN, ROOT_SERVER, Dig, helps_strangers, parse_dig
from kudo.names import FTP
from kudo.run import Run, SavedCommand, lines_of, text_of

if TYPE_CHECKING:
    from kudo.attempts import Attempt
    from kudo.tools.nmap import Host, Port

LIMIT = 60
MOST = 1_000_000  # bytes. A hostile server can talk without end
MOST_PORTS = 20  # of one host. More services of one kind come from a trap for scanners
LET_IN = re.compile(r"^< 230[ -]", re.M)
# Some servers are full, or want to hear first which of their sites is meant. They refuse a guest with the same code as
# those that let nobody in. Only their words differ
NOT_NOW = re.compile(
    r"^< (?:4\d\d|530[ -].{0,200}(?:too many|maximum|limit|already connected|busy|full|later|host ?name))", re.M | re.I
)
LOGIN_DENIED = 67  # exit code of curl
TFTP = 69  # its servers answer from a new port, so a port scan calls them silent
TFTP_ANSWERS = frozenset({0, 42, *range(68, 75)})  # exit codes of curl: a file came, or an error that TFTP knows


def name_of(kind: str, address: str, number: int) -> str:
    """The name of the command for one port."""
    return f"{kind}-{address.replace(':', '_')}-{number}"


def root_question(address: str) -> str:
    """The question to a root server shows whether this network lets questions through to other name servers."""
    return "v6-dns-root" if ":" in address else "dns-root"


def ftp_servers(host: Host) -> list[Port]:
    return [port for port in host.open("tcp") if port.named and port.name in FTP]


def name_servers(host: Host) -> list[Port]:
    """One port for each name server, the usual one first. It answers over TCP what it answers over UDP."""
    udp = [port for port in host.open("udp") if port.number == 53]
    tcp = [port for port in host.open("tcp") if port.name == "domain" and not (udp and port.number == 53)]
    return udp + sorted(tcp, key=lambda port: port.number != 53)


def may_have_tftp(host: Host) -> bool:
    return host.state("udp", TFTP) in ("open", "open|filtered")


def tftp_question(address: str) -> list[str]:
    """Asks for a file that does not exist. curl listens before it asks, and to every port of the server."""
    host = f"[{address}]" if ":" in address else address
    return ["curl", "-sSv", "--tftp-no-options", "--max-time", "6", f"tftp://{host}:{TFTP}/kudo-no-such-file"]


def ftp_question(port: Port) -> list[str]:
    """Without a name, curl logs in as anonymous. It reads the list of files and nothing else. --ssl: some servers want
    TLS before the login. --ftp-skip-pasv-ip: a server could name another address for the list, and curl does not go
    there."""
    host = f"[{port.address}]" if ":" in port.address else port.address
    limits = ["--connect-timeout", "10", "--max-time", "30", "--limit-rate", "100K"]
    return [
        "curl",
        "-sSvgk",
        "--ssl",
        "--ftp-skip-pasv-ip",
        *limits,
        f"{'ftps' if port.tls else 'ftp'}://{host}:{port.number}/",
    ]


def dns_question(port: Port) -> list[str]:
    argv = Dig().argv(OTHER_DOMAIN, "A", server=port.address)
    return [*argv, "-p", str(port.number), *(["+tcp"] if port.transport == "tcp" else [])]


def ask(run: Run, attempt: Attempt, hosts: Iterable[Host]) -> None:
    """From inside, a name server is meant to answer everybody, so nobody asks it there. Ports that nobody asks because
    there are too many stay open questions."""
    hosts, outside = list(hosts), run.scope.viewpoint != "internal"
    ftp = [port for host in hosts for port in ftp_servers(host)[:MOST_PORTS]] if not run.settings.no_login else []
    dns = [port for host in hosts for port in name_servers(host)[:MOST_PORTS]] if outside else []
    questions = {name_of("ftp", port.address, port.number): ftp_question(port) for port in ftp}
    questions |= {
        name_of("tftp", host.address, TFTP): tftp_question(host.address) for host in filter(may_have_tftp, hosts)
    }
    root = Dig().argv(".", "NS", server=ROOT_SERVER, recurse=False)
    questions |= {root_question(port.address): root for port in dns}
    questions |= {name_of("dns", port.address, port.number): dns_question(port) for port in dns}

    def one(name: str) -> None:
        run.command(attempt, name, questions[name], LIMIT, cwd=attempt.restricted, most=MOST)

    run.parallel(one, questions, workers=8)


def is_answer(command: SavedCommand) -> bool:
    """For these questions, an exit code that is not 0 is a result too."""
    return command.outcome == "finished"


def is_tftp(command: SavedCommand) -> bool:
    return is_answer(command) and command.exit_code in TFTP_ANSWERS


def said_over_tftp(command: SavedCommand) -> tuple[int, str]:
    """The line of curl that shows the answer, and its number. The reason that curl gives in its last line is wrong."""
    for start in ("* TFTP error", "* Connected for receive", "curl: ("):
        for number, line in enumerate(lines_of(command.stderr), start=1):
            if line.startswith(start):
                return number, line
    return 0, ""


def lets_everybody_in(command: SavedCommand) -> bool | None:
    """None: no clear answer. If curl has sent a name, only what comes after it counts, because a line of the greeting
    can begin with the same number. If the greeting itself lets everybody in, curl sends none and goes on with PWD."""
    log = text_of(command.stderr)
    _, name, said = log.partition("\n> USER ")
    if LET_IN.search(said if name else log) and (name or "\n> PWD" in log):
        return True
    return False if command.exit_code == LOGIN_DENIED and name and not NOT_NOW.search(said) else None


def answers_strangers(command: SavedCommand) -> bool | None:
    """None: no answer."""
    return helps_strangers(parse_dig(OTHER_DOMAIN, "A", text_of(command.stdout)))


def why_not_from_here(root: SavedCommand | None) -> str:
    """Why nobody can say from here whether a name server answers strangers. Empty: the real root server has answered,
    so questions leave this network as they are."""
    answer = parse_dig(".", "NS", text_of(root.stdout)) if root else None
    if answer is None or answer.status == "NO-ANSWER":
        return "because the root server that kudo asks for comparison gave no answer"
    return "" if "aa" in answer.flags else "because this network answers DNS questions itself"
