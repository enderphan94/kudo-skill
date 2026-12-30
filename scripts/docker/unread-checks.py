#!/usr/bin/env python3
"""Stops the build if a Nuclei check does more than fetch a plain file, and nobody has read what it sends.

  unread-checks LIST READ LOGINS          LIST: the files of the checks, one per line. READ: a line "ID FINGERPRINT" for
                                          each check that somebody has read and found harmless. LOGINS: the files of the
                                          checks that a scan without logins leaves out
  unread-checks LIST READ LOGINS --show   prints the lines for READ of all checks that need a reader, and what they send

The tags of a check and the kind of its request say little. Until December 2026, the list held a check with the tags
"wordpress, vuln" and one ordinary GET request, and that request wipes the database of a website. The words in an
address say little too: a page called setup or status.php can act as soon as somebody opens it. So only the start page
and plain files need no reader. Everything else needs somebody who has read it. The fingerprint covers what the check
sends, so after an update of the checks a changed one has to be read again.

Some functions of Nuclei begin a session, and their names do not say it. ConnectSSHInfoMode asks for a login of the kind
"none". So checks with any function that is not known to only greet a service have to be in LOGINS too.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote

# What every browser sends too. A name of the target in it is ordinary, everything else is not
QUIET = {
    *("host", "user-agent", "accept", "accept-encoding", "accept-language", "connection", "content-type", "referer"),
    *("origin", "cache-control", "upgrade-insecure-requests", "pragma", "x-requested-with"),
}
NAMES = ("BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "randstr")
TARGET = re.compile(r"\{\{(" + "|".join(NAMES) + r")\}\}")
# What their values look like: programs with their versions, media types and other words, and an address on the target
_ITEM = r"[\w*.+/-]+(?:=[\w.-]+)?(?:; ?[\w-]+=[\w.*+-]+)*"
_PROGRAM = r"(?:[\w.+/-]+|\([\w .,:;+/-]*\))"
VALUES = {
    "user-agent": re.compile(rf"{_PROGRAM}(?: {_PROGRAM})*"),
    "referer": re.compile(r"\{\{(?:BaseURL|RootURL)\}\}(?:/[\w./-]*)?"),
    "origin": re.compile(r"\{\{(?:BaseURL|RootURL)\}\}"),
}
VALUE = re.compile(rf"{_ITEM}(?:, ?{_ITEM})*")
# Keys that only say how an answer is judged, or how a page is fetched
KNOWN = {
    *("method", "path", "raw", "headers", "payloads", "matchers", "matchers-condition", "extractors", "id", "name"),
    *("stop-at-first-match", "host-redirects", "max-redirects", "max-size", "threads", "disable-cookie"),
    *("cookie-reuse", "disable-path-automerge", "pre-condition", "global-matchers", "iterate-all", "read-all"),
}
PASSIVE = {"id", "info", "http", "requests", "ssl", "dns", "variables", "flow"}  # else: a script or raw data
JUDGES = ("matchers", "matchers-condition")  # they look at an answer, and send nothing
START = re.compile(r"/?(?:(?:index|login)\.(?:php|html)|login|admin/?|x)?")  # what visitors open. x: a random name
FILE = re.compile(  # what a web server only hands out
    r"\.(txt|js|mjs|css|log|xml|json|ya?ml|env|bak|sql|zip|gz|tgz|tar|rar|7z|conf|cfg|cnf|ini|db|sqlite3?|png|svg|gif|"
    r"jpe?g|ico|md|lock|properties|map|key|pem|crt|p12|pfx|old|swp|html?|toml|dist|save|orig|example|sample|csv|xlsx?|"
    r"docx?|pdf|wsdl|wadl|xsd|rb|py|gradle|dat|bin|backup|inc|DS_Store|woff2?)",
    re.I,
)
ROUTE = re.compile(r"\.(html?|json|xml|csv)", re.I)  # a program can have such a name too, and then a word tells it
ACTS = re.compile(
    r"(?:^|[^a-z])(?:"
    r"add|create|save|insert|store|write|put|post|delete|del|remove|rm|drop|destroy|erase|wipe|reset|restore|clear|clean|"
    r"flush|purge|invalidate|truncate|update|modify|edit|change|set|enable|disable|activate|deactivate|start|stop|restart|"
    r"reboot|shutdown|halt|kill|run|exec|execute|cmd|command|commands|shell|eval|ping|send|mail|import|upload|uninstall|"
    r"upgrade|migrate|migration|register|logoff|logout|autologin|auto|switch|impersonate|su|sudo|connect|disconnect|debug|"
    r"todo|do|act|action|func|function|call|apply|submit|approve|confirm|verify|validate|publish|sync|refresh|generate|gen|"
    r"backup|dump|heapdump|cron|job|jobs|task|tasks|trigger|token|sso|saml|oauth|jwt|expression|script|sql|query|factory|"
    r"toggle|unlock|reload|rebuild|provision|deploy|rollback|invoke|install|installer|setup|wizard|init|repair|export|"
    r"launch|test|check|clone|copy|move"
    r")(?:[^a-z]|$)",
    re.I,
)
SIGNS = re.compile(r"[;|`$'\"<>()*\r\n]")
ORDER = re.compile(r"(?:(?:http|ssl|dns) ?\(\d*\)|&&|\|\||[\s();])*")  # one request after the other, and no program
# The functions of Nuclei that open a connection, send what the check itself holds, or read a greeting. Their source was
# read for version 3.11.1. Every other function could begin a session. In JavaScript itself, functions begin with a
# small letter. "](" calls a function whose name is not there to be read
GREETS = {
    *("Open", "Close", "Send", "SendHex", "Write", "WriteString", "Recv", "RecvHex", "RecvString", "RecvFull"),
    *("RecvFullHex", "RecvFullString", "SetTimeout", "Hex", "Buffer", "NewBuffer", "Client", "Config"),
    *("MySQLClient", "MSSQLClient", "FingerprintMySQL", "GetServerInfo", "CollectMetadata"),
    *("IsMssql", "IsOracle", "IsRDP", "IsRsync"),
}
CALL = re.compile(r"(?:\.\s*([A-Z]\w*)|(\]))\s*\(")


class Unreadable(Exception):  # noqa: N818 - it says what is wrong with a file
    pass


def words(text: str) -> str:
    """deleteAll becomes two words, and %64elete one that can be read, also if it was hidden twice."""
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", unquote(unquote(text)))


def on_target(address: str) -> str:
    return re.sub(r"^\{\{(BaseURL|RootURL)\}\}", "", address)


def requests(part: dict) -> Iterator[tuple[str, str, list[tuple[str, str]], str]]:
    """Every request of one part: method, address without the host, headers, body."""
    fixed = [(str(name), str(value)) for name, value in (part.get("headers") or {}).items()]
    for path in part.get("path") or []:
        yield str(part.get("method") or "none"), on_target(str(path)), fixed, str(part.get("body") or "")
    for raw in part.get("raw") or []:
        lines = str(raw).splitlines()
        while lines and (not lines[0].strip() or lines[0].startswith("@")):  # a note for Nuclei, such as @timeout
            del lines[0]
        first = lines[0].split() if lines else ["none"]
        if len(first) > 2 and first[-1].upper().startswith("HTTP/"):
            del first[-1]
        end = next((at for at, line in enumerate(lines) if at and not line.strip()), len(lines))
        pairs = (line.partition(":") for line in lines[1:end])  # a list, because a header can stand there twice
        headers = [(name.strip(), value.strip()) for name, _, value in pairs]
        yield first[0], on_target(" ".join(first[1:])), headers, "\n".join(lines[end:]).strip()


def with_words(address: str, lists: dict[str, object]) -> Iterator[str]:
    """The address with every word of its lists. The words of another file are not here, so the name of a list stays."""
    here = {"{{" + str(name) + "}}": words for name, words in lists.items() if isinstance(words, list)}
    used = [mark for mark in here if mark in address]
    if not used:
        yield address
    for mark in used:
        plain = address
        for other in used:
            plain = plain if other == mark else plain.replace(other, "x")
        yield from (plain.replace(mark, str(word)) for word in here[mark])


def about_address(address: str) -> Iterator[str]:
    path, _, question = TARGET.sub("x", address).partition("?")
    if question:
        yield "a question in the address"
    if "{{" in path:
        yield "a variable in the address"
    end = re.search(r"\.\w+$", path)
    if not START.fullmatch(path) and not (end and FILE.fullmatch(end[0])):
        yield "a page or a program"
    elif end and ROUTE.fullmatch(end[0]) and (word := ACTS.search(words(path))):
        yield f"the word {re.sub(r'[^A-Za-z]', '', word[0])} in the address"
    if SIGNS.search(unquote(path)):
        yield "unusual signs in the address"
    if re.search(r"[a-z]{2,}:/|.//+[\w-]+\.[a-z]", unquote(path), re.I):  # the server could fetch it
        yield "another address inside of the address"


def about_header(name: str, value: str) -> Iterator[str]:
    kind = name.lower()
    if kind not in QUIET:
        yield f"the header {name[:40]}"
    elif kind == "host":
        if TARGET.sub("", value):
            yield "another host"
    elif ".." in value or not VALUES.get(kind, VALUE).fullmatch(value):
        yield f"unusual content in the header {name[:40]}"


def reasons(check: dict) -> list[str]:
    """Why somebody has to read this check. Empty: it only fetches the start page and plain files."""
    found = {f"a script, raw data or a setting ({key})" for key in check.keys() - PASSIVE}
    if not ORDER.fullmatch(str(check.get("flow") or "")):
        found.add("an unusual order of the requests")
    if (check.get("variables") or {}).keys() & set(NAMES):
        found.add("a variable that replaces the target")
    for part in [*(check.get("http") or []), *(check.get("requests") or [])]:
        lists = part.get("payloads") or {}
        if lists.keys() & set(NAMES):
            found.add("a variable that replaces the target")
        odd = {key for key in part.keys() - KNOWN if not (key == "redirects" and part[key] is False)}
        found |= {f"an unusual kind of request ({key})" for key in odd}
        for raw in part.get("raw") or []:
            notes = (line.partition(":")[0] for line in str(raw).splitlines() if line.startswith("@"))
            found |= {f"a note for Nuclei ({note[:40]})" for note in notes if note != "@timeout"}
        for method, address, headers, body in requests(part):
            if method.upper() not in ("GET", "HEAD"):
                found.add(f"the method {method[:20]}")
            if body:
                found.add("a body")
            for whole in with_words(address, lists):
                if whole and not whole.startswith(("/", "?")):  # it could name another port, or another host
                    found.add("an address that goes on without a slash")
                else:
                    found.update(about_address(whole))
            for name, value in headers:
                found.update(about_header(name, value))
        for words_of_list in lists.values():
            for word in words_of_list if isinstance(words_of_list, list) else []:
                found.update(about_address(str(word)))
    return sorted(found)


def texts(part: object) -> Iterator[str]:
    """Every text in a part of a check, wherever it stands."""
    if isinstance(part, str):
        yield part
    elif isinstance(part, dict | list):
        for one in part.values() if isinstance(part, dict) else part:
            yield from texts(one)


def begins_a_session(check: dict) -> bool:
    called = (call for text in texts(check.get("javascript") or []) for call in CALL.finditer(text))
    return any(call[1] not in GREETS for call in called)


def sent(check: dict) -> str:
    """Everything that a check sends, and the order in which it does that. In one line."""
    parts = {key: value for key, value in check.items() if key not in ("id", "info")}
    for key in ("http", "requests", "tcp", "network", "javascript"):
        if isinstance(parts.get(key), list):
            parts[key] = [{k: v for k, v in part.items() if k not in JUDGES} for part in parts[key]]
    return json.dumps(parts, sort_keys=True, default=str)


def fingerprint(check: dict) -> str:
    return hashlib.sha256(sent(check).encode()).hexdigest()[:16]


def load(file: Path) -> dict:
    import yaml  # only the build needs it, and only there it exists

    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # the same rules, but written in C and ten times faster
        check = yaml.load(file.read_text(encoding="utf-8"), Loader=loader)  # noqa: S506 - this loader is a safe one
        if not isinstance(check, dict) or not re.fullmatch(r"[\w.-]+", str(check["id"])):
            raise ValueError("it is no check")
        return check | {"id": str(check["id"])}
    except Exception as error:  # each kind of damage has its own error, and any of them must stop the build
        raise Unreadable(f"{file}: {type(error).__name__} {str(error)[:200]}") from None


def load_read(file: Path) -> dict[str, str]:
    known: dict[str, str] = {}
    for line in file.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        entry = re.fullmatch(r"([\w.-]+) ([0-9a-f]{16})", line)
        if not entry or entry[1] in known:
            raise Unreadable(f"{file}: this line is wrong or stands there twice: {line[:80]}")
        known[entry[1]] = entry[2]
    return known


def main(words: list[str]) -> int:
    listed, read, logins = map(Path, words[:3])
    checks: dict[str, dict] = {}
    entered = tuple(f"/{line}" for line in logins.read_text(encoding="utf-8").splitlines() if line.strip())
    wrong = []
    for file in filter(None, map(str.strip, listed.read_text(encoding="utf-8").splitlines())):
        check = load(Path(file))
        if check["id"] in checks:  # one of them would hide behind the other
            raise Unreadable(f"{file}: two checks have the name {check['id']}")
        checks[check["id"]] = check
        if begins_a_session(check) and not file.endswith(entered or ("\n",)):
            wrong.append(f"{check['id']}: it begins a session, so it belongs into the list of the login checks")
    if not checks:
        raise Unreadable(f"{listed}: there is no check in it")
    needed = {name: (check, why) for name, check in checks.items() if (why := reasons(check))}
    if words[3:] == ["--show"]:
        for name, (check, why) in sorted(needed.items()):
            print(f"{name} {fingerprint(check)} | {', '.join(why)} | {sent(check)}")
        return 0
    known = load_read(read)
    for name, (check, why) in sorted(needed.items()):
        if name not in known:
            wrong.append(f"{name}: nobody has read what it sends ({', '.join(why)})")
        elif known[name] != fingerprint(check):
            wrong.append(f"{name}: it sends something else than what was read")
    gone = sorted(known.keys() - needed)
    wrong += [f"{name}: it needs no reader any more, or it is not in the list" for name in gone]
    for line in wrong[:50]:
        print(line, file=sys.stderr)
    if wrong:
        print(f"{len(wrong)} checks have to be looked at before the scanner can be built", file=sys.stderr)
        return 1
    others = "the others only fetch the start page or plain files"
    print(f"somebody has read {len(needed):,} of {len(checks):,} checks, and {others}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Unreadable, OSError, UnicodeDecodeError) as error:
        sys.exit(str(error))
