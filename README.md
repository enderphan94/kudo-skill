# kudo-scan

A skill for AI agents. You name the targets, and get a report: with severity, details, impact, remediation and a POC for every finding, and with the attack paths between them.

```text
/kudo-scan -t 192.0.2.10, portal.example.org
/kudo-scan -f targets.txt
```

Or in words: *Scan the hosts in targets.txt and write the report.*

**Scan only systems whose owner has authorised it in writing.** The permission has to cover attempts to use known holes, because some checks of Nuclei open a page past its login, or read a file through a hole. [limits.md](references/limits.md) names them. kudo tries no lists of passwords and no denial of service. It shows the complete list of targets first, and starts only with a code for exactly this list. The AI has to ask you before it uses the code. In Claude Code, a guard asks you as well.

## What happens

<img src="assets/kudo-scan-flow.png" width="640" alt="Flow map in eight steps. You name the targets and confirm the list. Nine scanners run in Docker: Nmap, Nerva and Naabu for ports and services, BBOT and Nuclei for websites and known holes, testssl.sh and ssh-audit for encryption, BadDNS and DNSRecon for DNS and mail. AI agents read the logs, find attack paths and try to disprove every issue. kudo writes the draft report, and you approve every finding.">

1. **You confirm the list.** kudo looks up the names and shows every address, everything that is left out, and everything that is in doubt.
2. **Nine scanners run in Docker,** in fixed versions and with fixed options: Nmap, BBOT, testssl.sh, ssh-audit, Nuclei, BadDNS, DNSRecon, Naabu and Nerva. Every result and every log line is saved. What was not checked is listed too.
3. **AI agents review the results.** They read the logs for what the scanners missed, combine the issues into attack paths, and try to disprove every issue. kudo checks each answer against its rules: no finding without evidence, no guess from a version number.
4. **You get a draft** as a Markdown file. You approve every finding, and make the final report yourself.

## Install

You need Docker on Linux or macOS, and about 5 GB of disk space.

**Claude Code** (version 2.1.295 or later). Then start a new session, and type `/kudo-scan`:

```bash
git clone https://github.com/enderphan94/kudo-skill.git ~/.claude/skills/kudo-scan
```

**Codex, OpenCode, Gemini CLI, Cursor, GitHub Copilot and others.** Most of them read this folder. Then start the program again:

```bash
git clone https://github.com/enderphan94/kudo-skill.git ~/.agents/skills/kudo-scan
```

The folder has to be called `kudo-scan`. The first start builds the Docker image, which takes some minutes.

| Where | Scan | Review |
|---|---|---|
| Claude Code | Yes | Separate agents that can open only the files of their task |
| Other programs with a shell and Docker | Yes | Separate agents if the program has them. Nothing limits their files, and the report says so |
| Claude in the browser | No, it has no Docker | Yes, of results that you upload. See [other-agents.md](references/other-agents.md) |

To update the skill, run `git pull` in its folder. To remove it, delete the folder, and in Docker the image `kudo` and the volume `kudo-cache`.

**Scans with version 0.2.6 or older.** Their list of checks had some that change something on a server with exactly their hole, see [limits.md](references/limits.md). If Nuclei found a hole in such a scan, tell the owner of that server.

**Results of version 0.2.7 or older.** They can call something clean that nobody had looked at: known weaknesses of TLS, remote control programs such as TeamViewer, services over UDP, FTP without a password, and other websites on the same address. This command applies the new rules to the saved files, and contacts nobody. Only a new scan asks FTP servers, name servers and time servers.

```bash
~/.claude/skills/kudo-scan/scripts/kudo judge JOB/RUN
```

**Results of version 0.2.5 or older.** Scan again in these two cases, because the port scan can be incomplete, and `--resume` does not repair it:

- You had stopped the scan, even if you have already continued it. Services, versions and their issues can be missing.
- This command lists the scan. Some of its hosts had lost probes and were asked again slowly. If such a host shut the scanner out at that moment, checks can say "assessed without issue" although some ports never answered.

```bash
grep -l tcp-recheck engagements/*/results/*/file-b-logs.jsonl
```

## Your report

Everything is in `engagements/JOB/`, in the folder in which you work. Git ignores the job, so `git clean -x` would delete it. The report is `assessments/AS-01/report.md` in it.

1. Read `report.md`, and `change-log.md` beside it. It shows what the agents rejected, lowered or could not settle.
2. Open `findings.csv` in a spreadsheet. Write `yes`, `no` or `drop` for every finding, and `yes` or `no` for every rejected report. You can change a severity with another CVSS vector and a reason. Save it as CSV again.
3. Let the AI build the draft again, and read it.
4. Make the final report yourself, in your own terminal. The AI gives you the complete command, which ends with `--final`. kudo refuses it while a decision is missing, or if something has changed since the draft.

## Who sees what

- **The AI service** gets the results and logs, if you allow it. A client has to allow it too. kudo masks passwords, keys and tokens that it recognises, but some secrets and personal data can remain. The AI always sees the list of targets. If you allow no more than that, kudo only scans.
- **The owners of `example.com` and one root server of the DNS** can see a question if a target is a name server. kudo asks it about that domain, to learn whether it answers strangers.
- **`rdap.org` and the registries** see the domains of your targets, and domains in their DNS records, because kudo checks the registrations. BadDNS can ask WHOIS servers too.
- **`publicsuffix.org`** is asked for a public list, without your data.
- **Other accounts on your machine** can see the targets while a scan runs.

## What was tested

- **The scan:** on Ubuntu, in a closed test network with 154 known issues, 20 of which the scans had reported first. All were found, nothing else was reported, and nothing reached the excluded host. Also on macOS, with small test systems.
- **The review:** in Claude Code and in Codex, on an invented scan with 12 known issues. All decisions were right, and a hidden instruction in the logs was reported and not followed.
- **Not tested yet:** Gemini CLI, Cursor, GitHub Copilot, Claude in the browser, Windows, and the review of a large real scan. OpenCode finds the skill, but nobody has scanned with it yet.

## What it cannot do

kudo does not look for unknown holes in web applications, tries no lists of passwords, and does not look for hosts that you have not named. [limits.md](references/limits.md) has the complete list. [commands.md](references/commands.md) explains all options.

## Licence

MIT, see [LICENSE](LICENSE). The scanners are not part of this repository. Your machine downloads them while it builds the image, and each one has its own licence, see [NOTICE](NOTICE).
