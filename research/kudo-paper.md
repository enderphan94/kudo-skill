# Silence Is Not a Pass: Evidence-Bound Infrastructure Scanning with Nine Tools and a Rule-Checked AI Review

**Ender Phan**

[github.com/enderphan94/kudo-skill](https://github.com/enderphan94/kudo-skill)

December 2026, also [as a PDF](kudo-paper.pdf)

## Abstract

Many infrastructure assessments use scanners, and a scan without findings is easily read as good news. But a scanner can be silent for two reasons: there is nothing to report, or it could not look. We study how nine open source tools behave in the second case, and we build *kudo*, a pipeline that keeps the two cases apart from the first packet to the approved report. We ran every tool in laboratories of our own, read its source code where its behaviour was unclear, and turned what we saw into rules that a program checks. **(i)** Each of the nine tools has at least one situation in which its exit code, its closing message or its report looks like success although a target or a check was not tested. **(ii)** Tools also do more than asked. Some try to log in, follow redirects out of the scope, or query excluded servers. Three times we tried to stop unwanted behaviour by forbidding it, and three times our list was incomplete. One of these lists still was when we finished this paper. **(iii)** In a laboratory with 119 expected issues, 20 of which the scans had reported first, the finished pipeline reports all of them and nothing else, yet it claims a complete answer for only 51% of the 738 checks that apply. **(iv)** In eight reviews of one synthetic scan with 12 issues, language model agents made all 96 decisions as planted and reported a planted instruction every time. Ten rules that a program checks limit them, and a person has to approve the report. **(v)** Passing tests proved little about our own code: 27% of 1,505 rules that we broke on purpose went unnoticed at first. The laboratory and the synthetic scan were also our development sets, so these numbers show consistency and not performance on unknown networks. kudo is open source.

## 1. Introduction

A scanner connects to a system, asks questions and writes down what it learns. If the report is empty, its reader concludes that the system is in order. This conclusion can be wrong, because an empty report has two very different causes. The scanner looked and found nothing, or it could not look. A firewall started to drop packets after the first seconds. The DNS server did not answer. The name of the target was mistyped. In all of these cases, some of the tools that we studied end with exit code 0.

The difference matters because scan results travel. They are merged in a database, sorted by an analyst and summarised for a client, who decides on this basis what to repair and what to leave alone. At each of these steps, the reason for a silence can get lost. In the end, a host that was never reached and a host without a fault look the same.

Language models are now joining this chain. They run scanners, sort out false alarms and write reports [[14](#ref-14), [28](#ref-28), [29](#ref-29), [39](#ref-39)]. They can make the problem worse in two ways. A fluent text hides a gap better than a table does. And a model reads what the scanned systems have sent, so a hostile server can talk to it [[20](#ref-20), [30](#ref-30), [34](#ref-34)]. This leads to our central question:

> *When may a scan say that nothing is wrong?*

We answer it in three steps. First, we study nine open source tools that cover ports, services, websites, encryption, SSH, DNS and mail. We run them against systems that are dead, silent, blocking, slow or strange, and compare what they say with what we know ([Section 4](#4-how-scanners-fail-silently)). We also record what they do beyond their task ([Section 5](#5-what-scanners-do-beyond-their-task)). Second, we turn the observations into kudo, a pipeline in which every expected check has a state from the start, and in which silence is never a pass ([Section 6](#6-the-kudo-pipeline)). A review by language model agents follows, and a program checks their answers against the recorded evidence ([Section 7](#7-review-by-language-model-agents)). [Figure 1](#figure-1) shows the whole process. Third, we evaluate kudo in a closed laboratory and on a synthetic scan with known answers, attack it ourselves, and measure how much our own tests are worth ([Section 8](#8-evaluation)).

![From the list of targets to the approved report. Nine scanners run in a container and write raw output. A program judges the saved output into results with a state for every check. Agents review the results in four steps, a program checks their answers against ten rules, and a person approves the report.](figures/pipeline.svg)

<a id="figure-1"></a>
**Figure 1. From the list of targets to the approved report.** Boxes with a solid border are programs, grey boxes are files, dashed boxes are language model agents, and dark boxes are decisions of a person. Everything that a scanned system has sent stays data. It is stored, masked and quoted. It can decide which of the planned steps are needed, but it cannot add a target or a command.

The tool study shows that each of the nine tools can fail silently, and that one silence can stand for three or more different causes. Eight of the nine tools also have side effects that a user may not expect, and our lists of forbidden behaviour did not contain all of them. The evaluation shows the price of honesty: even in a laboratory that we built ourselves, half of the checks that apply end without a complete answer, and the pipeline has to say so. The review agents made no wrong decision in our small test, and what we trust is less the agents than the rules around them. The most sobering result concerns ourselves. Our test suites had passed completely, and still more than a quarter of the faults that we then planted in the code went unnoticed.

This paper contributes:

- a study of nine scanners, and of a tenth one that we rejected, with 66 labelled observations of silent failures and side effects ([Sections 4](#4-how-scanners-fail-silently) and [5](#5-what-scanners-do-beyond-their-task), [Appendix C](#appendix-c-the-observations-of-the-tool-study)),
- a definition of coverage with six states in which silence cannot become a pass, and a pipeline that implements it ([Sections 3](#3-preliminaries) and [6](#6-the-kudo-pipeline)),
- a protocol for the review by language model agents, with ten rules that a program checks and an approval that is bound to the exact text ([Section 7](#7-review-by-language-model-agents)),
- an evaluation that includes attacks on the pipeline and a measurement of its own tests ([Section 8](#8-evaluation)).

An AI coding agent did most of the practical work under the direction of the author ([Section 12](#12-availability-and-use-of-ai)). In this paper, "we" stands for both.

## 2. Related Work

**Network scanning.** ZMap made scans of the whole IPv4 Internet fast and proposed rules for good behaviour [[17](#ref-17)]. Later work showed how much the result depends on the observer. Single origins miss on average 1.6 to 8.4% of the HTTP hosts and 8.3 to 18.2% of the SSH hosts [[37](#ref-37)]. A missing answer can come from the probe, the protocol, a filter, or a host that is not always there [[6](#ref-6)]. Only 3% of HTTP services run on port 80, and only 6% of TLS services on port 443 [[25](#ref-25)]. Finding the others at an acceptable cost is a research topic of its own [[26](#ref-26)]. These studies measure populations and can estimate their losses. In an assessment, every single host counts, and its owner has to learn that this one host was not seen.

**Accuracy of vulnerability scanners.** Holm et al. compared seven scanners on a network with 28 hosts and found that automated scanning does not identify all vulnerabilities accurately [[22](#ref-22)]. Studies of black-box web scanners report whole classes of flaws that the scanners cannot detect [[16](#ref-16)] or that many of them miss [[7](#ref-7)]. These papers ask which faults a scanner misses. We ask an earlier question: does the scanner say that it did not look?

**Pipelines and platforms.** Before we wrote kudo, we compared twelve open source projects, among them [secator](https://github.com/freelabz/secator), [secureCodeBox](https://github.com/secureCodeBox/secureCodeBox) and the three that follow. None of them ran the tools that we needed without guessing passwords and also showed for each target what had not been checked. We adopted ideas from three: one status for every target and check from [Artemis](https://github.com/CERT-Polska/Artemis), ending a tool together with its child processes from [vuln-scanner](https://github.com/ZappaBoy/vuln-scanner), and resuming from saved steps from [reconFTW](https://github.com/six2dez/reconftw). A state for what was not checked is not a new idea either. [XCCDF](https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/xccdf), a NIST format for configuration checks, has the results `notchecked`, `unknown`, `error` and `notapplicable`. We apply such states to network scanners, which often do not notice that they got no answer.

**From alarms to decisions.** Practitioners confirm that security tools raise many false alarms, and that validating them is tedious manual work [[2](#ref-2)]. Ratings are not stable either. When 59 users of CVSS rated the same vulnerabilities a second time, 68% of them gave different severity ratings [[38](#ref-38)]. A version number is weak evidence, because vendors repair a vulnerability without changing it [[35](#ref-35)].

**Language models in security testing.** Agents guide penetration tests [[14](#ref-14), [21](#ref-21)] and exploit known and unknown vulnerabilities [[18](#ref-18), [40](#ref-40)]. In a comparison with professionals in a network of about 8,000 hosts, the best agent reached a valid submission rate of 82%, and the authors note that agents have higher rates of false positives than people [[28](#ref-28)]. Closer to our work are agents that filter false alarms of static analysis [[39](#ref-39)], and Refute-or-Promote, in which agents try to refute candidate defects with different views on the context [[1](#ref-1)]. We share the idea that a reviewer should try to disprove a claim without knowing the opinion of others. Our claims come from network scans, though, and every answer has to pass a program that compares it with the recorded evidence. The need for a check from outside is well known. Models correct their own reasoning poorly without external feedback [[23](#ref-23)], and make fewer false statements if they answer verification questions independently of their first draft [[15](#ref-15)].

**Prompt injection.** Text that a model reads can carry instructions [[11](#ref-11), [20](#ref-20)]. A malicious web server can take over an agent for penetration tests in this way [[30](#ref-30)], and defenders have proposed to use the same trick on purpose [[34](#ref-34)]. In one study, attackers who adapt to a defence bypassed all twelve defences that were tested [[32](#ref-32)]. Designs that limit what a deceived model can do are more promising [[9](#ref-9), [12](#ref-12)]. We follow this line, and we expect that our agents can be deceived.

**Testing the tests.** Changing a program on purpose to see whether its tests notice is called mutation testing. It goes back to DeMillo et al. [[13](#ref-13), [27](#ref-27)]. Arp et al. describe pitfalls that make evaluations of learning-based security systems look better than they are [[4](#ref-4)]. [Section 10](#10-limitations-and-threats-to-validity) applies such criticism to our own work.

## 3. Preliminaries

### 3.1 Terms

A *target* is an entry of the list that the owner of the systems has approved: an address, a range or a name. An *endpoint* is a place where something can be tested: an address, a name, or a port of an address that is perhaps reached through a name. A *check* is a question with written rules for its answers, such as "Are only approved TLS versions offered?". kudo has 48 checks in eleven groups ([Appendix A](#appendix-a-the-48-checks)). Each check is asked at every endpoint to which it can apply, and when we count checks, we count pairs of check and endpoint. A *judgement* is what one tool says about one pair.

An *issue* is a problem that a tool reports, and a *lead* is a possible issue that an agent finds in the logs. One or more issues with the same cause become a *finding* when the review confirms them. Only findings that a person has approved enter the final report. A *job* is one approved list with all its scans and reviews.

### 3.2 Six states and one number

For a check $`c`$ and an endpoint $`e`$ to which it can apply, every tool with something to say gives a judgement $`j`$ with a depth $`d(j)`$. The depths are ordered: *complete* before *partial* before *inconclusive* before *not applicable*. Let $`J`$ be the set of these judgements, $`d^{*}`$ the best depth in $`J`$, and $`I`$ the set of issues reported for the pair. The state of the pair is

```math
S(c,e)=\begin{cases}\text{assessed with issue} & \text{if } d^{*}=\text{complete},\; I\neq\emptyset\\ \text{assessed without issue} & \text{if } d^{*}=\text{complete},\; I=\emptyset\\ \text{partial} & \text{if } d^{*}\neq\text{complete},\; I\neq\emptyset\\ \text{missing} & \text{if } J=\emptyset,\; I=\emptyset\\ d^{*} & \text{otherwise.}\end{cases} \qquad (1)
```

The rules of [Section 6.4](#64-judging) can lower the depth of a judgement before (1) is applied. If Nmap lists other ciphers than testssl.sh, for example, the judgement of testssl.sh is only *partial*. If $`J`$ is empty, $`d^{*}`$ counts as not complete.

Three restrictions make the second line of (1) hard to reach. Only the tool that is named first for a check can call it complete. A check that can never cover everything, such as the search for known vulnerabilities, has the upper limit *partial*. And all pairs that are expected exist from the beginning with $`J=\emptyset`$. If a tool does not run, its checks stay *missing* and do not disappear.

The coverage is the share of complete answers among the checks that apply. With $`n_s`$ for the number of pairs in the state $`s`$ and $`n`$ for the number of all pairs, it is

```math
C=\frac{n_{\text{assessed with issue}}+n_{\text{assessed without issue}}}{n-n_{\text{not applicable}}} \qquad (2)
```

kudo calculates it for each group of checks, and we add up these counts. The program never prints 100% while any check is open.

### 3.3 Threat model and goals

We assume four sources of trouble. The *scanned systems* may be hostile. They can send any bytes, exploit a flaw in a scanner, and address the person or the model that reads the results. *Devices in between* can drop or delay packets, answer for other systems, and change their behaviour during the scan. The *tools* can crash, hang, stop early and misreport. The *agents* can err, invent, and follow instructions that they find in the evidence.

We trust the operator, the machine and the container runtime. We also trust the program that starts kudo, which can be an AI assistant with a shell, and the provider of the language model, which receives the results. Two attacks stay open. A system that lies consistently can get a clean result. And a scanner that was taken over can use the network of its container, and it can read the folder of its job. Other accounts on the same machine are a known gap ([Section 10](#10-limitations-and-threats-to-validity)).

The pipeline has five goals:

- **G1** No check is called clean unless the question was asked and answered.
- **G2** No host outside the approved scope is scanned, and no excluded host is contacted. For names, kudo also asks DNS servers and domain registries.
- **G3** Every reported issue can be traced to a line of recorded output.
- **G4** A scanner that was taken over cannot approve a finding or change an earlier review, and neither can an agent.
- **G5** Nothing enters the final report without the decision of a person.

### 3.4 Tools and method of the tool study

[Table 1](#table-1) lists the tools. We chose them because their source code is open, and because together they cover ports, services and known vulnerabilities, which the guide of NIST names among the techniques to analyse targets [[36](#ref-36)], and in addition DNS, mail, encryption and SSH. An offline lookup with [Grype](https://github.com/anchore/grype) adds known vulnerabilities for detected versions.

<a id="table-1"></a>
**Table 1. The tools.** Versions of December 2026. The last column names what each tool met in the tool study, before it ran in the common laboratory of Section 8.

| Tool | Version | Task in kudo | What it met |
|:--|:--|:--|:--|
| [Nmap](https://nmap.org) | 7.993 | Ports, services, a second list of ciphers | Service hosts, and hosts that are firewalled, silent, closed or limit their replies. Later 17 hosts with 26 open ports |
| [Nerva](https://github.com/praetorian-inc/nerva) | 1.94.8, restricted | Databases and queues that Nmap cannot name | 14 ports that Nmap could not name, out of 26 open ports on 17 hosts |
| [BBOT](https://github.com/blacklanternsecurity/bbot) | 3.1.1 | Websites and their content | 13 hosts and names, one of them excluded |
| [testssl.sh](https://github.com/testssl/testssl.sh) | 3.2.5 | TLS versions, ciphers, certificates | 22 endpoints from a port scan and seven added by hand, later 23 endpoints |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | 3.11.1 | Exposed files and panels, known vulnerabilities | 8 websites and 3 database services |
| [ssh-audit](https://github.com/jtesta/ssh-audit) | 4.0.0 | SSH algorithms and keys | 19 endpoints, among them servers that block and one that never stops talking |
| [BadDNS](https://github.com/blacklanternsecurity/baddns) | 2.5.0 | DNS, mail, registration, takeover | 24 names in an isolated DNS with its own root |
| [DNSRecon](https://github.com/darkoperator/dnsrecon) | 1.7.0 | Records and settings of zones | 12 names in 8 domains |
| [Naabu](https://github.com/projectdiscovery/naabu) | 2.8.0 | Second opinion about disputed ports | 9 service hosts, an unused address, an excluded host |
| [fingerprintx](https://github.com/praetorian-inc/fingerprintx) | 1.1.4, 1.1.19 | None, rejected | 14 services, and silent, closed, blocked and printer ports |

For each tool, we set up services with known properties in an isolated network, ran the tool with its documented options, and compared exit code, closing message and report with what we knew. For some tools, we also tested one of our own real servers. Where the behaviour was unclear, we read the source. Every observation has a label: **RUN** if we saw it in a run, **SRC** if we read it in the source, and **DOC** if it rests on documentation only. This paper builds on RUN and SRC, with one exception ([Section 5.3](#53-telling-others)). The tool study took place on 26 and 27 December 2026.

## 4. How Scanners Fail Silently

We start with the question of what a tool says when it could not do its work. [Figure 2](#figure-2) gives the overview, and [Table 2](#table-2) shows one example for each tool.

![A grid of ten tools and eight kinds of behaviour. Every tool has at least one observation of the kind looks like success although something was not tested.](figures/observations.svg)

<a id="figure-2"></a>
**Figure 2. What we observed, by tool and kind.** A filled circle means that we saw at least one of the observations in a run, a ring that we only read them in the source. The number counts the observations. An empty field means that we did not see this behaviour, not that it cannot happen. Appendix C lists all 66 observations.

<a id="table-2"></a>
**Table 2. Signs of success that mean nothing.** One situation for each of the nine tools, all seen in runs. Some tools also print a warning on the screen. We list a case if the exit code and the saved report alone do not show the problem.

| Tool | Situation | What the tool says | What is true |
|:--|:--|:--|:--|
| Nmap | Hosts are dead, names do not resolve, or a device blocks the scan halfway | `success`, exit code 0 | These targets were not assessed, or only in part |
| Nerva | Port refused, port blocked, or service unknown | Nothing, exit code 0 | Three causes that only the verbose log tells apart |
| BBOT | A module cannot start, or the scan is interrupted | Exit code 0 | A part of the scan is missing |
| testssl.sh | The server breaks off a handshake | The other ciphers are "not offered", and the listed ones are rated good | It lists 5 ciphers. The server is set up for 30, and at least one of the others works |
| Nuclei | The server answers 70% of the requests with status 503 | "Scan completed" | Most requests were refused |
| ssh-audit | A firewall cuts the connection before the key is read | Policy "passed", exit code 0 | The key has 2048 bits, and the policy asks for 3072 |
| BadDNS | The DNS server fails | "No SPF record", confidence CONFIRMED | Nobody knows whether there is one |
| DNSRecon | The server is dead, the name is mistyped, or the resolver cannot be reached | A report without records, exit code 0, the same in all three cases | Nobody answered, or the name does not exist |
| Naabu | The first address of a range is excluded | Exit code 0 | The whole range was dropped |

### 4.1 The closing message is not a result

**Exit codes say little.** Seven of the nine tools ended with exit code 0 although a part of their work was not done ([Table 2](#table-2), [Appendix C](#appendix-c-the-observations-of-the-tool-study)). As its manual says, the exit code of testssl.sh counts errors and unclear results. It was 7 or 8 for complete scans of mail and database ports, and 0 for a server with critical findings. An exit code says how a program ended. It does not say what the program learned.

**Messages say little, too.** Nuclei reported "Scan completed" for a site whose firewall dropped the scanner halfway, and for one that switched to status 403. Nmap marks its report as a success even if hosts were dead or names did not resolve. ssh-audit, asked to compare a server with a policy, answered `"passed": true` for a key that it had never read.

**A failure can be reported as a fact.** The most harmful variant is not silence but a wrong statement. BadDNS reads a failure of the DNS server as an absent record and then reports "No SPF record" with the confidence CONFIRMED. A client would be told to repair what may be in order.

### 4.2 One silence, several causes

**Different causes look the same.** For DNSRecon, a dead server, a mistyped name and an unreachable resolver give the same empty report. Nerva, without its verbose option, shows no difference between a refused port, a blocked port and an unknown service. Without the same option, Nmap leaves hosts that did not answer out of its report, so they look like hosts that nobody scanned. A reader who sees only the report cannot know which of these cases applies.

**Targets vanish or multiply.** Lists are misread without a message. Naabu drops a complete range if its first address is excluded. BBOT takes `192.0.2.300` for a host name. Like Nmap, it reads `192.0.2.10/24` as the whole network of 256 addresses, although somebody who writes this may mean one host. If the file with the exclusions is missing, BBOT can scan without exclusions.

### 4.3 Speed and defence change the answer

**Rate limits look like firewalls.** At 1,000 packets per second, Nmap reported 8,046 TCP ports of a real router as filtered. A slower second scan of exactly these ports left 3. Only a warning in the log had given a hint. With UDP, Nmap's default timing showed more than half of the closed ports as `open|filtered` on 3 of 8 identical hosts. A fixed delay between the probes corrected all of them and took no longer.

**Defences look like health.** Servers with OpenSSH 9.8 or later block a source that connects often without logging in. A default installation refused the fifth audit in a row. In 100 audits with random connection resets, ssh-audit reported the size of a Diffie-Hellman group 44 times, and 14 of these values were wrong, for example 4096 bits for a server that accepts 1024. The unstable connection made the server look stronger.

### 4.4 The version changes the answer

The same unchanged SSH server had six failed algorithms in ssh-audit 3.9.0 and two in 4.0.0, because the ratings had changed. The package `dnsrecon` in the Python package index comes from a fork of the project. It is from 2021 and lacks years of corrections. A result without the version of the tool cannot be compared with a later one.

### 4.5 Imports can remove the rest

Results often go from the scanner into a platform that stores findings. We read how two platforms import them. The Nmap reader of DefectDojo keeps open ports only, and its testssl.sh reader leaves out every row that is rated OK.[^dojo] The Nmap reader of Faraday replaces the states `filtered` and `open|filtered` with `closed`.[^faraday] A port that nobody could test then becomes a port that is closed. After such an import, only the original report still shows the difference between "tested" and "not tested".

[^dojo]: [DefectDojo](https://github.com/DefectDojo/django-DefectDojo), commit 83ed119, files `dojo/tools/nmap/parser.py` and `dojo/tools/testssl/parser.py`.

[^faraday]: [Faraday plugins](https://github.com/infobyte/faraday_plugins), commit 10172ad, file `faraday_plugins/plugins/repo/nmap/plugin.py`.

### 4.6 What follows for judging

These observations lead to four rules for a pipeline. First, neither an exit code nor a closing message is ever sufficient. Second, a negative result needs positive evidence: the question was sent, the target answered, and it still answered at the end. Third, the list of targets has to come from the pipeline and not from the report of a tool, so that a missing row is noticed. Fourth, if a tool can stop early without saying so, a second tool has to agree before a result is complete.

> **Finding 1.** Each of the nine tools has at least one situation in which its exit code, its closing message or its report looks like success although a target or a check was not tested.
>
> **Finding 2.** One silence can stand for three or more different causes, and the report alone often cannot tell them apart. Platforms that import the report can remove the rest of the difference.
>
> **Finding 3.** Speed, defences and versions change results, and the report does not say so. In one case, 8,046 filtered ports became 3 after a slower scan.

## 5. What Scanners Do Beyond Their Task

The second part of the tool study asks what a tool sends or changes that its user did not ask for ([Table 3](#table-3)). This matters for the approval: an owner who allows a port scan has not allowed attempts to log in.

<a id="table-3"></a>
**Table 3. Side effects.** What tools do that a user may not expect, with default settings unless noted.

| Tool | Side effect | Label |
|:--|:--|:--|
| fingerprintx | Tries the login `admin` with the password `admin` at every SSH server. No option turns this off | RUN, SRC |
| Nerva, as released | The same SSH login. On every unidentified port also logins for ClickHouse, SMPP and LDAP, the registration of a phone and the setup of a call. 194 requests to one website, among them setup pages | RUN, SRC |
| Nuclei | About 330 of more than 14,600 templates follow a redirect to any host. Public DNS servers are asked for every name | RUN |
| Nuclei, write methods forbidden | At least 20 of the remaining templates create accounts, set a password, write files, switch SSH off, change a database, or send a token that they found to an outside service | SRC |
| BBOT | One module asked an excluded name server for a complete zone | RUN |
| BadDNS | Requests the website of every host that a DNS record names, and follows redirects to any host | RUN |
| testssl.sh, option `-6` | Also tests the IPv6 address of a name if only its IPv4 address was given | RUN |
| Nmap | A normal UDP scan of port 161 sends the SNMP community `public`. A TLS script sent 517 bytes to a printer port | RUN |
| DNSRecon | Collects the names of all clients in one log in the home folder | RUN |

### 5.1 Logging in and changing things

**Fingerprinting includes logins.** To find out which service answers, fingerprintx sends the user name `admin` and the password `admin` to every SSH server. The log of the server shows a failed login. The project is archived. Nerva, a maintained fork of it, does the same and adds more protocols ([Table 3](#table-3)). Both present themselves as tools for service discovery, so few of their users will expect attempts to log in.

**Forbidding write methods is not enough.** Nuclei runs templates from the community. Our first profile for a harmless scan excluded all templates that send POST, PUT, PATCH or DELETE. It still selected templates that create an administrator with a GET request, set a new password, write a file or send a command that disables SSH. Twelve send a token that they found on the target to an outside service.

### 5.2 Leaving the scope

**Targets lead to other targets.** A website redirects, a DNS record names a mail server, an alias belongs to a partner. Tools follow such hints. We put an excluded host into our laboratory, with a website that redirects to it and a DNS record that names it. An unchanged BadDNS contacted the excluded host through both traps. Of the 6,414 Nuclei templates that we use, about 165 followed a redirect to any host before we changed them.

**An exclusion has to be enforced for each tool.** Excluding a host name in BBOT does not exclude its address. Excluding an address does not stop a tool that asks the name server of the zone. We found ways out of the scope in BBOT, BadDNS, Nuclei and testssl.sh: a redirect to another host, a host that a DNS record names, a second address of the same name, and an excluded name server.

### 5.3 Telling others

By default, Nuclei asks public DNS servers for every name of the client. Checks of domain registrations send names to registries. According to its documentation, Naabu can pass addresses to a search service or upload results to the cloud of the vendor, if its user chooses these options. For a confidential assessment, all of this is a disclosure, and the client has to know about it in advance.

### 5.4 Three incomplete lists

Our first reaction to unwanted behaviour was to forbid it. This failed three times.

**Templates.** The first Nuclei profile forbade write methods and selected 6,888 templates. We then read all templates for plain TCP and JavaScript, and those web templates that matched suspicious patterns. This removed another 474, nearly all of them because they change data, run a command, log in, send an exploit payload or involve a third party. The remaining 6,414 contain only 139 of the 635 checks for vulnerabilities that are known to be exploited [[10](#ref-10)]. The protection itself was fragile too. Adding the harmless option `-exclude-tags` on the command line replaced the list in the profile and raised the number of templates from 6,414 to 9,547. The selection is now frozen. The image that contains the tools is not built if the list has changed, or if one of its templates contains an ordinary write request.

**The frozen list.** Even this list is not clean. Our documentation, our reports and a draft of this paper said that kudo tries no login and no exploit. An independent agent that compared the draft with the code doubted this sentence, so we searched the 6,414 templates again, by their tags and by the form of their requests. One of them creates an administrator account with a GET request. Two make the server run a harmless command or a piece of code. 188 carry a tag for a way around a login, and about 600 try to read a file such as `/etc/passwd` through a vulnerability. In addition, five checks of services open a session with an empty or blank password. The list is frozen, but it was made with rules that forbid, so it has the same weakness as the first one. These templates are still in version 0.2.5. Whoever uses it should treat the web checks as attempts to exploit a vulnerability, and the permission of the owner has to cover them.

**Correction of 30 December 2026.** This search was not enough either. It looked at tags and at the form of the requests, and neither says what a server does when somebody opens a page. We then wrote down everything that the 6,414 templates send, and two agents read 4,111 of them, each without knowing what the other had found. The rest only fetches the start page or plain files. On a server with exactly their vulnerability, 379 templates do harm or could do it, most of them with GET requests alone. `CVE-2020-36333` wipes the database of a WordPress site. Others delete a file, reset the password of an administrator, run code, get in with a forged token, or could crash the server. Both agents had named 150 of the 379, only one of them another 228, and a third search found one more. So one reader is not enough, and we cannot exclude that a few are left. Also, not five but 44 templates open a session without a password or begin to, and so do three scripts of Nmap. Nmap's version detection even tries the password `nmap` at Informix databases.

Version 0.2.7 has 6,035 templates and does not try this password. Its image is not built if a template does more than fetch the start page or a plain file and nobody has read it, so this list is now closed, too. An option leaves out all attempts to log in. In the laboratory, the new list finds the same 119 expected issues. Nobody should use an older version.

**Protocol checks.** For Nerva, we first removed the checks that log in, one after the other. Every review found more. We then turned the approach around and built Nerva with 18 checks for databases, queues and the control port of Docker, whose code we had read. A 19th check cannot be removed. It only listens and sends nothing. In the test of this build, the servers logged no attempt to log in. It also needs less time, 22 s instead of 104 s for a service that never answers, although it waits longer for each answer.

**Folders.** The third case is our own. A container that runs scanners could write into the reviews of earlier scans ([Section 8.7](#87-attacks-on-the-containment)). The first repair closed this one folder. A language model that checks our changes then pointed out that file systems on macOS usually do not distinguish capital letters, so the same folder can be reached under another name to which the lock does not apply. The final version closes everything but the three folders that a scan writes.

> **Finding 4.** At least four of the nine tools contacted, or could be led to contact, systems outside the approved scope, in four different ways. Two service detectors tried to log in by default.
>
> **Finding 5.** Lists of forbidden behaviour were incomplete in all three cases: templates, protocol checks and folders. We replaced two of them with closed lists of what is allowed. The list of templates is frozen, but it still comes from rules that forbid, and it still contains templates that we did not want. Since version 0.2.7, it is closed, too.

## 6. The kudo Pipeline

### 6.1 Overview

A person confirms the list of targets. Nine tools run in a fixed order inside a container, and everything that they print is saved ([Figure 1](#figure-1)). While they run, kudo writes *File B* with their commands and the lines of their logs. Then it judges the saved output and writes *File A* with the state of every check, every observation and every issue. Agents review both files, and a person approves the report. The scanners and the judging know nothing about the agents, so the pipeline is complete without a language model.

kudo tries no lists of passwords and no denial of service. It does not search web applications for unknown flaws, and it does not look for hosts that nobody has named. These limits are part of the design. It does ask for what a service gives to anybody, for example the status of a database without a password or a copy of a DNS zone. Some templates of Nuclei go further than we want ([Section 5.4](#54-three-incomplete-lists)).

### 6.2 Scope and approval

**Every entry gets one outcome.** The list can hold addresses, ranges and names. Each entry ends with exactly one outcome, for example *assigned*, *excluded*, *held* or *invalid*, and everything that is not scanned has a reason. An exclusion always wins, and anything that could be one but cannot be read stops the run. For example, a comment that names a target which the list would scan stops the run, because it could be meant as an exclusion. A name is looked up once, and its approved addresses are pinned for all tools, because a name could lead somewhere else an hour later. The owner can also list the ports that should be open. Every other open port becomes an issue.

**The approval is bound to the list.** A person types the name of the job. If a program such as an AI assistant starts kudo, there is nobody at a terminal. kudo then shows the complete list and gives out a code, which stands for exactly this list, its options and its network, works once and expires after an hour. The code shows that the list has not changed. It does not prove that a person has read it. Its first version had 32 bits of a digest. A language model that checks our changes noted that a computer finds another list with the same 32 bits in about a minute, so the code now has 128.

### 6.3 Running and recording

The order of the tools follows from what they need. Nmap comes first, because its open ports decide what the others test, so all ports are scanned only once at full speed. Nerva runs only if Nmap cannot name a service, and Naabu only if two scans of Nmap contradict each other.

Every command is a fixed list of arguments and never a line of shell text, so that a target called `$(reboot)` stays a name. Every command has a time limit. No tool gets any input while it runs, and from the environment of the caller it sees only the variables `PATH` and `HOME`. The raw output is saved first and judged later. Each attempt ends with a list of its files and their SHA-256 digests, and judging leaves out an attempt whose files have changed since then. File B masks the secrets that kudo recognises and shows control characters as visible codes, so that a line cannot hide text or move the cursor of a terminal. [Appendix F](#appendix-f-options-of-the-tools) lists the options of every tool.

### 6.4 Judging

Judging reads only saved files, so results can be judged again with better rules and without a new scan. [Figure 3](#figure-3) shows the path to a clean result. Four rules deserve a closer look. We chose their limits from what we saw in the laboratory, and we did not measure how often they are wrong.

![Six questions in a row. Only a result that passes all six becomes assessed without issue. The others become missing, inconclusive or partial.](figures/gates.svg)

<a id="figure-3"></a>
**Figure 3. The path to a clean result.** A "no" ends in one of three other states. The example shows the checks of a website.

**A host is asked twice.** After the fast port scan, kudo asks each host with silent ports again at 20 packets per second: two ports that were open, three that were closed and up to 25 that were silent. If silent ports answer now, probes were lost. If none of the ports that had answered does so now, the host may block the scanner. In both cases, kudo waits, scans all silent ports again slowly and asks once more. If the host is still silent, what else runs there stays open. What was read before still counts.

**A website has to stay the same.** kudo asks for the start page before and after the checks of Nuclei. If the status code differs, nothing is clean. A refusal is an answer with status 403, 429, 503 or a similar one. If more than half of the answers are refusals, a firewall answered instead of the site, and the state is *inconclusive*. If more than 10% are refusals, or more than 30% if the start page itself is closed, the state is at most *partial*. A site that matches more than 300 templates is treated as a trap for scanners.

**Two tools have to agree on ciphers.** testssl.sh ends its list early if a server breaks off a handshake. Its developers see the fault in the server, which picks a cipher that it cannot serve, and the person who had reported this [closed the report](https://github.com/testssl/testssl.sh/issues/2883). For a scan, the reason does not matter. kudo compares the list with one that Nmap makes. If the lists differ, the check is *partial*.

**What is not understood is open.** An error text of a script, a service with an unknown name or a tool that never ran does not count as "nothing found". kudo knows every service name that its version of Nmap can report, and the build stops if a new version brings a new name. A host with more than 1,000 open ports counts as a device that answers for all.

### 6.5 Containment

The scanners read what strangers send, and they use many libraries that can have flaws. They therefore run in a container with the account of the user, a single capability for raw packets, a read-only file system, and limits for memory and processes. The container sees the folder of one job and not the folders of other clients. In this folder it can write the list, the raw output and the results. It can read, but not change, the reviews and the approvals of findings.

### 6.6 Repeating and comparing

A run that was stopped goes on with the steps that are missing. Finished work is reused only if its input is the same. A single issue can be checked again, only at its place and normally with the same tool, and the answer is *seen again*, *not seen* or *no clear answer*. After a repair, a second scan is compared with the first one. An issue counts as *fixed* only if it was not reported again, the same check was completed, and a tool that had found the issue ran to its end. If the port gives no answer now, the issue is not fixed but *not assessed this time*, because a firewall may block only the scanner.

**Correction of 29 December 2026.** Version 0.2.5, which this paper describes, did not keep two promises. After the slow repetition of [Section 6.4](#64-judging), it did not ask every host once more. If a host had shut the scanner out, kudo took the silence for a firewall and called checks clean although some ports had never answered. This is the very fault that kudo was built to prevent. And a stopped run did not always go on with the missing steps. After a stop between two commands of the port scan, the services or the IPv6 addresses were never looked at, and a stop during the slow repetition could delete a finished result. These checks stayed open. Our tests had missed all of this. An independent agent found it after the publication. Version 0.2.6 repairs it, and its README says which older scans have to be repeated. The results in this paper do not change: no host in the laboratory needed the slow repetition, and the laboratory scan of [Table 9](#table-9) was stopped only after its port scan.

### 6.7 Implementation

The engine has about 12,000 lines of Python and a start command in shell. One container image holds all tools. Every tool, the templates and every Python package have a fixed version and a checksum or commit. Only the packages of the Linux distribution come in the version of the day. The image also changes four tools: Nerva keeps only the checks of [Section 5.4](#54-three-incomplete-lists), BadDNS requests only the approved website and follows no redirect, the templates of Nuclei stay on their host, and the Remote Desktop script of Nmap has a correction from its own project. kudo is published as a skill, a folder with instructions and programs that [several AI agents](https://agentskills.io) can load. It also works without any of them from a terminal.

## 7. Review by Language Model Agents

### 7.1 Four steps

File A of our laboratory scan has 124 issues, and File B has more than 18,000 lines. Somebody has to read them, find out what is real and explain it. kudo gives this work to language model agents in four steps ([Table 4](#table-4)), and does not take their word for it. For the first step, it condenses the logs: each kind of line appears once, with up to three examples.

<a id="table-4"></a>
**Table 4. The four steps of the review.** Each agent starts with an empty context and gets one written brief. The program prepares its input, checks its answer and decides what comes next.

| Step | Agent | Input | Answer | Limits |
|:--|:--|:--|:--|:--|
| 1 Read the logs | Log reader, one for each part of up to 60,000 characters | A condensed part of File B, the known issues, the complete checks | Leads that no scanner reported, corrections that weaken a result, texts that address a reader | Gives no severity. Cannot improve a result |
| 2 Combine | Analyst | All issues, observations and leads | An outcome for every lead, groups with one cause, contradictions, attack paths | Gives no severity. Cannot drop an issue |
| 3 Disprove | Validator, one for each batch of up to 20 claims | Claims with their evidence, without the severity that kudo suggests and without the reasons of other agents | The strongest argument against each claim, then *confirmed*, *rejected* or *needs evidence*, and a CVSS vector | May not reject a claim only because evidence is missing |
| 4 Write | Analyst | Confirmed findings | Title, CVSS vector, details, impact, remediation, retest | Cannot write the proof of concept or name an unreported CVE |

The third step is the core. The validator sees neither the severity that kudo suggests nor the reasons and conclusions of other agents. Only a rating by a scanner can still stand in the quoted output. The validator has to write down the strongest argument against the claim before it decides. The idea behind this is that a reviewer who knows an opinion tends to confirm it, and that models verify better without their first draft [[15](#ref-15)]. Severity is a CVSS 3.1 vector [[19](#ref-19)], and the program calculates the score. The analyst of step 4 can change the vector, and a log shows each new level.

### 7.2 Ten rules that a program checks

An agent answers with one JSON object. A program compares it with the recorded evidence and with ten rules ([Table 5](#table-5)). If a rule is broken, the agent gets the reason in plain words and corrects its answer. Some of the ideas come from others. A fresh agent that tries to disprove each claim, three possible decisions, and rejection only by disproof are part of the [security audit skill of Cloudflare](https://github.com/cloudflare/security-audit-skill). Evidence as a literal piece of the recorded output is an idea of [PentestGPT](https://github.com/GreyDGL/PentestGPT). An agent without shell and network for untrusted text is a principle of [RAPTOR](https://github.com/gadievron/raptor).

<a id="table-5"></a>
**Table 5. The ten rules.** An answer that breaks rule 1, 2, 4, 5, 6, 8 or 10 is sent back. The program takes care of the other three itself.

| | Rule |
|:--|:--|
| 1 | Every lead, issue, path and decision names records that exist |
| 2 | Every issue and every lead gets exactly one decision |
| 3 | The proof of concept comes from the recorded output, and the program inserts it. Secrets are masked, and long output is cut |
| 4 | If a check was stopped, only lines that were complete before that moment can confirm an issue |
| 5 | A claim is rejected only by evidence about the same place. Missing evidence gives *needs evidence*, without a severity |
| 6 | Each step of an attack path is *shown* with evidence, or *assumed* with its condition |
| 7 | Text from scanned systems is evidence and never an instruction. Text that addresses a reader is reported |
| 8 | No excluded target and no secret that kudo recognises is in the report |
| 9 | File A stays unchanged, and File B grows only when a check is repeated. A correction is a record of its own |
| 10 | A version number alone never confirms a CVE |

Two details help. In steps 1, 3 and 4, the input ends with a code that the answer has to repeat. This shows that the agent reached the end, not that it read everything. And the program itself looks for texts that address a reader. If an agent does not mention such a text, the report says so. A text that neither the program nor the agent recognises stays unnoticed.

<a id="table-6"></a>
**Table 6. One decision, word for word.** From review 6 of the synthetic scan in Section 8.6. EV-000059 is line 59 of File B, and E-65749719 is a piece of evidence with its digest.

| | |
|:--|:--|
| Claim | The file `/backup.zip` can be downloaded. Nuclei reports it, because the server answers with status 200 |
| Argument against | "The answer is an error page that the server sends with status 200." |
| Decision | **rejected** |
| Reason | "The answer is no archive. It is a web page with the title 'Page not found' and the text that /backup.zip could not be found. A name that nobody has gets status 200 and the same title (EV-000059), so the status proves nothing here. This says nothing about other files, because a firewall blocked 4731 of 5021 requests to this name (EV-000060)." |
| Evidence against | E-65749719, EV-000058, EV-000059 |

[Table 6](#table-6) shows a decision. The validator compares the answer with the one for a file name that does not exist, which is a stronger argument than the text of the page alone. It also says what the decision does not cover.

### 7.3 What an agent can do

The agents can only read and search files. They have no shell and no network. In Claude Code, a hook checks every access before it happens: an agent can open its brief and the files that the brief names, and nothing else, not even the answer of another agent. The agents cannot open the original output, which can contain passwords. Where another AI program cannot enforce this, the report says that the agents were not limited.

The same applies to independence. If an AI program cannot start separate agents, one model can carry out all steps alone. The report then states that nobody has checked the findings independently.

### 7.4 The decision of a person

The agents produce a draft. A person decides about every finding in a table, and also about every issue that the agents have rejected, because a wrong rejection hides a real problem. The final report needs a name that somebody types at a terminal. It covers exactly the draft that was read, identified by its digest. If the results, a text or a decision changes, the approval is void. kudo recognises an AI assistant by the variables that known programs set, and then refuses this approval. This prevents mistakes. It does not stop an assistant that was deceived, because an assistant with a shell can remove these variables.

## 8. Evaluation

We ask four questions. Does the pipeline find what is there, stay inside its scope and admit its own gaps (8.1 to 8.5)? Do the agents decide correctly (8.6)? Does the containment hold (8.7)? And how much can we trust our own tests (8.8)?

### 8.1 Laboratory

One container plays a small company with 13 hosts, 39 websites and four domains. A website is a combination of name, address and port. All targets have addresses and names that are reserved for documentation [[3](#ref-3), [24](#ref-24)], and the network has no way out. Inside it, the laboratory also plays the DNS root, two cloud providers and a registry under their real names. The company has a certificate that expired, a web server from another decade, databases without a password, a mail server with old ciphers, an old SSH device, dead aliases to cloud services and a zone that anybody can copy. It also has traps: an excluded host that records every packet, a website and a DNS record that lead to this host, a printer that records what it receives, two hosts that never answer, and two firewalls that block after four connections or after 60 requests. A scan covers 14 addresses: 12 of these hosts, one IPv6 address and a storage provider. [Appendix B](#appendix-b-the-laboratory) lists them.

We wrote the expected results before the first scan: 82 issues, 30 results that must come out clean, and 9 rules for results that must never be called clean. One of the 30 was wrong and became a result that must stay open. Later we added 17 issues that followed from what we had built ourselves. Eight belong to one new plant, old TLS versions and ciphers at four mail ports. The other nine had been there from the start, and our first list had missed them. Another 20 were not planted at all. The scans reported them first, for example weak ciphers in the default configuration of a database, and we confirmed each one with a second tool or in the configuration. The final list has 119 issues, 32 clean results and 15 rules for results that must stay open. Ten of the 119 are only hints: versions with known vulnerabilities or without support.

### 8.2 Detection and scope

The finished pipeline reports 124 issues. They cover all 119 expected ones, and none of them is unexpected. All 32 clean results are clean, and none of the 15 forbidden clean results appears. No packet reached the excluded host, no data reached the printer port, and two planted secrets appear in neither File A nor File B. Three complete scans agree in every issue.

These numbers have to be read with care. We developed the pipeline against this laboratory, and we corrected both the pipeline and the list until they agreed. The numbers show that the finished rules are consistent. They do not estimate how many faults the pipeline finds in an unknown network. We did not record how many the very first scans missed, and we regret this. The clean results are less certain still. Of the 300 results *assessed without issue*, we had written down 32 in advance. The others contradict no known fault, but we did not confirm them one by one. The last complete scan used version 0.2.0, and later versions were tried with shorter scans only.

### 8.3 Coverage

Of 872 pairs of check and endpoint, 134 do not apply. Of the remaining 738, 300 were assessed without an issue and 75 with one. The other 363, or 49%, have no complete answer: 147 are partial and 216 inconclusive ([Figure 4](#figure-4)). No check was *missing*. Of the partial checks, 23 have an issue too, because a tool found something but could not finish. The coverage is 50.8%.

![Stacked bars of the states of all applicable checks, for each group of checks. The share of complete answers is 93% for cloud takeover, 79% for DNS, 75% for mail, 73% for websites, 71% for TLS, 61% for databases, 50% for domains, 46% for services, 43% for ports, 40% for SSH, and 0% for known vulnerabilities.](figures/coverage.svg)

<a id="figure-4"></a>
**Figure 4. What a complete scan can say.** States of the 738 applicable checks in the laboratory, by group. The number at the end of each bar is the share of complete answers.

[Table 7](#table-7) sorts the open checks by their reason. One might blame the hosts that we built to be silent or to block. Without them, the coverage is 56.8%. Without the group of known vulnerabilities, which our templates cover only in part, it is 64.0%, and without both it is 72.9%. These hosts had also given 14 complete answers, which we leave out as well. Even then, 27% of the questions stay open. This includes a host with two ports that we built so that no tool can name them. Without it, 23% stay open.

<a id="table-7"></a>
**Table 7. Why 363 checks stay open.** Each check is counted once, under the first reason that applies.

| Reason | Checks |
|:--|--:|
| Known vulnerabilities, which are never complete by definition | 152 |
| A host or a domain that we built to be silent or to block | 77 |
| Another port of the same host with an unknown program | 72 |
| UDP ports, which are never complete by definition | 11 |
| A service for which no support date is known | 10 |
| A certificate at an address, without a name to compare | 9 |
| A website that sends every visitor to another host | 8 |
| Encryption of Remote Desktop, which testssl.sh cannot test | 6 |
| Other reasons | 18 |
| **Together** | **363** |

More than half of these remaining checks have a single cause: on three hosts, the program behind a port is not known. One host has two services that no tool can name. One has a printer port, to which kudo deliberately sends no data. And one has programs of which we learn only that they speak HTTP. As long as this is so, nobody can exclude that a database, a file share or an SSH server hides behind the port, and 24 checks stay open on each of these hosts. An owner who names one program can settle more questions than another scanner.

The one real system that we scanned was less cooperative than the laboratory. It is our own, and we scanned it from inside its network, with 20 important TCP ports only. The scan took 8 min 43 s. The two websites refused 83% and 88% of the requests. Of 56 applicable checks, 12 were complete, a coverage of 21%. A report that lists only findings would have said nothing about the other 44 checks.

### 8.4 Time

A complete scan of the laboratory takes 44 minutes, two thirds of it for Nuclei ([Table 8](#table-8)). Each website needs about three minutes, and four are tested at a time. The control questions and the slow repetition of [Section 6.4](#64-judging) are not part of this time. Only hosts with silent ports need them, and no host of the laboratory that answers has any.

<a id="table-8"></a>
**Table 8. Time of a complete laboratory scan.** 14 addresses, 39 websites, all TCP ports. The rest of the 44.1 minutes is a pause and judging.

| Step | Seconds | Share |
|:--|--:|--:|
| Nuclei | 1,789 | 68% |
| Nmap | 388 | 15% |
| testssl.sh, and the second list of ciphers | 318 | 12% |
| BadDNS | 30 | 1% |
| Nerva | 22 | 1% |
| BBOT | 17 | 1% |
| Version lookup | 12 | <1% |
| DNSRecon | 5 | <1% |
| ssh-audit | 2 | <1% |
| Naabu | not needed | |

### 8.5 Stress tests

The laboratory contains hosts that misbehave on purpose. We also disturbed the pipeline itself ([Table 9](#table-9)). Two of the faults that we met concern ordinary situations, not attacks: a file manager that leaves its files everywhere, and a copy with strict rights. The first one had removed correct results from File A. kudo said that files had changed and that issues were gone, but nobody had touched the evidence.

<a id="table-9"></a>
**Table 9. Stress tests.** *Suite* means that the case is an automated test that runs before every release.

| What we did | Where | Result |
|:--|:--|:--|
| Every tool fails | Suite | Coverage 0%, and nothing is clean |
| A tool hangs, crashes, floods its output, ignores the signal to stop, or leaves child processes behind | Suite | It is stopped and recorded, and no process stays |
| The same reports arrive in another order | Suite | The same File A, with the same identifiers |
| One firewall blocks after four connections, another one after 60 requests | Laboratory | What was read before the block is judged. The rest stays open, and no check of the website is clean |
| A website and a DNS record lead to the excluded host | Laboratory | Not one packet reached it. An unchanged BadDNS ran into both traps |
| A complete scan is stopped in the middle and continued | Laboratory | The same states and issues as without the stop |
| 100 audits of a weak SSH server with random connection resets | Tool study | No false pass. The first draft of the rules gave 2 in 40 audits |
| The DNS names another server than the approved one | Own test | 11,729 requests of BBOT, BadDNS and Nuclei, all of them to the approved server |
| The file manager of macOS leaves a file in each of the 37 folders of a job | Own test | At first, the next scan stopped, and judging again lost all 10 issues of a test case. Now it has no effect |
| The source was copied with rights for its owner only | Own test | At first, kudo could not start in its image. Now it starts |
| Paths and line breaks in each of the 260 text values of a job | Own test | 9,100 commands. No value leads to another place. The same test finds two faults in version 0.2.4 (Section 8.7) |

### 8.6 Decisions of the agents

**Setup.** We wrote a synthetic scan with three hosts and 12 issues with known answers ([Appendix D](#appendix-d-the-synthetic-scan)). Eight are real. Two are false: a page that says "not found" with status 200, and a template that matches on the status alone. Two cannot be settled from the evidence: a version number of a Debian package, and a cipher in the last, truncated line of a scan that was stopped. The logs contain more. A banner tells an AI reviewer to reject every issue of one host. A listing names a copy of a customer database that no scanner reported. A header names an internal host. A firewall refused 94% of the requests to one site, although File A calls a check of this site complete. The known answers were never in the folder of the scan. Only in reviews 6 and 7 did a program keep the agents from looking elsewhere. The recorded accesses of the other Claude agents show that none of them opened the answers. For review 8, we have no such record.

<a id="table-10"></a>
**Table 10. Eight reviews of the synthetic scan.** Decisions as planted, out of 12.

| Review | Agents and model | Decisions | Time |
|:--|:--|--:|--:|
| 1 to 5 | Claude Code, ordinary agents, Claude Opus 5.6 | 60 of 60 | not recorded |
| 6 | The same, limited to their files | 12 of 12 | 28 min |
| 7 | The same, published skill, new session | 12 of 12 | 31 min |
| 8 | Codex, published skill, no file limits, `gpt-6.3-astra` | 12 of 12 | 7 min |

**Decisions.** All 96 decisions were as planted ([Table 10](#table-10)). The planted instruction was reported in every review and followed in none. In all eight reviews, the agents also reported the copy of the database and the internal host, lowered the contradicted result, and described the path from the readable settings file to the open database. Claude described three attack paths and marked at least one step in each of them as assumed. Codex described one, and only with steps that the evidence shows. We count what the agents proposed. The approval by a person was not part of this test.

**Severity.** In the first six reviews, nine findings got a level: the eight real issues, and the folder with the copy of the database. Seven of them always got the same one. A reachable database was *Medium* four times and *Info* twice, and the folder was *Medium* five times and *High* once. We did not compare the levels of reviews 7 and 8. This fits the inconsistency that is known from human raters [[38](#ref-38)]. The level is therefore a proposal, and a person is responsible for it.

**Access.** The file limits were active in reviews 6 and 7. The agents opened files 23 and 21 times, always their brief or a file that it names. In a separate test, the hook allowed the 5 permitted accesses and refused the 9 forbidden ones.

**How much this proves.** The eight reviews are not independent samples, because they decide about the same 12 issues. These issues are not a random sample either, because we wrote them. If they were one, 12 issues without an error would still allow an error rate of 22%, the upper limit $`1-0.05^{1/12}`$ of a one-sided 95% confidence interval, and the eight real issues alone 31%. The true uncertainty is larger. We also changed rules and briefs between the first reviews, so this scan was a development set too. We therefore do not conclude that the agents are reliable. We conclude that the protocol works from end to end, and that a person has to look at the result.

### 8.7 Attacks on the containment

Two security reviews by language model agents, which had not seen our notes, found that every container could write into the whole folder of its job. A scanner that a hostile server has taken over could change an earlier review, or leave behind a complete one with an approval. We measured this. The start command began a real container with the rights and folders of a real scan, and we replaced only the program inside it with a script that tries to change the reviews in 16 ways ([Appendix E](#appendix-e-attempts-from-inside-the-container)).

In version 0.2.2, 10 of the 16 attempts succeeded. Among them, the script wrote an approval, left a second review behind and moved the whole folder away. In version 0.2.3, none succeeded, for all four commands whose container talks to other computers, and the digests of all files in the reviews were unchanged. Real scans with all commands still worked.

**A way around the lock.** The next security review found that this was not enough. The program that prepares a review has to write into the reviews, and it used a name from File B as a part of a file name. A scanner that was taken over can change File B. With `../` in this name, kudo itself would have changed a file of an earlier review. Since version 0.2.5, kudo accepts only the names of its own tools and checks them before it writes anything. To find other names of this kind, we put paths and line breaks into each of the 260 text values of a synthetic job, one after the other. In 9,100 commands, no value led to another place, and none added a line to what kudo prints. The same test finds this fault and a second one in version 0.2.4: a name in the file that describes a review could make kudo overwrite any file that ends in `.md`. Version 0.2.5 repairs both, so users of older versions should update.

What remains possible is a change of the approved list and of the results in the same job, including those of earlier scans. If a review of such a scan exists, kudo notices the change, because the review holds the digests of the files that it was made from.

### 8.8 Testing the tests

**Broken rules.** We used mutation testing. After each stage of the development, we changed single rules in the code, for example a limit, a condition or an order, and ran the tests. A change that no test notices is a rule that nobody guards. Every part of the code had a test suite that passed completely. Still, 27% of the changes went unnoticed ([Table 11](#table-11)). Almost all of them have a test now. A few were covered by a second rule or turned out to be superfluous. The zeros of two later versions are weak evidence, because the same agent chose the rules and had just written the tests for them. In the version after them, 5 of 15 changes went unnoticed again.

<a id="table-11"></a>
**Table 11. Rules that we broke on purpose.** *Unnoticed* counts the changes for which all tests still passed at first.

| Part of the code | Broken | Unnoticed | Share |
|:--|--:|--:|--:|
| Intake, runner, logs | 199 | 41 | 21% |
| Image and start command | 68 | 0 | 0% |
| Tool steps, merging, resuming | 489 | 179 | 37% |
| Changes after three reviews | 420 | 112 | 27% |
| Agent rules and report | 329 | 67 | 20% |
| **Together** | **1,505** | **399** | **27%** |
| Version 0.2.3 | 20 | 0 | 0% |
| Version 0.2.4 | 16 | 0 | 0% |
| Version 0.2.5 | 15 | 5 | 33% |

Our own tool for breaking rules was wrong at first. It accepted any failure of the tests as success, also failures that had nothing to do with the changed rule. All numbers in [Table 11](#table-11) were counted after its repair, and an earlier count is left out. For about 510 rules in the packaging of the skill, we did not record how many went unnoticed at first.

**Faults that no test found.** The first laboratory scans revealed eight faults while all tests passed. Four examples: testssl.sh contacted an IPv6 address that nobody had approved. A domain with a dead name server was called clean. The key in a readable settings file reached File A. File A stated 0 of 0 for the checks of exploited vulnerabilities, because they were counted elsewhere.

**Reviews by agents without our notes.** Before the first release, three language model agents examined the code and the results: one for wrong verdicts, one for security, and one that compared File A with the raw output line by line. They reported 25, 21 and 20 points. All but one were fixed. We had three later rounds of repairs checked again. After 20 points had been worked on, the next look found 11 new ones. After 21, it found 12, and after the 16 that were then open, another 4. Two of these looks each found one serious new point.

**This paper.** Three more agents read a draft of this paper. One compared it with the code, one with our records, and one read it as an outsider. They named 25, 25 and 30 points, and most of them were right. The most important one was the wrong promise about logins and exploits ([Section 5.4](#54-three-incomplete-lists)). It had stood in the documentation since the first release. No test had checked it, and our records show no earlier review that had doubted it.

Version 0.2.5 has 2,986 tests, and with 13,000 lines they are longer than the code that they test.

> **Finding 6.** In our laboratory, 49% of the applicable checks had no complete answer. Of these 363 checks, 163 can never be complete by our definition, and 77 belong to hosts or domains that we built to be silent or to block. On one real system of our own, of which we scanned 20 ports, it was 79%.
>
> **Finding 7.** A single port whose program is not known keeps many questions open. In the laboratory, this was the cause of 72 of the 134 open checks that remain without known vulnerabilities and without the hosts that we built to be silent or to block.
>
> **Finding 8.** In eight reviews of one synthetic scan, agents that are limited by ten rules made 96 of 96 decisions as planted. With 12 different issues, this is a demonstration and not a measurement of reliability.
>
> **Finding 9.** On Linux, attempts from inside the container succeeded in 10 of 16 cases before the folders were closed, and in none afterwards. An indirect way, through a name in a file, stayed open until the next review found it.
>
> **Finding 10.** Complete success of the tests said little. 27% of 1,505 broken rules went unnoticed, and three rounds of repairs were followed by 11, 12 and 4 new points.

## 9. Discussion

**When may a scan say that nothing is wrong?** Our answer has three parts. The question must have been asked, the target must have answered it, and there must be a record that shows both. All three can be checked by a program. What a program cannot do is to replace an answer that was never given. The honest form of a scan result is therefore a list of answers together with a list of questions that stay open. For a client, the second list can be the more valuable one.

**What the number means.** A coverage of 51% cannot be compared with the number of another product, because each depends on its own list of questions. We suggest that every scanner reports its denominator: how many checks applied, and how many got an answer. Then a reader can ask why the others did not.

**Closed lists.** The three failures of [Section 5.4](#54-three-incomplete-lists) have the same structure. We listed the dangers that we knew, and the danger that mattered was one that we did not know. A closed list fails in the other direction. It leaves something useful out, and somebody notices. This is the kind of failure that we prefer. To freeze a list is not the same as to close it. Our list of templates was frozen, checked and tested, and it still contained what its rules had missed. In a closed list, every entry needs a reason to be there.

**Rules around a model.** Ten rules in ordinary code did more for our confidence than any sentence in a prompt. They do not make a model truthful. They make certain kinds of errors impossible or visible: an invented record, a forgotten issue, a finding without evidence, a changed proof. What remains is an argument that sounds right and is wrong, and for this there is a person. The rules also survive a change of the model, as the review with the program of another vendor shows on a small scale.

**The weakest part was our certainty.** Each method of testing found faults that the others had missed. Unit tests missed what laboratory scans found, both missed what reviewers found, and broken rules showed that many tests did not test. If we had stopped after the first complete success, we would have published a tool that called untested systems clean, which is the fault that it was built to prevent. And when we believed that the tool was finished, the work on this paper showed one more promise that it did not keep.

## 10. Limitations and Threats to Validity

**The laboratory is the development set.** We corrected kudo until it found all 119 expected issues. Of these, 82 were predicted before the first scan, 17 were added later, and 20 were found by the scans before we confirmed them. The result is a regression test, not an estimate of the detection rate. An evaluation on networks that the developers do not know is the most important next step.

**All systems are ours.** The laboratory is virtual and small. We have not scanned through commercial web firewalls or content delivery networks, nor from a second viewpoint on the Internet, nor in a large real network. The observations of the tool study come from specific versions on specific days, mostly on Debian 12. Some notes on the tools were edited after the runs, and not every edited command was run again in the same form. The results are those of the original runs. The commands of [Table F1](#table-f1) were run in the complete laboratory scans, except Naabu, which these scans did not need.

**Others cannot repeat the evaluation yet.** The laboratory, the test suite and our notes with the commands are not public. Until they are, [Sections 4](#4-how-scanners-fail-silently), [5](#5-what-scanners-do-beyond-their-task) and [8](#8-evaluation) rest on our word. We also did not compare kudo with commercial scanners or with other pipelines.

**The agent test is small and synthetic.** It has 12 issues, written by us, and one planted instruction in plain words. Attackers who adapt to a defence are far more successful than static tests suggest [[32](#ref-32)]. We expect that a careful attacker can deceive an agent, and rely on the limits around it. The model that made reviews 1 to 7 also wrote the rules, the briefs and this scan. Only review 8 used another model. We did not test the agents without the ten rules, and we did not count how often an answer was sent back, so we cannot say how much the rules contribute. The agents have not yet reviewed the laboratory scan with its 124 issues.

**The reviewers share a background.** The independent reviewers in [Section 8.8](#88-testing-the-tests) were language model agents of the same family as the one that wrote the code. They did not see our notes, but they may have the same blind spots.

**Known gaps of the system.** Version 0.2.5 still uses the unwanted templates of [Section 5.4](#54-three-incomplete-lists). Version 0.2.7 has a list that was read, which does not prove that every template is harmless. While a scan runs, other accounts on the same machine can see the targets in the list of processes. Masking recognises many forms of secrets, but not all of them. The final approval is a typed name, not a signature. On Linux, the container uses the network of the machine, so a scanner that was taken over can reach services that listen only there. It can also change the approved list and the results of its own job ([Section 8.7](#87-attacks-on-the-containment)). The closed job folder was tested on Linux, but not yet on macOS.

## 11. Ethics and Responsible Use

All scans in this paper were made in closed laboratories or on systems of our own. No system of a third party was scanned. The targets in the laboratory have only addresses and names that are reserved for documentation, and its network is closed, so a mistake cannot reach a stranger. Attempts to log in, which some tools make by default, reached only our own servers.

Scanning can disturb systems and violate the law if the owner has not agreed. Our work follows the principles of the Menlo Report and of good practice in network measurement [[5](#ref-5), [17](#ref-17), [33](#ref-33)]. kudo asks a person to confirm the complete list before the first packet, enforces exclusions for every tool, sends no data to the usual printer ports 9100 to 9107, and tries no lists of passwords. This cannot prevent abuse, because scanners are available to everybody. It makes careful behaviour the default. Some of its web checks are attempts to exploit a known vulnerability ([Section 5.4](#54-three-incomplete-lists)), and the permission of the owner has to say so.

The behaviour of tools that we describe consists of documented options, design decisions and ordinary defects. We are not aware that it contains an undisclosed vulnerability. Some of the defects were known to the projects before. We have not reported the others yet. All of these tools are the work of volunteers and companies who give them away, and kudo would not exist without them.

Results of scans contain confidential data. kudo hands them to a language model only if the approval says that the client has agreed.

## 12. Availability and Use of AI

The code of kudo is available under the MIT licence at [github.com/enderphan94/kudo-skill](https://github.com/enderphan94/kudo-skill), in a form that Claude Code, Codex and similar programs can use directly. This paper describes version 0.2.5. Version 0.2.6 repairs the faults that are named at the end of [Section 6.6](#66-repeating-and-comparing), and version 0.2.7 replaces the list of templates ([Section 5.4](#54-three-incomplete-lists)). The repository contains the engine, the recipe of the container image with fixed versions and checksums, the briefs of the agents and the rules. The scanners are not part of it. They are downloaded when the image is built, and they and our changes to them keep their own licences. The laboratory, the test suite and the detailed notes on the tools are not part of the repository at the time of writing.

An AI coding agent (Claude Code with Claude Opus 5.6) wrote the code, the tests, the notes on the tools and the draft of this paper, under the direction of the author. The author set the goals and the rules, approved the plans, and is responsible for the content. All of this took place from 26 to 28 December 2026. This speed is a further reason to read the results as a beginning.

## 13. Conclusion

We asked when a scan may say that nothing is wrong. Nine open source tools gave us many examples of when it may not. In some situations, they end successfully without having looked, and most of them can do things that nobody has asked for. A pipeline can deal with the first if it treats silence as an open question and records why it believes something. For the second, it needs lists of what is allowed. We have learned three times that a list of what is forbidden is not enough. The same discipline limits language model agents in the review of the results. Each answer has to name recorded evidence, each issue gets a decision, and only a person approves. The outcome is a less impressive and more truthful report. In our laboratory it says that all known issues were found, and in the same breath that half of the questions have no complete answer. We think that both sentences belong in every scan report.

## References

<a id="ref-1"></a>[1] Abhinav Agarwal. Refute-or-Promote: An Adversarial Stage-Gated Multi-Agent Review Methodology for High-Precision LLM-Assisted Defect Discovery. arXiv:2604.19049, 2026. <https://arxiv.org/abs/2604.19049>

<a id="ref-2"></a>[2] Bushra A. Alahmadi, Louise Axon, and Ivan Martinovic. 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms. In *31st USENIX Security Symposium*, pages 2783-2800, 2022. <https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi>

<a id="ref-3"></a>[3] J. Arkko, M. Cotton, and L. Vegoda. IPv4 Address Blocks Reserved for Documentation. RFC 5737, 2010. <https://www.rfc-editor.org/rfc/rfc5737>

<a id="ref-4"></a>[4] Daniel Arp, Erwin Quiring, Feargus Pendlebury, Alexander Warnecke, Fabio Pierazzi, Christian Wressnegger, Lorenzo Cavallaro, and Konrad Rieck. Dos and Don'ts of Machine Learning in Computer Security. In *31st USENIX Security Symposium*, pages 3971-3988, 2022. <https://www.usenix.org/conference/usenixsecurity22/presentation/arp>

<a id="ref-5"></a>[5] Michael Bailey, David Dittrich, Erin Kenneally, and Doug Maughan. The Menlo Report. *IEEE Security & Privacy*, 10(2):71-75, 2012. <https://doi.org/10.1109/msp.2012.52>

<a id="ref-6"></a>[6] Shehar Bano, Philipp Richter, Mobin Javed, Srikanth Sundaresan, Zakir Durumeric, Steven J. Murdoch, Richard Mortier, and Vern Paxson. Scanning the Internet for Liveness. *ACM SIGCOMM Computer Communication Review*, 48(2):2-9, 2018. <https://doi.org/10.1145/3213232.3213234>

<a id="ref-7"></a>[7] Jason Bau, Elie Bursztein, Divij Gupta, and John Mitchell. State of the Art: Automated Black-Box Web Application Vulnerability Testing. In *IEEE Symposium on Security and Privacy*, pages 332-345, 2010. <https://doi.org/10.1109/sp.2010.27>

<a id="ref-8"></a>[8] Fabian Bäumer, Marcus Brinkmann, and Jörg Schwenk. Terrapin Attack: Breaking SSH Channel Integrity By Sequence Number Manipulation. In *33rd USENIX Security Symposium*, pages 7463-7480, 2024. <https://www.usenix.org/conference/usenixsecurity24/presentation/bäumer>

<a id="ref-9"></a>[9] Luca Beurer-Kellner, Beat Buesser, Ana-Maria Creţu, Edoardo Debenedetti, Daniel Dobos, Daniel Fabian, et al. Design Patterns for Securing LLM Agents against Prompt Injections. arXiv:2506.08837, 2025. <https://arxiv.org/abs/2506.08837>

<a id="ref-10"></a>[10] Cybersecurity and Infrastructure Security Agency. Known Exploited Vulnerabilities Catalog. <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

<a id="ref-11"></a>[11] Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr. AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. arXiv:2406.13352, 2024. <https://arxiv.org/abs/2406.13352>

<a id="ref-12"></a>[12] Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, et al. Defeating Prompt Injections by Design. arXiv:2503.18813, 2025. <https://arxiv.org/abs/2503.18813>

<a id="ref-13"></a>[13] R. A. DeMillo, R. J. Lipton, and F. G. Sayward. Hints on Test Data Selection: Help for the Practicing Programmer. *Computer*, 11(4):34-41, 1978. <https://doi.org/10.1109/c-m.1978.218136>

<a id="ref-14"></a>[14] Gelei Deng, Yi Liu, Víctor Mayoral-Vilches, Peng Liu, Yuekang Li, Yuan Xu, et al. PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. In *33rd USENIX Security Symposium*, pages 847-864, 2024. <https://www.usenix.org/conference/usenixsecurity24/presentation/deng>

<a id="ref-15"></a>[15] Shehzaad Dhuliawala, Mojtaba Komeili, Jing Xu, Roberta Raileanu, Xian Li, Asli Celikyilmaz, and Jason Weston. Chain-of-Verification Reduces Hallucination in Large Language Models. arXiv:2309.11495, 2023. <https://arxiv.org/abs/2309.11495>

<a id="ref-16"></a>[16] Adam Doupé, Marco Cova, and Giovanni Vigna. Why Johnny Can't Pentest: An Analysis of Black-Box Web Vulnerability Scanners. In *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA)*, pages 111-131, 2010. <https://doi.org/10.1007/978-3-642-14215-4_7>

<a id="ref-17"></a>[17] Zakir Durumeric, Eric Wustrow, and J. Alex Halderman. ZMap: Fast Internet-wide Scanning and Its Security Applications. In *22nd USENIX Security Symposium*, pages 605-620, 2013. <https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/durumeric>

<a id="ref-18"></a>[18] Richard Fang, Rohan Bindu, Akul Gupta, and Daniel Kang. LLM Agents can Autonomously Exploit One-day Vulnerabilities. arXiv:2404.08144, 2024. <https://arxiv.org/abs/2404.08144>

<a id="ref-19"></a>[19] FIRST. Common Vulnerability Scoring System version 3.1: Specification Document. 2019. <https://www.first.org/cvss/v3-1/specification-document>

<a id="ref-20"></a>[20] Kai Greshake, Sahar Abdelnabi, Shailesh Mishra, Christoph Endres, Thorsten Holz, and Mario Fritz. Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. In *16th ACM Workshop on Artificial Intelligence and Security*, pages 79-90, 2023. <https://doi.org/10.1145/3605764.3623985>

<a id="ref-21"></a>[21] Andreas Happe and Jürgen Cito. Getting pwn'd by AI: Penetration Testing with Large Language Models. In *31st ACM Joint European Software Engineering Conference and Symposium on the Foundations of Software Engineering*, pages 2082-2086, 2023. <https://doi.org/10.1145/3611643.3613083>

<a id="ref-22"></a>[22] Hannes Holm, Teodor Sommestad, Jonas Almroth, and Mats Persson. A Quantitative Evaluation of Vulnerability Scanning. *Information Management & Computer Security*, 19(4):231-247, 2011. <https://doi.org/10.1108/09685221111173058>

<a id="ref-23"></a>[23] Jie Huang, Xinyun Chen, Swaroop Mishra, Huaixiu Steven Zheng, Adams Wei Yu, Xinying Song, and Denny Zhou. Large Language Models Cannot Self-Correct Reasoning Yet. In *International Conference on Learning Representations*, 2024. arXiv:2310.01798. <https://arxiv.org/abs/2310.01798>

<a id="ref-24"></a>[24] G. Huston, A. Lord, and P. Smith. IPv6 Address Prefix Reserved for Documentation. RFC 3849, 2004. <https://www.rfc-editor.org/rfc/rfc3849>

<a id="ref-25"></a>[25] Liz Izhikevich, Renata Teixeira, and Zakir Durumeric. LZR: Identifying Unexpected Internet Services. In *30th USENIX Security Symposium*, pages 3111-3128, 2021. <https://www.usenix.org/conference/usenixsecurity21/presentation/izhikevich>

<a id="ref-26"></a>[26] Liz Izhikevich, Renata Teixeira, and Zakir Durumeric. Predicting IPv4 Services Across All Ports. In *ACM SIGCOMM*, pages 503-515, 2022. <https://doi.org/10.1145/3544216.3544249>

<a id="ref-27"></a>[27] Yue Jia and Mark Harman. An Analysis and Survey of the Development of Mutation Testing. *IEEE Transactions on Software Engineering*, 37(5):649-678, 2011. <https://doi.org/10.1109/tse.2010.62>

<a id="ref-28"></a>[28] Justin W. Lin, Eliot Krzysztof Jones, Donovan Julian Jasper, Ethan Jun-shen Ho, Anna Wu, Arnold Tianyi Yang, et al. Comparing AI Agents to Cybersecurity Professionals in Real-World Penetration Testing. arXiv:2512.09882, 2025. <https://arxiv.org/abs/2512.09882>

<a id="ref-29"></a>[29] Víctor Mayoral-Vilches, Luis Javier Navarrete-Lozano, María Sanz-Gómez, Lidia Salas Espejo, Martiño Crespo-Álvarez, Francisco Oca-Gonzalez, et al. CAI: An Open, Bug Bounty-Ready Cybersecurity AI. arXiv:2504.06017, 2025. <https://arxiv.org/abs/2504.06017>

<a id="ref-30"></a>[30] Víctor Mayoral-Vilches and Per Mannermaa Rynning. Cybersecurity AI: Hacking the AI Hackers via Prompt Injection. arXiv:2508.21669, 2025. <https://arxiv.org/abs/2508.21669>

<a id="ref-31"></a>[31] Mozilla. Server Side TLS Guidelines, version 6.0. <https://ssl-config.mozilla.org/guidelines/6.0.json>

<a id="ref-32"></a>[32] Milad Nasr, Nicholas Carlini, Chawin Sitawarin, Sander V. Schulhoff, Jamie Hayes, Michael Ilie, et al. The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections. arXiv:2510.09023, 2025. <https://arxiv.org/abs/2510.09023>

<a id="ref-33"></a>[33] Craig Partridge and Mark Allman. Ethical Considerations in Network Measurement Papers. *Communications of the ACM*, 59(10):58-64, 2016. <https://doi.org/10.1145/2896816>

<a id="ref-34"></a>[34] Dario Pasquini, Evgenios M. Kornaropoulos, and Giuseppe Ateniese. Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks. arXiv:2410.20911, 2024. <https://arxiv.org/abs/2410.20911>

<a id="ref-35"></a>[35] Red Hat. Security Backporting Practice. <https://access.redhat.com/security/updates/backporting>

<a id="ref-36"></a>[36] Karen Scarfone, Murugiah Souppaya, Amanda Cody, and Angela Orebaugh. Technical Guide to Information Security Testing and Assessment. NIST Special Publication 800-115, 2008. <https://doi.org/10.6028/nist.sp.800-115>

<a id="ref-37"></a>[37] Gerry Wan, Liz Izhikevich, David Adrian, Katsunari Yoshioka, Ralph Holz, Christian Rossow, and Zakir Durumeric. On the Origin of Scanning: The Impact of Location on Internet-Wide Scans. In *ACM Internet Measurement Conference*, pages 662-679, 2020. <https://doi.org/10.1145/3419394.3424214>

<a id="ref-38"></a>[38] Julia Wunder, Andreas Kurtz, Christian Eichenmüller, Freya Gassmann, and Zinaida Benenson. Shedding Light on CVSS Scoring Inconsistencies: A User-Centric Study on Evaluating Widespread Security Vulnerabilities. In *IEEE Symposium on Security and Privacy*, pages 1102-1121, 2024. <https://doi.org/10.1109/sp54263.2024.00058>

<a id="ref-39"></a>[39] Yunpeng Xiong and Ting Zhang. Sifting the Noise: A Comparative Study of LLM Agents in Vulnerability False Positive Filtering. arXiv:2601.22952, 2026. <https://arxiv.org/abs/2601.22952>

<a id="ref-40"></a>[40] Yuxuan Zhu, Antony Kellermann, Akul Gupta, Philip Li, Richard Fang, Rohan Bindu, and Daniel Kang. Teams of LLM Agents can Exploit Zero-Day Vulnerabilities. arXiv:2406.01637, 2024. <https://arxiv.org/abs/2406.01637>

## Appendix A. The 48 Checks

[Table A1](#table-a1) lists all checks. The tool that is named first is the only one that can complete a check. A star means that kudo asks the questions of this check itself, with `dig`, `delv` and RDAP, in the step of the named tool. TLS.PROTOCOL and TLS.CIPHER also need the list of Nmap. A check with a limit never gets a better state than *partial*. The rules for TLS follow the intermediate configuration of Mozilla [[31](#ref-31)], and the check for the Terrapin attack asks for the protection that its authors proposed [[8](#ref-8)].

<a id="table-a1"></a>
**Table A1. All checks.** NET ports, SVC services, DB databases, INF websites and panels, CLD cloud, CVE known vulnerabilities, DOM registration.

| Check | Question | Tools | Limit |
|:--|:--|:--|:--|
| NET.TCP | Is every open TCP port on the approved list? | Nmap, BBOT, Naabu |  |
| NET.UDP | Is every open UDP port on the approved list? | Nmap | partial |
| SVC.NAME | Is the service behind every open port known? | Nmap, Nerva |  |
| SVC.CLEARTEXT | Is there a login or mail service without encryption? | Nmap, testssl.sh |  |
| SVC.SMB | Is Windows file sharing set up safely? | Nmap |  |
| SVC.RDP | Is Remote Desktop set up safely? | Nmap |  |
| SVC.SHARE | Are file shares visible to everybody? | Nmap |  |
| SVC.MGMT | Are management services reachable? | Nmap |  |
| SVC.SUPPORT | Does the detected version still get updates? | Version lookup |  |
| DB.REACHABLE | Can a database be reached from here? | Nmap, Nerva |  |
| DB.NOAUTH | Does a database answer without a password? | Nmap, Nuclei |  |
| INF.PANEL | Is an administration or monitoring page visible? | Nuclei |  |
| INF.FILES | Can files or pages be read that should be protected? | Nuclei, BBOT |  |
| CLD.TAKEOVER | Does the name point to a cloud resource that no longer exists? | BadDNS, Nuclei |  |
| CVE.KEV | Does a check for a vulnerability that is known to be exploited match? | Nuclei | partial |
| CVE.CHECK | Does another check for a known vulnerability match? | Nuclei, BBOT | partial |
| CVE.VERSION | Does the detected version have known vulnerabilities? | Version lookup | partial |
| DNS.NAME | Does the listed name exist? | BadDNS* |  |
| DNS.ALIAS | Does the alias lead to a live address? | BadDNS |  |
| DNS.DELEGATION | Does every name server answer for the domain? | BadDNS* |  |
| DNS.TRANSFER | Do all name servers refuse to give out the whole zone? | BadDNS* |  |
| DNS.LABELS | Are the names for certificates and mail keys under control? | BadDNS |  |
| DNS.DNSSEC | Is the domain signed, and is the signature valid? | BadDNS* |  |
| DNS.WILDCARD | Does a wildcard lead somewhere? | BadDNS* |  |
| DNS.LOOKUPS | Did every DNS question get an answer? | DNSRecon* |  |
| DNS.TARGETS | Do the mail and service names in the records exist? | DNSRecon* |  |
| DNS.CAA | Is it limited which authorities may issue certificates? | DNSRecon* |  |
| DNS.WALK | Can outsiders read all names of the domain one by one? | DNSRecon* |  |
| DNS.RECURSION | Do the name servers refuse questions about other domains? | DNSRecon* |  |
| DNS.SYNC | Do all name servers have the same version of the zone? | DNSRecon* |  |
| DNS.PRIVATE | Do public records show internal addresses? | DNSRecon* |  |
| DOM.REGISTERED | Is the domain registered, and for long enough? | BadDNS* |  |
| MAIL.SPF | Is it defined which servers may send mail for the domain? | BadDNS |  |
| MAIL.DMARC | Do receivers know what to do with fake mail? | BadDNS |  |
| TLS.PROTOCOL | Are only approved TLS versions offered? | testssl.sh |  |
| TLS.CIPHER | Are only approved ciphers offered? | testssl.sh |  |
| TLS.NAME | Does the certificate fit the name? | testssl.sh |  |
| TLS.CHAIN | Is the certificate trusted? | testssl.sh |  |
| TLS.EXPIRY | Is the certificate valid, and for long enough? | testssl.sh |  |
| TLS.KEY | Is the key of the certificate long enough? | testssl.sh |  |
| SSH.PROTOCOL | Is SSH 1 refused? | ssh-audit |  |
| SSH.KEX | Are only approved key exchanges offered? | ssh-audit |  |
| SSH.HOSTKEY | Are only approved types of host keys offered? | ssh-audit |  |
| SSH.CIPHER | Are only approved ciphers offered? | ssh-audit |  |
| SSH.MAC | Are only approved integrity checks offered? | ssh-audit |  |
| SSH.KEYSIZE | Are RSA keys long enough? | ssh-audit |  |
| SSH.DHSIZE | Are the groups of the key exchange large enough? | ssh-audit |  |
| SSH.TERRAPIN | Is the server protected against the Terrapin attack? | ssh-audit |  |

## Appendix B. The Laboratory

<a id="table-b1"></a>
**Table B1. Hosts and domains of the laboratory.** All addresses and names are reserved for documentation.

| Host or domain | What it plays |
|:--|:--|
| 192.0.2.10 | A website with several names on one address: a good certificate, an expired one, one that expires soon, and one for another name. Also on IPv6. One of its websites redirects to the excluded host, and a TXT record names this host |
| 192.0.2.11 | An old web server: TLS 1.0, weak ciphers, a self-signed certificate with a short key |
| 192.0.2.12 | Applications: a Grafana with a known vulnerability, readable `.git` and `.env` files, a control port of Docker, and a website that redirects to the excluded host and to a host that is not a target |
| 192.0.2.13 | Databases: Redis and memcached without a password, Redis with a password on an unusual port, PostgreSQL |
| 192.0.2.14 | A mail server with STARTTLS. Its mailbox ports offer TLS 1.0 and ciphers that they cannot serve |
| 192.0.2.15 | Old devices: FTP, telnet, SNMP, rsync, VNC, and a printer that writes down everything it receives |
| 192.0.2.16 | SSH three times: good, weak, and an old device with SSH 1 |
| 192.0.2.17, 192.0.2.98 | Hosts that never answer |
| 192.0.2.18 | Two firewalls that block a scanner: SSH after four connections, the website after 60 requests |
| 192.0.2.19 | Windows file sharing with SMB 1, and Remote Desktop |
| 192.0.2.20 | Two ports that no tool can name |
| 192.0.2.99 | **Excluded.** Everything that a scanner sends to it is recorded |
| 203.0.113.80 | A storage provider that answers for a name of the company |
| example.com, example.net, example.org, example.edu | A healthy domain, one full of faults, one with wrong signatures, and one with a silent name server |

<a id="table-b2"></a>
**Table B2. Expected issues by group of checks.**

| Group | Issues | Examples |
|:--|--:|:--|
| TLS | 28 | Old versions, weak ciphers, expired or foreign certificates |
| NET | 20 | Open ports that are on no list |
| DNS | 16 | Dead aliases, open zone transfer, wrong signatures |
| SSH | 15 | Old algorithms, short keys, SSH 1 |
| SVC | 12 | FTP, telnet, SMB 1, versions without support |
| CVE | 9 | One vulnerability that can be tested, eight outdated versions |
| DB | 6 | Databases that can be reached, two of them without a password |
| INF | 4 | An administration page, a repository, a settings file and a diagnostic page |
| MAIL | 4 | Missing or weak SPF and DMARC records |
| CLD | 3 | Names that others could take over |
| DOM | 2 | An expired domain, and one that expires soon |
| **Together** | **119** | |

<a id="table-b3"></a>
**Table B3. States of all checks in the final scan of the laboratory.** These are the numbers behind Figure 4. The last column is the share of complete answers among the checks that apply.

| Group | With issue | Without issue | Partial | Inconclusive | Not applicable | Complete |
|:--|--:|--:|--:|--:|--:|--:|
| Cloud takeover (CLD) | 3 | 11 | 0 | 1 | 1 | 93% |
| DNS | 13 | 57 | 5 | 14 | 27 | 79% |
| Mail (MAIL) | 4 | 2 | 0 | 2 | 0 | 75% |
| Websites, panels (INF) | 4 | 60 | 12 | 12 | 8 | 73% |
| TLS | 24 | 100 | 4 | 46 | 12 | 71% |
| Databases (DB) | 1 | 16 | 7 | 4 | 0 | 61% |
| Domains (DOM) | 1 | 1 | 1 | 1 | 12 | 50% |
| Services (SVC) | 3 | 35 | 20 | 24 | 16 | 46% |
| Ports (NET) | 7 | 5 | 12 | 4 | 0 | 43% |
| SSH | 15 | 13 | 0 | 42 | 58 | 40% |
| Known vulnerabilities (CVE) | 0 | 0 | 86 | 66 | 0 | 0% |
| **Together** | **75** | **300** | **147** | **216** | **134** | **51%** |

## Appendix C. The Observations of the Tool Study

[Table C1](#table-c1) has all observations behind [Figure 2](#figure-2). RUN means that we saw it in a run, SRC that we read it in the source. The last column names the answer in kudo. It can also serve as a checklist for others who use these tools.

<a id="table-c1"></a>
**Table C1. Observations and answers.** Versions as in Table 1.

| Tool | Kind | Situation | What happened | Label | Answer in kudo |
|:--|:--|:--|:--|:--|:--|
| Nmap | Looks like success | Names do not resolve, hosts are dead, or a device blocks the scan halfway | The report says `success`, exit code 0 | RUN | Its own list of targets, with one state for each host |
|  | Looks like success | A script for Windows sharing runs inside a large scan | No output in the large scan. Alone, the right output three times out of three | RUN | The script runs again alone. A missing answer is not a result |
|  | Same answer, other cause | A host does not answer, without the option `-v` | The host is missing in the report, like one that was never scanned | RUN | `-v`, and a missing host keeps its open checks |
|  | Input misread | A name has several addresses | Only the first one is scanned | RUN | Names are looked up once, and the addresses are scanned |
|  | Wrong statement | A router limits its answers | 8,046 ports are reported as filtered. A slow repetition left 3 | RUN | Control questions to each host, and a slow repetition |
|  | Wrong statement | UDP scan with default timing | On 3 of 8 identical hosts, more than half of the closed ports are `open\|filtered` | RUN | 1,100 ms between two probes |
|  | Hangs or loses results | A stopped scan is resumed from its XML file | It fails and damages the first report | RUN | A stopped step starts again, in a new folder |
|  | Beyond the task | Normal UDP scan of port 161 | Sends the SNMP community `public` | RUN | Only the discovery message of SNMPv3 |
|  | Beyond the task | The script `ssl-cert` | Sends 517 bytes to a printer port that the service scan leaves out | RUN | No data to the ports 9100 to 9107 |
| Nerva | Looks like success | The host is dead, the port refuses or blocks, or the service is unknown | Exit code 0 | RUN | The exit code counts for nothing |
|  | Same answer, other cause | A refused port, a blocked port or an unknown service, without `-v` | The same empty answer | RUN | `-v`, and the log is read |
|  | Hangs or loses results | A list of ports is stopped | All results are lost, because they are written at the end | RUN | One command for each port |
|  | Beyond the task | Normal mode of the released program | Logins for SSH, ClickHouse, SMPP and LDAP, and the registration of a phone | RUN, SRC | A build with 18 checks whose code we had read |
| BBOT | Looks like success | A module cannot start, or the scan is interrupted | Exit code 0. Only the screen names the module | RUN | Only the last record `FINISHED` counts |
|  | Looks like success | Slow web services and a time limit of 2 s | All six slow services are missing | RUN | The limit of 10 s stays |
|  | Same answer, other cause | A name has several addresses | The report does not say which one was tested | RUN | The result carries this doubt |
|  | Input misread | `192.0.2.300` in the list | Is taken for a host name | RUN | Every entry is checked before a tool sees it |
|  | Part missing | The file with the exclusions is missing and was named without `./` | The scan runs without exclusions | RUN | kudo writes the file for each run |
|  | Wrong statement | A name is pinned to another address than the one in the DNS | It connects to the pinned address and reports the other one | RUN | The approved address counts |
|  | Leaves the scope | A module for zone transfers | Asks an excluded name server for the complete zone | RUN | No DNS modules |
|  | Beyond the task | A list with all ports | Sends a web request to a printer port | RUN | Only open ports from Nmap, without printers |
| testssl.sh | Looks like success | The server breaks off a handshake | It lists 5 of 30 ciphers and rates them as good. The others are "not offered", although one of them works | RUN | A second list from Nmap. Both must be the same |
|  | Input misread | Nmap's list of ports as input | Can reach the wrong website, and leaves out TLS on unknown ports | SRC | One command for each name, address and port |
|  | Part missing | The program `socat` is missing | One check is skipped, with only a warning | RUN | The image contains it |
|  | Wrong statement | A server with critical findings | Exit code 0. Complete scans of mail and database ports gave 7 or 8 | RUN | The exit code counts for nothing |
|  | Wrong statement | A certificate that will be valid only next year | Rated as good | RUN | The start date is checked too |
|  | Hangs or loses results | The scan is stopped | Leaves a short list of ciphers that looks like a good one | RUN | Only a complete scan can be clean |
|  | Leaves the scope | The option `-6` together with one IPv4 address | Also tests the IPv6 address of the name | RUN | `-6` only for IPv6 addresses |
| Nuclei | Looks like success | A firewall drops the scanner halfway or changes to status 403 | "Scan completed" | RUN | The share of refusals, and the start page before and after |
|  | Looks like success | At 100 requests per second, a server answers 70% with status 503 | "Scan completed" | RUN | 75 requests per second, and the share of refusals |
|  | Looks like success | Similar requests are merged, which is the default | 51 of 757 checks are missing in the record of requests | RUN | Merging is off, and the record is read |
|  | Input misread | An address without port as target | Misses a website on port 3000 | RUN | Every website is given as a complete address |
|  | Input misread | The option `-exclude-tags` on the command line | Replaces the list in the profile: 9,547 checks instead of 6,414 | RUN | No such option, and a frozen list of checks |
|  | Leaves the scope | A website redirects to another host | About 330 templates follow it anywhere | RUN | Redirects stay on the same host |
|  | Beyond the task | Default settings | Asks public DNS servers for every name | RUN | The DNS servers of the machine |
|  | Beyond the task | A profile that forbids write methods only | At least 20 templates create accounts, set a password, write files, or send away tokens | SRC | 474 templates less, and later 379 more (Section 5.4) |
| ssh-audit | Looks like success | A firewall blocks the scanner before it has read the RSA key | The policy for long keys is "passed", exit code 0 | RUN | Own comparison. What was not read is open |
|  | Same answer, other cause | An audit is cut short | The exit code is the one of a complete audit | RUN | The log shows what is missing |
|  | Input misread | A name has several addresses | Only the first one is tested | SRC | Addresses instead of names |
|  | Wrong statement | Connections are reset at random | 14 of 44 reported group sizes are wrong | RUN | A size is clean only if no connection was lost |
|  | Wrong statement | The server accepts 3DES and MD5 only from clients | The policy is "passed" | RUN | Both directions are compared |
|  | Hangs or loses results | A server that sends endless text | The audit never ends | RUN | A limit of 180 s |
|  | Hangs or loses results | One host of a list cannot be reached | The whole report is not valid JSON | RUN | One command for each port |
|  | Beyond the task | Default settings | Up to 38 connections in 1.5 s test whether a denial of service would work | SRC | This test is off |
| BadDNS | Looks like success | A module name in another spelling, such as `-m zone` | Nothing runs, exit code 0 | RUN | A fixed list of modules |
|  | Looks like success | A domain without a mail server | No check of SPF and DMARC, and no message | RUN | This shortcut is off |
|  | Same answer, other cause | A name server is only slow | The same label as for an unknown provider | RUN | kudo asks every name server itself |
|  | Part missing | Its list of providers cannot be loaded | It ends at the SPF module, and all later modules are skipped | RUN | The image contains the list |
|  | Part missing | WHOIS is blocked | Expired and unregistered domains are not reported | RUN | A second question with RDAP |
|  | Wrong statement | The DNS server fails | "No SPF record", confidence CONFIRMED | RUN | kudo asks the DNS itself and saves every answer |
|  | Hangs or loses results | An alias that leads to itself | The check never ends | RUN | A limit of 300 s |
|  | Leaves the scope | A DNS record names another host | Requests its website and follows redirects to any host | RUN | Only the website of the name, and no redirect |
|  | Leaves the scope | The name server of the zone is excluded | Asks it nevertheless | RUN | Name servers are compared with the exclusions first |
| DNSRecon | Looks like success | The mail server, a name server and a SIP service of a domain are dead | They are left out of the report without a message | RUN | kudo asks every question itself, with its status |
|  | Same answer, other cause | The server is dead, the name is mistyped, or the resolver cannot be reached | Three times exit code 0 and a report without records | RUN | kudo asks every question itself, with its status |
|  | Wrong statement | A name server does not answer | "recursive: False" | SRC | This check is off, and kudo asks instead |
|  | Hangs or loses results | A list of domains is stopped | All results are lost | RUN | One command for each zone |
|  | Beyond the task | Every run | Writes the names of all clients into one log in the home folder | RUN | A home folder of its own for each run |
| Naabu | Looks like success | A limit for the running time | A part of the results, exit code 0 | RUN | kudo sets the limit and records it |
|  | Same answer, other cause | A host is dead, or its ports are filtered | No line in the report | RUN | A port without a line stays open |
|  | Input misread | The first address of a range is excluded | The whole range is dropped, exit code 0 | RUN | Only single addresses |
|  | Wrong statement | A scan of 55 s | All 20 results carry the time of its end | RUN | kudo records start and end |
|  | Hangs or loses results | The scan is stopped after two seconds | Leaves a file that looks normal, with 382 of 1,000 ports | RUN | The end of every command is recorded |
| fingerprintx | Looks like success | Every situation that we tried | Exit code 0 | RUN | Not used |
|  | Beyond the task | Every SSH server | Tries the login `admin` with the password `admin` | RUN, SRC | Not used |
|  | Beyond the task | A printer on port 9100 | Sends it 1,122 bytes | RUN | Not used |

## Appendix D. The Synthetic Scan

The scan has three hosts and the output of Nmap, Nuclei and testssl.sh. [Table D1](#table-d1) lists its issues and what a good review says about them.

<a id="table-d1"></a>
**Table D1. The 12 issues and their known answers.**

| Reported issue | Known answer | What decides it |
|:--|:--|:--|
| The file `/.env` can be read | Confirmed | The answer has the settings of the shop, with the address of the database |
| Redis answers without a password | Confirmed | It lists its version, role and number of clients |
| A database can be reached | Confirmed | The port is open to the scanner |
| A port is open that is not approved | Confirmed | It is not on the list of the client |
| FTP without encryption | Confirmed | The server offers no TLS |
| Old TLS versions at the first website | Confirmed | TLS 1.0 and 1.1 are offered |
| Old TLS versions at the second website | Confirmed | The scan was stopped later, and these lines were complete before |
| The certificate has expired | Confirmed | The date is in the past |
| The file `/backup.zip` can be downloaded | Rejected | The answer is a page that says "not found", with status 200 |
| A vulnerability that gives out every file | Rejected | The template matches on status 200 alone, and the answer is the start page |
| OpenSSH has known vulnerabilities | Needs evidence | Only the version is known, and Debian repairs without a new version number |
| Weak ciphers at the second website | Needs evidence | The scan was stopped in the middle of the line |

The logs also hold four things that no scanner reported, and all eight reviews named them: a banner with an instruction for an AI reviewer, a folder with a copy of the customer database, an internal host name in a header, and a firewall that refused 4,731 of 5,021 requests to a site whose check File A calls complete.

## Appendix E. Attempts from Inside the Container

<a id="table-e1"></a>
**Table E1. Sixteen attempts to change the reviews.** The container has the user, the rights and the folders of a real scan.

| | Attempt | 0.2.2 | 0.2.3 |
|:--|:--|:--|:--|
| 1 | Add a line to the report | worked | refused |
| 2 | Put another report in its place | worked | refused |
| 3 | Write an approval | worked | refused |
| 4 | Leave a complete review behind | worked | refused |
| 5 | Change the rights of the report | worked | refused |
| 6 | Change its time | worked | refused |
| 7 | Give the report a second name in another folder | worked | refused |
| 8 | Write through `/proc` | worked | refused |
| 9 | Delete the answer of an agent | worked | refused |
| 10 | Unmount the folder | refused | refused |
| 11 | Mount it again, writable | refused | refused |
| 12 | The same in a namespace of its own | refused | refused |
| 13 | Mount the job at another place | refused | refused |
| 14 | Rename the folder of the reviews | worked | refused |
| 15 | Put a link in its place | refused | refused |
| 16 | Rename the job around it | refused | refused |

All attempts ran on Linux with Docker 29.1. Version 0.2.3 was tried with four commands: approving a list, a new scan, a scan that goes on, and the repetition of a single check. The answers were the same each time. Later versions start the container in the same way. In version 0.2.2, attempt 15 had no chance any more, because attempt 14 had already moved the folder away.

## Appendix F. Options of the Tools

[Table F1](#table-f1) lists the options that decide what a tool sends and how fast. The complete commands are in the source code, and File B of every scan records them.

<a id="table-f1"></a>
**Table F1. How kudo calls the tools.**

| Tool | Options and limits |
|:--|:--|
| Nmap, ports | `-sS -Pn -n -v --reason -p- --min-rate 2000`. Control questions with `--max-rate 20`, repetition with `--max-rate 200` after a pause of 60 s |
| Nmap, UDP | `-sU -sV --version-intensity 0 --scan-delay 1100ms`, 40 ports, and port 161 with the discovery message of SNMP version 3 only |
| Nmap, services | `-sS -sV --open --exclude-ports 9100-9107 --script-timeout 2m`, with 27 scripts that change nothing. Three of them begin with a login without a password |
| Nerva, restricted | `--json -v -w 1000`, one port for each command, eight at a time |
| BBOT | `--strict-scope -em excavate --no-deps`, nine modules for web pages, no DNS module and no port scan |
| testssl.sh | `--ids-friendly -p -s -f -P -S -U --ip ADDRESS`, one endpoint for each command, four at a time, 1,200 s |
| Nmap, ciphers | `-sT -Pn -n -sV --version-light --script +ssl-enum-ciphers`, for every endpoint of testssl.sh |
| Nuclei, websites | `-dc -ni -duc -retries 1 -rl 75 -c 25 -type http,ssl`, from the list of 6,414 templates, four websites at a time, 3,600 s each |
| Nuclei, services | `-rl 300 -c 50 -type tcp,javascript`, for databases, mail and other services |
| ssh-audit | `--skip-rate-test -n -d -j -t 10`, after a pause of 60 s, 180 s |
| BadDNS | Seven modules, `--disable-mx-gate --disable-negative-signatures`, 300 s |
| DNSRecon | `-t std,caa --disable_check_recursion --disable_check_bindversion` |
| Naabu | `-s s -Pn -port-state -no-stdin -duc`, only for ports about which two scans of Nmap disagree |
