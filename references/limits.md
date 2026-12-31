# What kudo does not do, and what it cannot see

Tell the user the points that matter for their job. A check that did not run is "not assessed". That is never the same as "no problem".

## By design

- **No lists of passwords and no denial of service.** kudo does not see what is only visible after a login, such as shares of Windows or the settings of an SSH server.
- **Some checks use a known hole to see whether it is there.** They come from Nuclei. They only look: they open a page past its login, or read a file such as `/etc/passwd` through a hole. So the written permission of the owner has to cover attempts to use known holes.
- **44 checks open a session without a password, or begin to.** They ask PostgreSQL, TiDB, ClickHouse, ZooKeeper, MQTT, LDAP, VNC, X11, Windows shares and a few others whether they let everybody in. The checks for SSH ask which kinds of login the server offers. That question is itself a login try without a password, and the log of the server can show it as a failed one. Three scripts of Nmap do the same for iSCSI, LDAP and Remote Desktop, and curl logs in to FTP as a guest and reads the list of files. `--no-login` leaves all of them out, for clients that forbid every login. Then nobody knows whether these services are open to everybody, and the results say so. ssh-audit still tests the encryption of SSH, because it never gets as far as a login. To recognise a service, the scanners still greet it, which for LDAP, MQTT and a few other protocols is a connection without a name.
- **Versions before 0.2.7 had harmful checks.** On a server that has exactly their hole, `CVE-2020-36333` wipes the database of a WordPress site, `CVE-2016-7552` deletes a file of a Trend Micro appliance, and `CVE-2024-5910` resets the password of an administrator. 379 checks have left the list since then: everything that can change or start something, runs code, gets in as somebody else, could overload a server, or contacts others. Two readers went through all checks that do more than fetch the start page or a plain file, and a third search followed. A rare exception is still possible. Do not use an older version.
- **Not every known hole.** The safe list of Nuclei runs about one in five of its CVE checks, because the others could change something, need a login or belong to web applications. Heartbleed, CCS, Ticketbleed and ROBOT are never tested, because their tests use the hole. EternalBlue and BlueKeep are not tested either. Ask the owner for the patch level of Windows.
- **Versions before 0.2.8 kept five things to themselves.** They could call a result clean although nobody had looked: known weaknesses of TLS, remote control programs such as TeamViewer, services over UDP, FTP without a password, and other websites on the same address. `kudo judge JOB/RUN` applies the new rules to the saved files of an older scan and contacts nobody. Only a new scan asks FTP and the name servers.
- **No tests of web applications.** Injection, cross-site scripting, broken access control and logic errors need another kind of test.
- **A version number is only a hint.** Vendors fix holes without a new version. Such a report stays an open question until the owner names the installed package. For the same reason, the checks for known vulnerabilities are never shown as complete.
- **No new hosts.** kudo scans what is on the list. Other names that it comes across are reported, not scanned.

## What stays open

| Situation | What happens |
|---|---|
| A firewall blocks the scanner partway | kudo asks some ports again. What is silent then is only partly known. Scan again from another address |
| A website refuses most requests, or answers everything in the same way | Its checks are open, with the reason |
| A host answers on more than 1,000 ports | Usually a firewall that answers for everything. kudo notes it and runs no other tool there |
| Printers | Ports 9100 to 9107 get no data, because real printers would print it |
| Services on IPv6 | Some checks run only for IPv4. In Docker Desktop on a Mac, IPv6 targets usually cannot be reached |
| Remote Desktop | Its TLS settings stay open. kudo says whether Network Level Authentication is required |
| Programs that nobody can name | They are listed as open questions for the owner |
| Services that kudo has no rule for | Nmap knows more than 2,700 names, and kudo has a rule for about 440 of them. For every other one, the results say that a person has to decide |
| Services over UDP | kudo asks 41 usual ports. What answers there is judged, but no tool tests the settings of a VPN server. A TFTP server can only be seen without a NAT between, so not from Docker Desktop |
| Other websites on the same address | kudo tests the names on the list. Other names from certificates and redirects are listed and not tested |
| Names that change their address during the scan | kudo stays at the approved addresses, and says so at the end |

## About the review

- It was measured on an invented scan with known answers: in eight reviews, all 96 decisions were right. Seven of them were done by Claude and one by Codex. A real scan is larger and less clear. The approval of a person is the safety net.
- Two reviews can rate the same issue differently by one level.
- The agents can write an explanation that sounds right and is not. kudo checks the IDs, the evidence and the numbers, but not every sentence. Read the texts before you approve them.
- The final approval is a name that somebody typed. It is no signature.
- A text in the logs can try to instruct an agent. kudo looks for such texts and reports them, and the agents know that they must not follow them. In Claude Code, they could do little: they only read, and only the files of their task. In other programs, an agent can have a shell and the network.
- **kudo masks the secrets that it recognises,** such as passwords behind a name, keys, tokens and hashes. It cannot recognise all of them, and it does not mask personal data. So the AI service can get some of it, and the consent of the client has to cover that.

## About the machine

- While a scan runs, every account on the machine can see the targets in the list of running programs. Scan from a machine on which only you have an account.
- The scanners read what strangers send. They run in a container that sees only the folder of this one job and has no rights on the machine, except for raw network packets. In this folder it can write only where a scan writes. So a scanner that has been taken over could change the lists and the results of this job, also those of earlier scans, but no review, no report and no approval of a finding. On Linux, the container uses the network of the machine, so such a scanner could also reach services that listen only there. Some scanners contain parts with known holes that have no fix yet. Keep the skill up to date, and scan from a machine that has no other tasks.
- The guard in Claude Code asks before a scan, keeps the original output closed, and lets only kudo change its results. It stops mistakes and simple tricks. It is no sandbox. It recognises a job in the folder `engagements`. In another folder, named with `--folder`, it protects only names that kudo itself gives, such as `R-20261228-01`. Other programs have no guard: there, only the instructions of the skill ask the user first.

## How long it takes

A scan with 14 addresses and 39 websites took 44 minutes. Nuclei needs about three minutes for each website, four at a time, so 100 websites take more than an hour. `--quick` shortens only the port scan. A review of a small scan takes about half an hour.
