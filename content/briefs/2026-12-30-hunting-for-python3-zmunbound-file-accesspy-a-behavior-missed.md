---
title: Hunting for python3 zmunbound_file_access.py, a behavior missed by public Sigma rules
date: 2026-12-30
type: backlog
description: 12 behaviors from Rapid7, replayed against public Sigma rules. Ten without an alerting rule.
reports:
  - 2026-12-17-rapid7-four-roads-to-root-local-privilege-escalation-in-zimbra-part
programs:
  - python3
  - chown
  - cp
  - sudo
  - sh
  - chmod
assisted: false
sigma: 7e5653f48a85fd2e12f79f2ead7451776e49dce0
---

Rapid7 published [Four Roads to Root: Local Privilege Escalation in Zimbra (Part 4)](https://www.rapid7.com/blog/post/ve-zimbra-privilege-escalation-and-email-to-root-part-4) on December 17, 2026. Time has passed since then and part of it still has no public rule. It quotes 12 commands, scripts and registry paths. HuntDeck replayed each one against 2,358 public Sigma rules. Of those, two trigger an alerting rule and ten trigger nothing.

## What was reported

In the publisher's words:

> OverviewRapid7 reported more than 80 vulnerabilities during its assessment of Zimbra Collaboration Suite (ZCS). Part 1 covered account compromise, email impersonation and unauthorized mailbox access, while Part 2 followed malicious email into the signed-in web client.

## What public rules miss

Four of the six are below. The full list is on the [evidence page](https://huntdeck.tech/reports/2026-12-17-rapid7-four-roads-to-root-local-privilege-escalation-in-zimbra-part/).

### python3 zmunbound_file_access.py

```text
python3 pocs/CVE-2026-93640/zmunbound_file_access.py --read /etc/shadow --output recovered-shadow --raw-errors
python3 pocs/CVE-2026-93640/zmunbound_file_access.py --append /etc/nologin
python3 pocs/CVE-2026-50056/zmmailboxdmgr_jvm_lpe.py --exploit
python3 pocs/CVE-2026-50057/postfix_sudo_lpe.py --exploit
```

No rule in the public set fires on any of these. [Linux Suspicious Child Process from Node.js - React2Shell](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_lnx_exploit_cve_2025_55182_susp_nodejs_server_child_process.yml) would, but only under a specific parent process that the report does not name. The nearest rule is [Python Reverse Shell Execution Via PTY And Socket Modules](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/linux/process_creation/proc_creation_lnx_python_reverse_shell.yml) ([KQL](https://huntdeck.tech/rules/?q=32e62bc7-3de0-4bb1-90af-532978fe42c0)) by @d4ns4n_, Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain all of `.connect`, `import` and `socket` and more, which the reported text lacks.

**Baseline.** System tooling, automation and data work.

**Worth a look.** Scripts in temporary directories, inline code, and offensive tool names in the arguments.

**Where to look.** You need process execution with arguments: auditd EXECVE records; Sysmon for Linux event 1; Defender XDR DeviceProcessEvents. Shell builtins start no process. If the command runs inside an existing shell, only shell history or file changes will show it. Strings worth searching together: `python3`, `recovered-shadow` and `--raw-errors`.

Published content on the same behavior, matched by text and not evaluated here:

- Elastic rule: [Suspicious Command Execution via Web Server](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_webserver_suspicious_command_execution.toml), which also names `etc/shadow`

### chown

```text
chown root:root /tmp/rootbash
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Setuid and Setgid](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/linux/process_creation/proc_creation_lnx_setgid_setuid.yml) ([KQL](https://huntdeck.tech/rules/?q=c21c4eaa-ba2e-419a-92b2-8371703cbe21)) by Ömer Günal. It wants the command line to contain `chmod u+s` or `chmod g+s`, and the reported text does not.

**Where to look.** Same telemetry as above. Strings worth searching together: `chown`, `/tmp/rootbash` and `root:root`.

### cp

```text
cp /bin/bash /tmp/rootbash
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Copy Passwd Or Shadow From TMP Path](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/linux/process_creation/proc_creation_lnx_cp_passwd_or_shadow_tmp.yml) ([KQL](https://huntdeck.tech/rules/?q=fa4aaed5-4fe0-498d-bbc0-08e3346387ba)) by Joseliyo Sanchez. It wants the command line to contain `passwd` or `shadow`, and the reported text does not.

**Where to look.** Same telemetry as above. Strings worth searching together: `cp`, `/tmp/rootbash` and `/bin/bash`.

### sudo attackers

```text
sudo /opt/zimbra/libexec/zmunbound -c /tmp/read.conf 2>&1 # [2] select the attacker's configuration
```

Tested against 2,358 rules, this triggers none of them.

**Where to look.** Same telemetry as above. Strings worth searching together: `sudo`, `/opt/zimbra/libexec/zmunbound` and `/tmp/read.conf`.

Published content on the same behavior, matched by text and not evaluated here:

- HEARTH hunt: [H400: Users are trained to type their password when sudo asks for it, and a shell alias can ask in sudo's voice....](https://github.com/THORCollective/HEARTH/blob/main/Flames/H400.md), which also names `attackers` and `configuration`
- HEARTH hunt: [H291: A competent operator does not truncate `/var/log/secure`. A zero-length auth log on a running host is an...](https://github.com/THORCollective/HEARTH/blob/main/Flames/H291.md), which also names `attackers` and `configuration`

## What public rules catch

Check that these are deployed before spending time on the gaps.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `chmod 4755 /tmp/rootbash` and one similar | [Chmod Targeting Sensitive Directories](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/linux/process_creation/proc_creation_lnx_chmod_targeting_sensitive_directories.yml) | [KQL](https://huntdeck.tech/rules/?q=6419afd1-3742-47a5-a7e6-b50386cd15f8) | medium | 2022-06-03 |

The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.

ATT&CK techniques taken from the tags on the matching Sigma rules: [T1222.002](https://attack.mitre.org/techniques/T1222/002/).

## Limits

A match means the rule logic is true for the text in the report. It does not mean the rule is deployed, tuned or enabled where you work.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
