---
title: "OctLurk and SilkLurk: what public rules catch and miss"
date: 2026-12-31
type: backlog
description: 27 behaviors from Kaspersky Securelist, replayed against public Sigma rules. Nine without an alerting rule.
reports:
  - 2026-07-30-securelist-octlurk-and-silklurk-newly-identified-tailored-backdoors-in
programs:
  - schtasks.exe
  - reg.exe
  - wevtutil.exe
  - powershell.exe
  - wmic.exe
  - ipconfig.exe
  - findstr.exe
  - netsh.exe
  - netstat.exe
  - cmd.exe
assisted: false
sigma: 7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8
---

Kaspersky Securelist published [OctLurk and SilkLurk: newly identified tailored backdoors in cyber-espionage campaign in Central Asia](https://securelist.com/octlurk-silklurk-backdoors-central-asia/120840/) on July 30, 2026. It is worth returning to, because the rules have not caught up with all of it. HuntDeck found 27 behaviors in it that can be tested, and replayed them against 2,358 public Sigma rules. Of those, seven trigger an alerting rule, one triggers only a low-level or hunting rule, eight trigger nothing and 11 are everyday commands that no rule should alert on.

## What was reported

In the publisher's words:

> Our experts discovered OctLurk and SilkLurk, backdoors operating primarily in memory, targeting Central Asia. They inject plugins to launch shells, scan networks, dump credentials, and keylogging.

## What public rules miss

Four of the seven are below. The full list is on the [evidence page](https://huntdeck.tech/reports/2026-07-30-securelist-octlurk-and-silklurk-newly-identified-tailored-backdoors-in/).

### schtasks /query

```text
schtasks /query /fo LIST /v | findstr "TaskName> Status> 'Task To Run'> 'Run As User'>"
```

No rule in the public set fires on this as reported. The nearest rule is [Delete All Scheduled Tasks](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_schtasks_delete_all.yml) ([KQL](https://huntdeck.tech/rules/?q=220457c1-1c9f-4c2e-afe6-9598926222c1)) by Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain all of `-delete` and `-tn \*`, which the reported text lacks.

**Baseline.** Software updaters and management tools create tasks in volume, usually with a consistent name and a signed binary as the action. It ran on four of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Tasks that run as SYSTEM from ProgramData, Temp or a user profile, a create followed by a run and a delete within minutes, and vendor-style names whose action is not that vendor's binary.

**Where to look.** You need process creation with the full command line: Security event 4688, with "Include command line in process creation events" enabled; Sysmon event 1; Defender XDR DeviceProcessEvents. Event 4688 omits the command line by default. Confirm the policy before reading an empty result as good news. Strings worth searching together: `schtasks`, `TaskName> Status> 'Task To Run'> 'Run As User'>` and `findstr`.

Published content on the same behavior, matched by text and not evaluated here:

- Microsoft KQL hunt: [sql-server-abuse](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Execution/sql-server-abuse.yaml), which also names `findstr`
- Microsoft KQL rule: [Rename System Utilities](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/RenameSystemUtilities.yaml), which also names `findstr`
- Splunk rule: [Windows Suspicious Child Process Spawned From WebServer](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_suspicious_child_process_spawned_from_webserver.yml), which also names `findstr`

### reg query HKLM

```text
reg query HKLM /s /f "ProfileImagePath" /t REG_EXPAND_SZ
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Enumeration for Credentials in Registry](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_reg_enumeration_for_credentials_in_registry.yml) ([KQL](https://huntdeck.tech/rules/?q=e0b0c2ab-3d52-46d9-8cb7-049dc775fbd1)) by frack113. It wants the command line to contain `REG_SZ`, which the reported text lacks.

**Baseline.** Logon scripts and installers. It ran on six of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Hive exports, edits to Run keys or security product settings, and anything started from a web server or database process.

**Where to look.** Same telemetry as above. Strings worth searching together: `reg`, `ProfileImagePath` and `REG_EXPAND_SZ`.

### wevtutil security

```text
wevtutil gl Security /f:xml
wevtutil gl "Windows PowerShell" /f:xml
wevtutil gli "Windows PowerShell"
```

No rule in the public set fires on any of these. The nearest rule is [Potentially Suspicious EventLog Recon Activity Using Log Query Utilities](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.yml) ([KQL](https://huntdeck.tech/rules/?q=beaa66d6-aa1b-4e3c-80f5-e0145369bfaf)) by Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain all of `Win32_NTLogEvent` and `Select`, which the reported text lacks.

**Baseline.** Log collection agents and support scripts that query or export logs. It ran on five of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** A clear operation. Windows records it as event 1102 for the Security log and 104 for others, so the act itself leaves a trace.

**Where to look.** Same telemetry as above. Strings worth searching together: `wevtutil`, `Security` and `/f:xml`.

### wevtutil system

```text
wevtutil gl System /f:xml
```

No rule in the public set fires on this as reported. The nearest rule is [Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) ([KQL](https://huntdeck.tech/rules/?q=cc36992a-4671-4f21-a91d-6c2b72a2edf5)) by Ecco. It wants the command line to contain `clear-log`, `set-log`, `lfn:` or another string from its list, and the reported text does not.

**Baseline.** Log collection agents and support scripts that query or export logs. It ran on five of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** A clear operation. Windows records it as event 1102 for the Security log and 104 for others, so the act itself leaves a trace.

**Where to look.** Same telemetry as above. Strings worth searching together: `wevtutil`, `System` and `/f:xml`.

## What public rules catch

Check that these are deployed before spending time on the gaps.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" /s` and one similar | [Reg Add Suspicious Paths](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_reg_susp_paths.yml) | [KQL](https://huntdeck.tech/rules/?q=b7e2a8d4-74bb-4b78-adc9-3f92af2d4829) | high | 2022-08-19 |
| `netstat -ano \| findstr ESTABLISHED` and two similar | [Recon Command Output Piped To Findstr.EXE](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_findstr_recon_pipe_output.yml) | [KQL](https://huntdeck.tech/rules/?q=ccb5742c-c248-4982-8c5c-5571b9275ad3) | medium | 2023-07-06 |
| `wevtutil qe Security /f:text /c:5 /rd:true /q:"*[System[(EventID=4624)]] and ...` | [Potentially Suspicious EventLog Recon Activity Using Log Query Utilities](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=beaa66d6-aa1b-4e3c-80f5-e0145369bfaf) | medium | 2022-09-09 |
| `WMIC /Node:localhost /Namespace:\root\SecurityCenter2 Path AntiVirusProduct ...` | [Potential Product Class Reconnaissance Via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8/rules/windows/process_creation/proc_creation_win_wmic_recon_product_class.yml) | [KQL](https://huntdeck.tech/rules/?q=e568650b-5dcd-4658-8f34-ded0b1e13992) | medium | 2023-02-14 |

The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.

## Everyday commands

The report also shows `ipconfig /displaydns`, `findstr /i /c:"explorer.exe"`, `netsh interface ipv4 show interfaces` and `powershell "Get-WmiObject -Class Win32_BIOS | Format-list"` among others. Administrators run commands like these all day, so a rule on them would drown the queue. They help once a host is already suspect.

ATT&CK techniques taken from the tags on the matching Sigma rules: [T1047](https://attack.mitre.org/techniques/T1047/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1087](https://attack.mitre.org/techniques/T1087/), [T1112](https://attack.mitre.org/techniques/T1112/), [T1552](https://attack.mitre.org/techniques/T1552/), [T1685](https://attack.mitre.org/techniques/T1685/).

## Limits

A miss means no rule in the public Sigma set fires on the text as reported. Commercial content and private rules are outside the test.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 7421f5e](https://github.com/SigmaHQ/sigma/tree/7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
