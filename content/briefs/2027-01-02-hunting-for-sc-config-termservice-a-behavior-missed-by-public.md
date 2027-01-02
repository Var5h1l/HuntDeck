---
title: Hunting for sc config TermService, a behavior missed by public Sigma rules
date: 2027-01-02
type: backlog
description: 31 behaviors from The DFIR Report, replayed against public Sigma rules. 12 without an alerting rule.
reports:
  - 2021-11-15-dfir-report-exchange-exploit-leads-to-domain-wide-ransomware
programs:
  - sc.exe
  - schtasks.exe
  - net.exe
  - powershell.exe
  - reg.exe
  - netsh.exe
  - cmd.exe
assisted: false
sigma: 86223ef5ee00a64404d07253280f726a5ec75d73
---

The DFIR Report published [Exchange Exploit Leads to Domain Wide Ransomware](https://thedfirreport.com/2021/11/15/exchange-exploit-leads-to-domain-wide-ransomware/) on November 15, 2021. Time has passed since then and part of it still has no public rule. It quotes 31 commands, scripts and registry paths. HuntDeck replayed each one against 2,358 public Sigma rules. Of those, 16 trigger an alerting rule, four trigger only low-level or hunting rules, eight trigger nothing and three are everyday commands that no rule should alert on.

## What was reported

In the publisher's words:

> In late September 2021, we observed an intrusion in which initial access was gained by the threat actor exploiting multiple vulnerabilities in Microsoft Exchange.

## What public rules miss

Four of the 11 are below. The full list is on the [evidence page](https://huntdeck.tech/reports/2021-11-15-dfir-report-exchange-exploit-leads-to-domain-wide-ransomware/).

### sc config TermService

```text
sc config TermService start= auto
```

No rule in the public set fires on this as reported. The nearest rule is [Interesting Service Enumeration Via Sc.EXE](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_sc_query_interesting_services.yml) ([KQL](https://huntdeck.tech/rules/?q=e83e8899-c9b2-483b-b355-5decc942b959)) by Swachchhanda Shrawan Poudel. It wants the command line to contain `query`, and the reported text does not. HuntDeck has it from two reports, the first from November 15, 2021.

**Baseline.** Installers and administrators managing services by name. It ran on four of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** A new service whose binary sits in a user-writable path, or a stop and disable aimed at security tooling. Queries against security services are often the step before that.

**Where to look.** You need process creation with the full command line: Security event 4688, with "Include command line in process creation events" enabled; Sysmon event 1; Defender XDR DeviceProcessEvents. Event 4688 omits the command line by default. Confirm the policy before reading an empty result as good news. Strings worth searching together: `sc`, `TermService` and `config`.

### schtasks /Delete

```text
schtasks.exe /Delete /tn "\Microsoft\Windows\Maintenance\CacheTask"
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Delete Important Scheduled Task](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_schtasks_delete.yml) ([KQL](https://huntdeck.tech/rules/?q=dbc1f800-0fe0-4bc0-9c66-292c2abe3f78)) by Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain `\Windows\UpdateOrchestrator\`, `\Windows\Windows Defender\`, `\Windows\SystemRestore\SR` or another string from its list, and the reported text does not.

**Baseline.** Software updaters and management tools create tasks in volume, usually with a consistent name and a signed binary as the action. It ran on four of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Tasks that run as SYSTEM from ProgramData, Temp or a user profile, a create followed by a run and a delete within minutes, and vendor-style names whose action is not that vendor's binary.

**Where to look.** Same telemetry as above. Strings worth searching together: `schtasks.exe`, `Maintenance\CacheTask` and `/Delete`.

### schtasks /End

```text
schtasks.exe /End /tn "\Microsoft\Windows\Maintenance\CacheTask"
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Delete All Scheduled Tasks](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_schtasks_delete_all.yml) ([KQL](https://huntdeck.tech/rules/?q=220457c1-1c9f-4c2e-afe6-9598926222c1)) by Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain all of `-delete` and `-tn \*`, which the reported text lacks.

**Baseline.** Software updaters and management tools create tasks in volume, usually with a consistent name and a signed binary as the action. It ran on four of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Tasks that run as SYSTEM from ProgramData, Temp or a user profile, a create followed by a run and a delete within minutes, and vendor-style names whose action is not that vendor's binary.

**Where to look.** Same telemetry as above. Strings worth searching together: `schtasks.exe`, `Maintenance\CacheTask` and `/End`.

### schtasks /Run

```text
schtasks.exe /Run /tn "\Microsoft\Windows\Maintenance\CacheTask"
```

No rule in the public set fires on this as reported. The nearest rule is [Potential Persistence Via Microsoft Compatibility Appraiser](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_schtasks_persistence_windows_telemetry.yml) ([KQL](https://huntdeck.tech/rules/?q=f548a603-c9f2-4c89-b511-b089f7e94549)) by Sreeman. It wants the command line to contain `\Application Experience\Microsoft Compatibility Appraiser`, which the reported text lacks.

**Baseline.** Software updaters and management tools create tasks in volume, usually with a consistent name and a signed binary as the action. It ran on four of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Tasks that run as SYSTEM from ProgramData, Temp or a user profile, a create followed by a run and a delete within minutes, and vendor-style names whose action is not that vendor's binary.

**Where to look.** Same telemetry as above. Strings worth searching together: `schtasks.exe`, `Maintenance\CacheTask` and `/Run`.

## What public rules catch

Check that these are deployed before spending time on the gaps.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSCo ...` and two similar | [Potential Tampering With RDP Related Registry Keys Via Reg.EXE](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_reg_rdp_keys_tamper.yml) | [KQL](https://huntdeck.tech/rules/?q=0d5675be-bc88-4172-86d3-1e96a4476536) | high | 2022-02-12 |
| `netsh advfirewall firewall add rule name="Terminal Server" dir=in action=all ...` | [New Firewall Rule Added Via Netsh.EXE](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_netsh_fw_add_rule.yml) | [KQL](https://huntdeck.tech/rules/?q=cd5cfd80-aa5f-44c0-9c20-108c4ae12e3c) | medium | 2019-01-29 |
| `REG ADD HKLM\SOFTWARE\Policies\Microsoft\FVE /v EnableBDEWithNoTPM /t REG_DW ...` and six similar | [Suspicious Reg Add BitLocker](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_reg_bitlocker.yml) | [KQL](https://huntdeck.tech/rules/?q=0e0255bf-2548-47b8-9582-c0955c9283f5) | high | 2021-11-15 |
| `"powershell.exe" /c echo y \| plink.exe -N -T -R 0.0.0.0:1251:127.0.0.1:3389 ...` | [Renamed Plink Execution](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_renamed_plink.yml) | [KQL](https://huntdeck.tech/rules/?q=1c12727d-02bf-45ff-a9f3-d49806a3cf43) | high | 2022-06-06 |
| `"powershell.exe" /c net localgroup Administrators /Add DefaultAccount` | [User Added to Local Administrators Group](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_susp_add_user_local_admin_group.yml) | [KQL](https://huntdeck.tech/rules/?q=ad720b90-25ad-43ff-9b5e-5c841facc8e5) | medium | 2022-08-12 |
| `"powershell.exe" /c net localgroup "Remote Desktop Users" /Add DefaultAccount` | [New User Created Via Net.EXE](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_net_user_add.yml) | [KQL](https://huntdeck.tech/rules/?q=cd219ff3-fa99-45d4-8380-a7d15116c6dc) | medium | 2018-10-30 |
| `"powershell.exe" /c net user DefaultAccount /active:yes` and one similar | [Suspicious Manipulation Of Default Accounts Via Net.EXE](https://github.com/SigmaHQ/sigma/blob/86223ef5ee00a64404d07253280f726a5ec75d73/rules/windows/process_creation/proc_creation_win_net_user_default_accounts_manipulation.yml) | [KQL](https://huntdeck.tech/rules/?q=5b768e71-86f2-4879-b448-81061cbae951) | high | 2022-09-01 |

The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.

## Everyday commands

The report also shows `sc config eventlog start= auto`, `cmd /c del "C:\Users\REDACTED\Desktop\setup.bat"` and `cmd /c del "C:\Windows\setup.bat"`. Nothing fires on commands like these, and an alert would be noise. Their use is in the timeline: who ran them, from where, and what came next.

## Queries from the publisher

The report includes one query written by The DFIR Report. Take it from [the source](https://thedfirreport.com/2021/11/15/exchange-exploit-leads-to-domain-wide-ransomware/), where any later correction will appear.

- YARA: Yara

ATT&CK techniques cited by the report: [T1190](https://attack.mitre.org/techniques/T1190/), [T1003](https://attack.mitre.org/techniques/T1003/), [T1046](https://attack.mitre.org/techniques/T1046/), [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1098](https://attack.mitre.org/techniques/T1098/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1572](https://attack.mitre.org/techniques/T1572/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1036.005](https://attack.mitre.org/techniques/T1036/005/), [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1486](https://attack.mitre.org/techniques/T1486/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/).

## Limits

A miss means no rule in the public Sigma set fires on the text as reported. Commercial content and private rules are outside the test.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 86223ef](https://github.com/SigmaHQ/sigma/tree/86223ef5ee00a64404d07253280f726a5ec75d73). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
