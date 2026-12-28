---
title: "From a Single Click: what public rules catch and miss"
date: 2026-12-28
type: backlog
description: 44 behaviors from The DFIR Report, replayed against public Sigma rules. 18 without an alerting rule.
reports:
  - 2025-09-29-dfir-report-from-a-single-click-how-lunar-spider-enabled-a-near-two-month
programs:
  - 7z.exe
  - attrib.exe
  - icacls.exe
  - net.exe
  - notepad.exe
  - rundll32.exe
  - powershell.exe
  - adfind.exe
  - nltest.exe
  - quser.exe
  - whoami.exe
  - reg.exe
  - wmic.exe
  - cmd.exe
assisted: false
sigma: 7e5653f48a85fd2e12f79f2ead7451776e49dce0
---

The DFIR Report published [From a Single Click: How Lunar Spider Enabled a Near Two-Month Intrusion](https://thedfirreport.com/2025/09/29/from-a-single-click-how-lunar-spider-enabled-a-near-two-month-intrusion/) on September 29, 2025. It is worth returning to, because the rules have not caught up with all of it. HuntDeck found 44 behaviors in it that can be tested, and replayed them against 2,358 public Sigma rules. Of those, 25 trigger an alerting rule, eight trigger only low-level or hunting rules, eight trigger nothing, one is an everyday command that no rule should alert on and two depend on detail the report leaves out.

## What was reported

In the publisher's words:

> The intrusion began with a Lunar Spider linked JavaScript file disguised as a tax form that downloaded and executed Brute Ratel via a MSI installer. Multiple types of malware were deployed across the intrusion, including Latrodectus, Brute Ratel C4, Cobalt Strike, BackConnect, and a custom .NET backdoor.

## What public rules miss

Four of the 15 are below. The full list is on the [evidence page](https://huntdeck.tech/reports/2025-09-29-dfir-report-from-a-single-click-how-lunar-spider-enabled-a-near-two-month/).

### 7z adflogs.zip

```text
"7z.exe" a -mx1 -r0 adflogs.zip adflogs
```

Tested against 2,358 rules, this triggers none of them. The nearest rule is [Compress Data and Lock With Password for Exfiltration With 7-ZIP](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_7zip_password_compression.yml) ([KQL](https://huntdeck.tech/rules/?q=9fbf5927-5261-4284-a71d-f681029ea574)) by frack113. It wants the command line to contain `-p`, and the reported text does not.

**Baseline.** Users and backup scripts compressing their own files. It ran on one of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** An archive built from a file share or from discovery output, by an account that does not own the data, shortly before an outbound transfer.

**Where to look.** You need process creation with the full command line: Security event 4688, with "Include command line in process creation events" enabled; Sysmon event 1; Defender XDR DeviceProcessEvents. Event 4688 omits the command line by default. Confirm the policy before reading an empty result as good news. Strings worth searching together: `7z.exe`, `adflogs.zip` and `adflogs`.

### attrib

```text
attrib %USERPROFILE%\Pictures\*.*
attrib %USERPROFILE%\Pictures\ad_users.txt
```

No rule in the public set fires on any of these. The nearest rule is [HackTool - Jlaive In-Memory Assembly Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_hktl_jlaive_batch_execution.yml) ([KQL](https://huntdeck.tech/rules/?q=0a99eb3e-1617-41bd-b095-13dc767f3def)) by Jose Luis Sanchez Martinez. It wants the command line to contain `.bat.exe`, which the reported text lacks.

**Baseline.** Rare on workstations outside old logon scripts.

**Worth a look.** Hidden and system attributes set on files in a user profile, ProgramData or Public.

### icacls ad_users.txt

```text
icacls "C:\Users\<username>\Pictures\ad_users.txt" /reset /T
```

No rule in the public set fires on this as reported. The nearest rule is [Use Icacls to Hide File to Everyone](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_icacls_deny.yml) ([KQL](https://huntdeck.tech/rules/?q=4ae81040-fc1c-4249-bfa3-938d260214d9)) by frack113. It wants the command line to contain all of `\*S-1-1-0:` and `-deny`, which the reported text lacks.

**Baseline.** Installers and administrators setting permissions on application folders. It ran on two of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Permissions granted to everyone across a whole drive, or ownership changed on files that an intruder has just collected.

**Where to look.** Same telemetry as above. Strings worth searching together: `icacls`, `Pictures\ad_users.txt` and `/reset`.

### net user

```text
net user <user> /domain
```

This one is conditional. [Suspicious SYSTEM User Process Creation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.yml) ([KQL](https://huntdeck.tech/rules/?q=2617e7ed-adb7-40ba-b0f3-8f9945fe6c09)) by Florian Roth (Nextron Systems) may fire, but the answer turns on the integrity level and the account, which the report does not give. HuntDeck has it from five reports, the first from June 12, 2023.

**Baseline.** Drive mappings in logon scripts and help desk work. It ran on three of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Several account, group and domain queries from one session within a few minutes, or group membership changes made from a host that is not used for administration.

**Where to look.** Same telemetry as above. Strings worth searching together: `net`, `/domain` and `user`.

## What public rules catch

Check that these are deployed before spending time on the gaps.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `adfind.exe -f "(objectcategory=organizationalUnit)" > ad_ous.txt` and ten similar | [PUA - AdFind Suspicious Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.yml) | [KQL](https://huntdeck.tech/rules/?q=9a132afa-654e-11eb-ae93-0242ac130002) | high | 2021-02-02 |
| `net group "Domain admins" /DOMAIN` | [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=d95de845-b83c-4a9a-8a6a-4fc802ebf6c0) | medium | 2019-01-16 |
| `nltest /domain_trusts /all_trusts` and two similar | [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_nltest_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=5cc90652-4cbd-4241-aa3b-4b462fa5a248) | medium | 2021-07-24 |
| `whoami /groups` | [Group Membership Reconnaissance Via Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_whoami_groups_discovery.yml) | [KQL](https://huntdeck.tech/rules/?q=bd8b828d-0dca-48e1-8a63-8a58ecf2644f) | medium | 2023-02-28 |
| `attrib -a +s +h -r /s %USERPROFILE%\Pictures\ad_users.txt` | [Hiding Files with Attrib.exe](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_attrib_hiding_files.yml) | [KQL](https://huntdeck.tech/rules/?q=4281cb20-2994-4580-aa63-c8b86d019934) | medium | 2019-01-16 |
| `reg add "HKCU\Software\Classes\ms-settings\shell\open\command" /f /d "cmd.ex ...` | [Registry Modification of MS-settings Protocol Handler](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_registry_modification_of_ms_setting_protocol_handler.yml) | [KQL](https://huntdeck.tech/rules/?q=dd3ee8cc-f751-41c9-ba53-5a32ed47e563) | medium | 2021-12-20 |
| `reg add "HKCU\Software\Classes\ms-settings\shell\open\command" /v DelegateEx ...` | [Shell Open Registry Keys Manipulation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/registry/registry_event/registry_event_shell_open_keys_manipulation.yml) | [KQL](https://huntdeck.tech/rules/?q=152f3630-77c1-4284-bcc0-4cc68ab2f6e7) | high | 2021-08-30 |
| `wmic /node:REDACTED logicaldisk list brief %WINDIR%\system32\cmd.exe /C ping ...` | [WMIC Remote Command Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_wmic_remote_execution.yml) | [KQL](https://huntdeck.tech/rules/?q=7773b877-5abb-4a3e-b9c9-fd0369b59b00) | medium | 2023-02-14 |
| `wmic.exe /node:localhost /namespace:\root\SecurityCenter2 path AntiVirusProd ...` | [Potential Product Class Reconnaissance Via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_wmic_recon_product_class.yml) | [KQL](https://huntdeck.tech/rules/?q=e568650b-5dcd-4658-8f34-ded0b1e13992) | medium | 2023-02-14 |
| `IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:49157/'); In ...` and two similar | [Suspicious PowerShell Invocations - Specific](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/powershell/powershell_script/posh_ps_susp_invocation_specific.yml) | none | high | 2017-03-05 |

The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.

## Everyday commands

The report also shows `cmd.exe /K chcp 65001 && c: && cd c:\`. Administrators run commands like these all day, so a rule on them would drown the queue. They help once a host is already suspect.

ATT&CK techniques cited by the report: [T1134](https://attack.mitre.org/techniques/T1134/), [T1560.001](https://attack.mitre.org/techniques/T1560/001/), [T1548.002](https://attack.mitre.org/techniques/T1548/002/), [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1078.002](https://attack.mitre.org/techniques/T1078/002/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1189](https://attack.mitre.org/techniques/T1189/), [T1027.013](https://attack.mitre.org/techniques/T1027/013/), [T1048](https://attack.mitre.org/techniques/T1048/).

## Limits

A miss means no rule in the public Sigma set fires on the text as reported. Commercial content and private rules are outside the test.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
