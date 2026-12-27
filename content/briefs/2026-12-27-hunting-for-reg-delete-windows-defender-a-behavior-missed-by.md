---
title: Hunting for reg delete Windows Defender, a behavior missed by public Sigma rules
date: 2026-12-27
type: backlog
description: 52 behaviors from The DFIR Report, replayed against public Sigma rules. 16 without an alerting rule.
reports:
  - 2021-10-18-dfir-report-icedid-to-xinglocker-ransomware-in-24-hours
programs:
  - reg.exe
  - rundll32.exe
  - net.exe
  - nltest.exe
  - wmic.exe
  - cmd.exe
  - regsvr32.exe
  - schtasks.exe
  - powershell.exe
assisted: false
sigma: 7e5653f48a85fd2e12f79f2ead7451776e49dce0
---

The DFIR Report published [IcedID to XingLocker Ransomware in 24 hours](https://thedfirreport.com/2021/10/18/icedid-to-xinglocker-ransomware-in-24-hours/) on October 18, 2021. Time has passed since then and part of it still has no public rule. It quotes 52 commands, scripts and registry paths. HuntDeck replayed each one against 2,358 public Sigma rules. Of those, 36 trigger an alerting rule, three trigger only low-level or hunting rules, nine trigger nothing, two depend on detail the report leaves out and two are cut too short in the report to test.

## What was reported

In the publisher's words:

> Towards the end of July, we observed an intrusion that began with IcedID malware and ended in XingLocker ransomware, a Mountlocker variant. XingLocker made its first appearance in early May of this year. The new group was featured in the AstroLocker ransomware blog, and it has been very active since then.

## What public rules miss

Four of the seven are below. The full list is on the [evidence page](https://huntdeck.tech/reports/2021-10-18-dfir-report-icedid-to-xinglocker-ransomware-in-24-hours/).

### reg delete Windows Defender

```text
reg delete "HKLM\Software\Policies\Microsoft\Windows Defender" /f
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" /v "Windows Defender" /f
```

No rule in the public set fires on any of these. The nearest rule is [Service Registry Key Deleted Via Reg.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_reg_delete_services.yml) ([KQL](https://huntdeck.tech/rules/?q=05b2aa93-1210-42c8-8d9a-2fcc13b284f5)) by Nasreddine Bencherchali (Nextron Systems). It wants the command line to contain `\SYSTEM\CurrentControlSet\services\`, and the reported text does not.

**Baseline.** Logon scripts and installers. It ran on six of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Hive exports, edits to Run keys or security product settings, and anything started from a web server or database process.

**Where to look.** You need process creation with the full command line: Security event 4688, with "Include command line in process creation events" enabled; Sysmon event 1; Defender XDR DeviceProcessEvents. Event 4688 omits the command line by default. Confirm the policy before reading an empty result as good news. Strings worth searching together: `reg`, `Microsoft\Windows Defender` and `delete`.

Published content on the same behavior, matched by text and not evaluated here:

- HEARTH hunt: [B056: Exclusions are legitimate, necessary and everywhere - backup agents, database engines, line-of-business...](https://github.com/THORCollective/HEARTH/blob/main/Embers/B056.md), which also names `hklm\software\policies\microsoft\windows` and `defender`

### reg add SecurityHealthService

```text
reg add "HKLM\System\CurrentControlSet\Services\SecurityHealthService" /v "Start" /t REG_DWORD /d "4" /f
reg add "HKLM\System\CurrentControlSet\Services\WdBoot" /v "Start" /t REG_DWORD /d "4" /f
reg add "HKLM\System\CurrentControlSet\Services\WdFilter" /v "Start" /t REG_DWORD /d "4" /f
reg add "HKLM\System\CurrentControlSet\Services\WdNisDrv" /v "Start" /t REG_DWORD /d "4" /f
```

No rule in the public set fires on any of these. The nearest rule is [Security Service Disabled Via Reg.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_reg_disable_sec_services.yml) ([KQL](https://huntdeck.tech/rules/?q=5e95028c-5229-4214-afae-d653d573d0ec)) by Florian Roth (Nextron Systems). It wants the command line to contain all of `v Start` and `d 4`, which the reported text lacks.

**Baseline.** Logon scripts and installers. It ran on six of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Hive exports, edits to Run keys or security product settings, and anything started from a web server or database process.

**Where to look.** Same telemetry as above. Strings worth searching together: `reg`, `Services\SecurityHealthService` and `REG_DWORD`.

### rundll32 license.dat

```text
rundll32.exe "C:\Users\REDACTED\AppData\Local\REDACTED\ikaqkk.dll",update /i:"TimberMule\license.dat"
rundll32 c:\users\public\music\update64.dll,start
```

No rule in the public set fires on any of these. The nearest rule is [CobaltStrike Load by Rundll32](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_hktl_cobaltstrike_load_by_rundll32.yml) ([KQL](https://huntdeck.tech/rules/?q=ae9c6a7c-9521-42a6-915e-5aaa8689d529)) by Wojciech Lesicki. It wants the command line to end with `,StartW"`, `StartW"`, `,StartW` or another string from its list, and the reported text does not.

**Baseline.** Control Panel items, printer dialogs and driver setup, nearly always with a DLL under System32. It ran on seven of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** A DLL in a user-writable directory, an export called by ordinal, a file without a .dll extension, or no arguments at all.

**Where to look.** Same telemetry as above. Strings worth searching together: `rundll32.exe` and `/i:"TimberMule\license.dat`.

### reg delete Run

```text
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "Windows Defender" /f
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "WindowsDefender" /f
```

This one is conditional. [Suspicious SYSTEM User Process Creation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.yml) ([KQL](https://huntdeck.tech/rules/?q=2617e7ed-adb7-40ba-b0f3-8f9945fe6c09)) by Florian Roth (Nextron Systems) may fire, but the answer turns on the integrity level and the account, which the report does not give.

**Baseline.** Logon scripts and installers. It ran on six of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** Hive exports, edits to Run keys or security product settings, and anything started from a web server or database process.

**Where to look.** Same telemetry as above. Strings worth searching together: `reg`, `CurrentVersion\Run` and `Windows Defender`.

Published content on the same behavior, matched by text and not evaluated here:

- HEARTH hunt: [H345: A loader has registered a custom URL protocol handler under `HKCU\Software\Classes\&lt;scheme>` whose...](https://github.com/THORCollective/HEARTH/blob/main/Flames/H345.md), which also names `hkcu\software\microsoft\windows\currentversion\run`

## What public rules catch

Check that these are deployed before spending time on the gaps.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `nltest /domain_trusts /all_trusts` and one similar | [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_nltest_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=5cc90652-4cbd-4241-aa3b-4b462fa5a248) | medium | 2021-07-24 |
| `REG ADD "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSp ...` and 11 similar | [Disable Windows Defender Functionalities Via Registry Keys](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/registry/registry_set/registry_set_windows_defender_tamper.yml) | [KQL](https://huntdeck.tech/rules/?q=0eb46774-f1ab-4a74-8238-1155855f2263) | high | 2022-08-01 |
| `WMIC /Node:localhost /Namespace:\root\SecurityCenter2 Path AntiVirusProduct ...` | [Potential Product Class Reconnaissance Via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_wmic_recon_product_class.yml) | [KQL](https://huntdeck.tech/rules/?q=e568650b-5dcd-4658-8f34-ded0b1e13992) | medium | 2023-02-14 |
| `IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:10966/'); In ...` and two similar | [Suspicious PowerShell Invocations - Specific](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/powershell/powershell_script/posh_ps_susp_invocation_specific.yml) | none | high | 2017-03-05 |
| `reg.exe ADD HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System / ...` | [UAC Disabled](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/registry/registry_set/registry_set_uac_disable.yml) | [KQL](https://huntdeck.tech/rules/?q=48437c39-9e5f-47fb-af95-3d663c3f2919) | medium | 2022-01-05 |
| `reg add "HKLM\System\CurrentControlSet\Control\WMI\Autologger\DefenderApiLog ...` and one similar | [Potential AutoLogger Sessions Tampering](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/registry/registry_set/registry_set_disable_autologger_sessions.yml) | [KQL](https://huntdeck.tech/rules/?q=f37b4bce-49d0-4087-9f5b-58bffda77316) | high | 2022-08-01 |
| `reg add "HKLM\System\CurrentControlSet\Services\WinDefend" /v "Start" /t REG ...` | [Windows Defender Service Disabled - Registry](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/registry/registry_set/registry_set_disable_windows_defender_service.yml) | [KQL](https://huntdeck.tech/rules/?q=e1aa95de-610a-427d-b9e7-9b46cfafbe6a) | high | 2022-08-01 |
| `reg delete "HKCR\*\shellex\ContextMenuHandlers\EPP" /f` and two similar | [Windows Defender Context Menu Removed](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_defender_remove_context_menu.yml) | [KQL](https://huntdeck.tech/rules/?q=b9e8c7d6-a5f4-4e3d-8b1a-9f0c8d7e6a5b) | high | 2025-07-09 |
| `regsvr32 C:\users\public\music\kaslose64.dll` | [Regsvr32 Execution From Potential Suspicious Location](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_regsvr32_susp_exec_path_1.yml) | [KQL](https://huntdeck.tech/rules/?q=9525dc73-0327-438c-8c04-13c0e037e9da) | medium | 2023-05-26 |
| `schtasks /Change /TN "Microsoft\Windows\ExploitGuard\ExploitGuard MDM policy ...` and four similar | [Disable Important Scheduled Task](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_schtasks_disable.yml) | [KQL](https://huntdeck.tech/rules/?q=9ac94dc8-9042-493c-ba45-3b5e7c86b980) | high | 2021-12-26 |

The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.

## Queries from the publisher

The report includes one query written by The DFIR Report. Take it from [the source](https://thedfirreport.com/2021/10/18/icedid-to-xinglocker-ransomware-in-24-hours/), where any later correction will appear.

- YARA: Suspicious AdFind Execution - https://github.com/SigmaHQ/sigma/blob/master/rules/windows/processcreation/winsuspadfind.yml

ATT&CK techniques cited by the report: [T1003](https://attack.mitre.org/techniques/T1003/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1046](https://attack.mitre.org/techniques/T1046/), [T1047](https://attack.mitre.org/techniques/T1047/), [T1053](https://attack.mitre.org/techniques/T1053/), [T1055](https://attack.mitre.org/techniques/T1055/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1083](https://attack.mitre.org/techniques/T1083/), [T1134](https://attack.mitre.org/techniques/T1134/), [T1135](https://attack.mitre.org/techniques/T1135/).

## Limits

A match means the rule logic is true for the text in the report. It does not mean the rule is deployed, tuned or enabled where you work.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
