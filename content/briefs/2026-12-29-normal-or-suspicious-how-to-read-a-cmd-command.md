---
title: Normal or suspicious? How to read a cmd command
date: 2026-12-29
type: normal
description: "100 break-in reports and seven clean Windows machines, side by side: what cmd does on a normal day and what gives an attacker away."
reports: []
programs:
  - cmd.exe
assisted: false
sigma: 7e5653f48a85fd2e12f79f2ead7451776e49dce0
---

`cmd` ran 182 times on seven of seven clean Windows machines whose process logs are public. It also turns up in 100 published reports on break-ins. So the name says little by itself. Look at the options, the folder and the program that started it.

## On clean machines

Installers, agents and build tools start it all day, so volume alone means nothing.

17 different programs started it, most often `explorer`, `code` and `cmd`. With so many, the parent alone rarely settles the question.

These commands were seen on the most machines. A `#` stands for a number and a `*` for a part that changes.

| Command | Machines |
| --- | --- |
| `c:\windows\system#\cmd.exe` | 6 of 7 |
| `c:\windows\system#\cmd.exe /d /s /c wsl.exe -l -q` | 5 of 7 |
| `c:\windows\system#\cmd.exe /c ver` | 4 of 7 |
| `cmd.exe /c rmdir /s /q c:\program files (x#)\videolan\vlc` | 3 of 7 |
| `c:\windows\system#\cmd.exe /d /c c:\windows\system#\silcollector.cmd configure` | 3 of 7 |
| `c:\windows\system#\cmd.exe /q /c rmdir /s /q c:\users\*\appdata\local\microsoft\onedrive\#` | 3 of 7 |

## What sets the attacks apart

The table counts reports and machines for each thing the program was told to do. One of the five never happened on a clean machine.

| What the command does | Break-in reports | Clean machines |
| --- | --- | --- |
| Runs one command and then closes. | 104 | 7 of 7 |
| Skips the profile scripts that normally run first. | 28 | 3 of 7 |
| Hides the window, so the person at the computer sees nothing. | 23 | 1 of 7 |
| Ignores the policy that restricts scripts. Administrators do this too. | 21 | 1 of 7 |
| Puts a word together from pieces, so that the real command is not visible. | 3 | 0 of 7 |

## Commands from real break-ins

```text
cmd.exe /C net group "Domain controllers" /DOMAIN
```

From [Nitrogen Campaign Drops Sliver and Ends With BlackCat Ransomware](https://thedfirreport.com/2024/09/30/nitrogen-campaign-drops-sliver-and-ends-with-blackcat-ransomware/) (The DFIR Report, September 30, 2024). The public rule [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml) ([KQL](https://huntdeck.tech/rules/?q=d95de845-b83c-4a9a-8a6a-4fc802ebf6c0)) fires on it.

```text
cmd /v /c nltest /trusted_domains > "%TEMP%\22041.txt" 2>&1
```

From [The Curious Case of an Egg-Cellent Resume](https://thedfirreport.com/2024/12/02/the-curious-case-of-an-egg-cellent-resume/) (The DFIR Report, December 2, 2024). The public rule [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_nltest_recon.yml) ([KQL](https://huntdeck.tech/rules/?q=5cc90652-4cbd-4241-aa3b-4b462fa5a248)) fires on it.

```text
C:\Windows\SysWOW64\cmd.exe "cmd" /c "arp -a"
```

From [Nitrogen Campaign Drops Sliver and Ends With BlackCat Ransomware](https://thedfirreport.com/2024/09/30/nitrogen-campaign-drops-sliver-and-ends-with-blackcat-ransomware/) (The DFIR Report, September 30, 2024). The public rule [Suspicious Network Command](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_network_command.yml) ([KQL](https://huntdeck.tech/rules/?q=a29c1813-ab1f-4dde-b489-330b952e91ae)) fires on it.

```text
C:\Windows\system32\cmd.exe /C whoami /groups
```

From [Tricky Pyxie](https://thedfirreport.com/2020/04/30/tricky-pyxie/) (The DFIR Report, April 30, 2020). The public rule [Group Membership Reconnaissance Via Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_whoami_groups_discovery.yml) ([KQL](https://huntdeck.tech/rules/?q=bd8b828d-0dca-48e1-8a63-8a58ecf2644f)) fires on it.

## How to decide

1. Read the options first. This program does what it is told, so a familiar name says nothing.
2. Find the program that started it, and the account it ran under.
3. What does the script do once it is put together? PowerShell event 4104 may show it.
4. Worth a look: The parent process and whatever runs next say more than the command does.
5. Search for the same command on other computers. One that appears on a single machine deserves more time than one that appears on hundreds.

You can paste a `cmd` command into [Check an alert](https://huntdeck.tech/triage/) and get this comparison for it.

## Rules worth deploying

210 of the 317 reported `cmd` commands trigger a public alerting rule.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `C:\Windows\system32\cmd.exe /C net group "domain admins" /domain` and 12 similar | [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=d95de845-b83c-4a9a-8a6a-4fc802ebf6c0) | medium | 2019-01-16 |
| `C:\Windows\system32\cmd.exe /C nltest /domain_trusts /all_trusts` and ten similar | [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_nltest_recon.yml) | [KQL](https://huntdeck.tech/rules/?q=5cc90652-4cbd-4241-aa3b-4b462fa5a248) | medium | 2021-07-24 |
| `C:\Windows\system32\cmd.exe /C whoami /groups` | [Group Membership Reconnaissance Via Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_whoami_groups_discovery.yml) | [KQL](https://huntdeck.tech/rules/?q=bd8b828d-0dca-48e1-8a63-8a58ecf2644f) | medium | 2023-02-28 |
| `C:\Windows\system32\cmd.exe /C 7za.exe a -tzip -mx5 c:\programdata\lsass.zip ...` | [LSASS Dump Keyword In CommandLine](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords.yml) | [KQL](https://huntdeck.tech/rules/?q=ffa6861c-4461-4f59-8a41-578c39f3f23e) | high | 2019-10-24 |
| `cmd.exe /c C:\ProgramData\AnyDesk.exe --get-id` and five similar | [Remote Access Tool - AnyDesk Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_remote_access_tools_anydesk.yml) | [KQL](https://huntdeck.tech/rules/?q=b52e84a3-029e-4529-b09b-71d19dd27e94) | medium | 2022-02-11 |
| `cmd.exe /c C:\ProgramData\AnyDesk.exe --install C:\ProgramData\AnyDesk --sta ...` and two similar | [Remote Access Tool - AnyDesk Silent Installation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_remote_access_tools_anydesk_silent_install.yml) | [KQL](https://huntdeck.tech/rules/?q=114e7f1c-f137-48c8-8f54-3088c24ce4b9) | high | 2021-08-06 |
| `C:\Windows\system32\cmd.exe /C cool.exe [DC IP ADDRESS] [DOMAIN NAME] Admini ...` | [Exploitation Attempt Of CVE-2020-1472 - Execution of ZeroLogon PoC](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2020/Exploits/CVE-2020-1472/proc_creation_win_exploit_cve_2020_1472_zero_poc.yml) | [KQL](https://huntdeck.tech/rules/?q=dcc6a01e-9471-44a0-a699-71ea96f8ed8b) | high | 2022-02-12 |
| `cmd.exe /c echo a3fed5b3a32 > \\.\pipe\3406c2` and five similar | [Privilege Escalation via Named Pipe Impersonation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_priv_escalation_via_named_pipe.yml) | [KQL](https://huntdeck.tech/rules/?q=9bd04a79-dabe-4f1f-a5ff-92430265c96b) | high | 2022-09-27 |
| `cmd.exe /c powershell.exe -nop -w hidden -c "iex ((new-object net.webclient) ...` and three similar | [Suspicious PowerShell Invocations - Specific](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/powershell/powershell_script/posh_ps_susp_invocation_specific.yml) | none | high | 2017-03-05 |
| `C:\Windows\System32\cmd.exe /c rundll32.exe C:\ProgramData\x86.dll, StartA` and one similar | [Potential Qakbot Rundll32 Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_execution.yml) | [KQL](https://huntdeck.tech/rules/?q=cf879ffb-793a-4753-9a14-bc8f37cc90df) | high | 2023-05-24 |

The clean machines come from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), logs that people donated to reduce false alarms. Seven machines are few, and your own network will have commands that none of them ran. A command missing from this list is not suspicious for that reason alone.

## Limits

These results describe rule logic against reported text. Your field mappings, exclusions and log coverage decide what happens in production.

Compiled by [HuntDeck](https://huntdeck.tech/), an open-source pipeline, from public reporting and [SigmaHQ commit 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://huntdeck.tech/method/) explains how each verdict is reached.
