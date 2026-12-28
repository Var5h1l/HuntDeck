# Security

## Report a problem

Please use [private vulnerability reporting](https://github.com/Var5h1l/HuntDeck/security/advisories/new) and not a public issue. If that page is not available to you, open an issue that asks for a private contact and leave out the details. Only the newest release gets fixes.

## What HuntDeck protects

People paste command lines from real incidents into this tool. Those can hold names of computers, users and customers, and sometimes passwords. So the first rule is that nothing a user pastes leaves their computer.

| Risk | What is done about it |
| --- | --- |
| Pasted text is sent somewhere | The page has a content security policy that allows connections to its own address only. There are no analytics, no fonts from other sites and no accounts. |
| Pasted text appears in a server log | Links carry the command after the `#`, which browsers do not send. It does stay in the browser history. |
| An alert contains HTML or script | All text is escaped before it is shown, and the policy blocks inline scripts. Tests feed hostile text through every card. |
| A copied note contains a live address | Web addresses and IP addresses in notes are defanged. |
| A page, feed or file holds a working link to malware | The build rewrites every address that an attacker used, in every file it writes: `hxxps://example[.]com`. Only queries and rules keep an address, where they have to search for it. |
| Someone pastes an attacker's command into a terminal | A list of commands is copied as comments, so nothing runs. HuntDeck holds no malware, no samples and no links to them. |
| A report hides characters that turn text around | Titles lose them. Commands show them, as `[U+202E]`. |
| A publisher's feed is taken over | An article counts only when it is on the publisher's own site. The reader opens public web addresses only, checks each redirect, and stops at 25 MB. |
| A spreadsheet runs a cell as a formula | Cells that look like one are saved as text. |
| The browser extension reads pages | It has one permission, for its menu entry. A test fails if more is added. |
| A threat report contains hostile text | Reports are parsed as data. The site shows titles, links and commands, all escaped. |
| An action or a package is replaced | Actions are pinned to a commit, npm and Python packages to a hash. Packages cannot run code when they are installed. |
| A new version of a package is hijacked | A version has to be seven days old before the checks accept it. They also look for known malware, known holes and missing registry signatures. A person reviews each update. |
| A bad package runs during the daily build | The job that runs packages can only read the repository. A separate job saves the data, and it installs nothing. |
| A web page talks to a local server | The API accepts only `application/json` and sends no cross-origin headers, so a page on another site cannot use it. |

## What it does not protect against

- The server from `huntdeck serve` has no sign-in. It listens on your own computer unless you say otherwise. If you open it to a network, put it behind your own proxy with authentication and TLS.
- Decisions that you save are kept in the browser without encryption. Anyone with access to your profile can read them.
- GitHub Pages sends no header that stops other sites from showing HuntDeck in a frame. There is no account and no button that changes anything on a server, so there is nothing to trick a visitor into.
- Commands from attackers are the content of this site. A virus scanner can object to a page or to a copied command.
- An answer can be wrong. See [how often it is right](https://huntdeck.tech/accuracy/).
