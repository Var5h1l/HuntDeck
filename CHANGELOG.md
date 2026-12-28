# Changelog

## Unreleased

- A page with every attacker command that no public Sigma rule matches, by program, with its age and the nearest rule.
- A new design. The answer takes the command apart, with each part beside its explanation, and the color of the verdict fills the page. Navigation is a hand of cards at the lower edge.
- The home page is now Today: the threat stories of the last seven days, sorted by what a defender can act on, with commands to search for. This week has the same on one page.
- All useful articles are kept. Before, an article without a command was dropped.
- Flaws that CISA lists as exploited have their own section, and stories about them rank first.
- The alert, log, decoder and browser extension pages left the menu. They still work at their addresses.
- The light theme is frosted glass over soft color. It now also works in browsers that force pages into dark mode.

## 2.0.1

- An alert that names the parent program without its folder now uses it.
- The site moved to huntdeck.tech, and the repository to a new account.
- The README says plainly what HuntDeck will not do.

## 2.0.0

### Added

- A measured picture of normal Windows. Answers now say how many of seven clean machines ran the same command, and notice system programs in the wrong folder, with an unusual parent or with options that nobody else used.
- Investigations. Open an export with many events and see a process tree with the ordinary parts folded away, one overall answer and one note for the ticket.
- A public [accuracy page](https://huntdeck.tech/accuracy/), measured on machines and reports that the answer has not seen. CI fails when a number passes its limit.
- `huntdeck triage` for the command line, with JSON output and exit code 3 for a serious result.
- `huntdeck serve`, the site and an API on your own computer, for playbooks and closed networks.
- A download that needs only Node, and a container image.
- A blog with a new kind of article, which compares one program on clean machines and in break-ins.

### Changed

- "Check my logs" leaves out ordinary Windows activity from the list of rare commands.
- A rare option that normal machines use too no longer counts as a warning sign.

## 1.0.0

- The first version: a daily check of public threat reports against public Sigma rules, with KQL, hunts, log checks and alert triage.
