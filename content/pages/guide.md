# Guide

HuntDeck answers one question: what should I hunt for today? It reads public threat reports and the CISA list of exploited flaws, sorts them by what you can act on, and shows the commands to search for.

## Start here

1. Open [Today](https://huntdeck.tech/). The story at the top is recent, has strong evidence and gives you something to search for.
2. Choose "Open the whole story". The page has the articles, and whatever there is to hunt with: a tested query in KQL, Sigma, Splunk and ES|QL, public queries, commands, names, addresses and a starting point.
3. Search your own logs. A command that no public rule finds is the best place to start, because no alert would have told you.
4. Use the buttons above the other stories to see only Windows, Linux, cloud or whatever you look after. HuntDeck remembers the choice in this browser and marks what is new since your last visit.
5. Use "Copy for an AI chat" on any story to take the whole page with you as text, for your notes or for an assistant of your choice.
6. If you were away, [This week](https://huntdeck.tech/week/) has seven days on one page, with links to the weeks before.

## How the stories are sorted

Fixed rules decide the order, and nobody pays for a place. A flaw that CISA lists as exploited counts most, then exploitation that the report describes, then public exploit code. A real intrusion, a named group, a new flaw and commands to search for add to that. Every day costs points. Several articles about the same flaw are one story.

## Three ideas to know first

**Detection rules** are the alarms of a security team. A rule might say "alert me when someone deletes the Windows backups". Thousands of them are published for free in a format called Sigma, and many teams use them. HuntDeck shows most of them as KQL too, the query language of Microsoft Defender and Sentinel.

**Threat reports** are write-ups of real break-ins. Security companies publish them, often with the exact commands the attacker typed.

**Threat hunting** is looking for attackers that no alarm reported. It works best when you know what the alarms miss, and that is what HuntDeck shows.

## What the rule results mean

| Result | Meaning | What to do |
|---|---|---|
| Missed | No public Sigma rule matches. | Hunt for it. |
| Maybe | A rule matches part of it. The rest depends on details the text does not show. | Hunt for it, or check the rule in your own system. |
| Low signal | Only a hunting rule or a low-severity rule matches, so it would probably not raise an alert. | See whether anyone looks at those results. |
| Caught | A rule meant for alerting matches. | Make sure you have that rule switched on. |
| Everyday | No rule matches, and none should. Administrators run it all the time. | Nothing. |
| Unclear | The report cut the text short. | Read the original report. |

## More to use

1. **Run a hunt.** Pick one of the [ready-made hunts](https://huntdeck.tech/hunts/), follow the steps and search your logs for the commands on the page.
2. **See what rules miss.** [This page](https://huntdeck.tech/missed/) lists attacker commands that no public Sigma rule matches.
3. **Test your rules.** [Test my rules](https://huntdeck.tech/my-rules/) runs your KQL queries or Sigma files against real attacks and lists what to add next. Nothing you paste leaves your browser.
4. **See what is growing.** [What attackers do now](https://huntdeck.tech/now/) compares the techniques in recent reports with the weeks before.
5. **Look up a name.** [Groups and malware](https://huntdeck.tech/who/) has the reports about each one, and one hunt for what the attackers ran.
6. **Build your own hunt.** [Choose from all tested hunts](https://huntdeck.tech/build/) by name, platform and age, and copy them as one query.
7. **Search for addresses and hashes.** [This page](https://huntdeck.tech/signs/) turns what the reports name into one query.
6. **Look something up.** [KQL and Sigma rules](https://huntdeck.tech/rules/) searches every public rule. [Attacker tools](https://huntdeck.tech/programs/) shows how attackers use a program and what normal use looks like.
7. **Collect what matters.** Use "Add to hunt list" on any command. Your [hunt list](https://huntdeck.tech/list/) keeps notes and exports a plan.
8. **Follow by RSS.** [This feed](https://huntdeck.tech/hunts.xml) carries the stories with the queries inside. Programs and AI tools can start from [llms.txt](https://huntdeck.tech/llms.txt).

Press Ctrl K, or Command K on a Mac, to search from any page.

## Keep in mind

"Missed" describes public Sigma rules only. If one of Microsoft's own queries finds the command, the page lists it below the result. A commercial product, or a rule your team wrote, may still catch it. "Caught" means that a rule exists. It helps only if you have it switched on and collect the right logs.
