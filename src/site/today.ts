import { plainTypography } from '../editorial/style.ts'
import { count, Count, longDate, plural } from '../editorial/words.ts'
import { daysBetween, type Behaviour } from '../pipeline/ledger.ts'
import { Events, KINDS, type Kind } from '../pipeline/events.ts'
import { AREAS, rank, type Exploited, type News, type Ranked, type Story } from '../pipeline/stories.ts'
import type { ReportRecord } from '../pipeline/store.ts'
import { countSigns } from '../pipeline/signs.ts'
import type { FreshRule } from '../pipeline/corpus.ts'
import { nameSlug, type NamesByUrl } from '../pipeline/names.ts'
import type { Sighting } from '../pipeline/signs.ts'
import type { Attack } from '../pipeline/knowledge.ts'
import type { Dossier } from './dossier.ts'
import type { Page } from './html.ts'
import { copyButton } from './result.ts'
import { escape } from './text.ts'

export interface TodayData {
  news: News
  reports: ReportRecord[]
  commandsOf: (report: ReportRecord) => Behaviour[]
  /** Rules that Sigma, Elastic and Splunk added lately. */
  fresh: readonly FreshRule[]
  named: NamesByUrl
  sightings: readonly Sighting[]
  attack: Attack
  url: string
  hunts: number
  missed: number
  dossiers?: ReadonlyMap<string, Dossier>
  /** The forecast of exploitation for each flaw, from 0 to 1. */
  epss?: Record<string, number>
}

const WEEK = 7
const text = (value: string): string => escape(plainTypography(value))
const weekday = (iso: string): string => new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-US', { weekday: 'long', timeZone: 'UTC' })
const dayName = (iso: string): string => `${weekday(iso)}, ${longDate(iso).replace(/, \d{4}$/, '')}`
const outside = (href: string, name: string, kind = ''): string => (/^https?:\/\//.test(href) ? `<a${kind && ` class="${kind}"`} href="${escape(href)}" rel="noopener">${name}</a>` : name)
const before = (iso: string, days: number): string => new Date(Date.parse(iso) - days * 86_400_000).toISOString().slice(0, 10)

/** Commands worth searching for. What no rule finds comes first. Everyday commands are left out, and so are stumps. */
const huntable = (items: Behaviour[]): Behaviour[] => {
  const order = ['silent', 'inconclusive', 'depends', 'weak', 'fires']
  return items.filter(b => order.includes(b.verdict.outcome) && (b.verdict.outcome !== 'inconclusive' || b.artifact.raw.length > 40)).sort((a, b) => order.indexOf(a.verdict.outcome) - order.indexOf(b.verdict.outcome))
}

/** Each line is a comment, so nothing runs when the text lands in a terminal. */
const asComment = (title: string, items: Behaviour[]): string => [`# ${plainTypography(title)}`, '# Attacker commands from a public report. Search for them, do not run them.', ...items.map(b => `# ${b.artifact.raw}`)].join('\n')

const RULES: Record<string, string> = {
  silent: '<strong>No public rule finds this.</strong> Search for it yourself.',
  inconclusive: 'The report shortens this one. Search for the part that is shown.',
  depends: 'A public rule may find this. It depends on details that the report leaves out.',
  weak: 'Only a hunting or low-severity rule finds this, so it would probably not raise an alert.',
  fires: 'Public rules would alert on this. Check that yours do.',
}

/** One article from each other publisher on the same event. */
const others = (story: Ranked): Story[] => story.also.filter((other, i, all) => other.source !== story.source && all.findIndex(item => item.source === other.source) === i)

/** The story that leads the page, taken apart like an answer: each command beside what it means for you. */
function leadStory(story: Ranked, report: ReportRecord, items: Behaviour[], dossier?: Dossier): string {
  const commands = huntable(items)
  const silent = commands.filter(b => b.verdict.outcome === 'silent').length
  const page = `{root}reports/${report.id}/`
  return `<article class="triage lead t-${story.reasons.length ? 'serious' : 'check'}"><div class="flood">
<header><span class="mark" aria-hidden="true">!</span><h2>${text(story.title)}</h2><ul>${[...story.reasons, story.areas.join(', '), `${commands.length} ${plural(commands.length, 'command')} to search for`, silent ? `${silent} of them ${silent === 1 ? 'is' : 'are'} found by no public rule` : '', dossier?.hunts.length ? 'Tested hunt in KQL, Sigma, Splunk and ES|QL' : ''].filter(Boolean).map(line => `<li>${escape(line)}</li>`).join('')}</ul></header>
<p class="from">${text(story.summary)} <span class="byline-in">${outside(story.url, escape(story.sourceName))}, ${longDate(story.published)}</span></p>
<ol class="apart searches">${commands.slice(0, 3).map(b => `<li><a href="{root}behaviors/${b.id}/"><code>${escape(b.artifact.raw.length > 190 ? `${b.artifact.raw.slice(0, 186)} ...` : b.artifact.raw)}</code></a><p>${RULES[b.verdict.outcome]!}</p></li>`).join('')}</ol>
<div class="actions"><a class="primary" href="${page}">Open this hunt</a>${copyButton(asComment(story.title, commands), commands.length === 1 ? 'Copy the command' : `Copy ${commands.length} commands`)}${outside(story.url, 'Read the report', 'ghost')}</div>
${others(story).length ? `<p class="more-on">Also on this: ${others(story).slice(0, 5).map(other => outside(other.url, escape(other.sourceName))).join(', ')}</p>` : ''}
</div></article>`
}

function storyRow(story: Ranked, reports: Map<string, ReportRecord>, pages: ReadonlyMap<string, [id: string, dossier: Dossier]>, epss: Record<string, number>, named: NamesByUrl): string {
  const [id, dossier] = pages.get(story.url) ?? [story.commands ? reports.get(story.url)?.id : undefined]
  const report = id
  const signs = dossier?.sighting ? countSigns(dossier.sighting.signs) : 0
  // A small chance is no news.
  const chance = story.exploited.length ? 0 : Math.max(0, ...story.cves.map(cve => epss[cve] ?? 0))
  const title = `<strong>${text(story.title)}</strong>`
  const also = others(story)
  return `<li data-story="${story.added}" data-areas="${escape(story.areas.join('|'))}"><div>${report ? `<a href="{root}reports/${report}/">${title}</a>` : outside(story.url, title)}
<p>${text(story.summary)}</p>
<p class="tags">${story.reasons.map((reason, i) => `<span class="tag ${i ? '' : 'rare'}">${escape(reason)}</span>`).join('')}${story.commands ? `<span class="tag hunt">${story.commands} ${plural(story.commands, 'command')} to hunt</span>` : ''}${signs ? `<span class="tag">${signs} ${plural(signs, 'address or hash', 'addresses and hashes')}</span>` : ''}${chance >= .1 ? `<span class="tag">${Math.round(chance * 100)}% chance of exploitation in 30 days</span>` : ''}${(named.get(story.url) ?? []).filter(item => item.kind !== 'tool').slice(0, 2).map(item => `<a class="tag" href="{root}who/${nameSlug(item.name)}/">${escape(item.name)}</a>`).join('')}${story.areas.slice(0, 3).map(area => `<span class="tag">${area}</span>`).join('')}</p>
<p class="meta">${report ? outside(story.url, escape(story.sourceName)) : escape(story.sourceName)}${also.length ? `. Also: ${also.slice(0, 4).map(other => outside(other.url, escape(other.sourceName))).join(', ')}` : ''}</p></div><time class="meta" datetime="${story.published}">${longDate(story.published).replace(/, \d{4}$/, '')}</time></li>`
}

/** One card per product, because CISA often lists several flaws of one product on the same day. */
function exploitedCards(items: Exploited[]): string {
  const groups = [...Map.groupBy(items, item => `${item.added}|${item.vendor}|${item.product}`).values()]
  return `<div class="cards exploited">${groups.map(list => {
    const { vendor, product, text: about, added, ransomware } = list[0]!
    const name = product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : `${vendor} ${product}`
    return `<div class="card"><h3>${escape(name)}</h3><p class="clamp">${escape(plainTypography(about))}</p><p class="tags">${ransomware || list.some(item => item.ransomware) ? '<span class="tag rare">Used by ransomware</span>' : ''}${list.slice(0, 3).map(item => outside(`https://nvd.nist.gov/vuln/detail/${item.cve}`, item.cve, 'tag')).join('')}${list.length > 3 ? `<span class="tag">${list.length - 3} more</span>` : ''}</p><p class="meta">Added ${longDate(added).replace(/, \d{4}$/, '')}</p></div>`
  }).join('')}</div>`
}

const areaChips = (stories: Ranked[]): string => {
  const used = AREAS.filter(area => stories.some(story => story.areas.includes(area)))
  return used.length > 1 ? `<div class="examples areas" id="areas" role="group" aria-label="Show only" hidden><button type="button" class="chip" data-area="" aria-pressed="true">All</button>${used.map(area => `<button type="button" class="chip" data-area="${area}" aria-pressed="false">${area}</button>`).join('')}</div>` : ''
}

export interface Selection { lead?: Ranked; rest: Ranked[]; all: Ranked[] }

/** The week, ranked. The lead is the best story that has something to search for. */
export function select({ news, reports, commandsOf }: Pick<TodayData, 'news' | 'reports' | 'commandsOf'>, days = WEEK, events = new Events(news.stories)): Selection {
  const byUrl = new Map(reports.map(report => [report.url, report]))
  const recent = news.stories.filter(story => daysBetween(story.published, news.updated) < days)
  const all = rank(recent, story => {
    const report = byUrl.get(story.url)
    const items = report ? commandsOf(report) : []
    return { commands: huntable(items).length, platforms: items.map(b => b.artifact.platform) }
  }, news.updated, events)
  const lead = all.find(story => story.commands)
  return { ...(lead && { lead }), rest: all.filter(story => story !== lead && story.useful), all }
}

interface Period { from: string; to: string; stories: Ranked[]; exploited: Exploited[] }

const MORE = 'See what rules miss'
const join = (items: string[]): string => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`)
const label = ({ vendor, product }: Exploited): string => (product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : `${vendor} ${product}`)

/** A period in a few sentences. Each is counted from the data, so there is nothing to make up. */
export function inShort({ from, to, stories, exploited }: Period, { named, sightings, attack, commandsOf, reports, url }: Pick<TodayData, 'named' | 'sightings' | 'attack' | 'commandsOf' | 'reports' | 'url'>, pageOf: (story: Ranked) => string | undefined): { html: string; text: string } {
  const lines: [title: string, parts: [text: string, href?: string][]][] = []
  const lead = stories.find(story => story.commands)
  if (lead) lines.push(['Hunt first', [[plainTypography(lead.title), pageOf(lead)], [`. ${lead.sourceName}, ${lead.commands} ${plural(lead.commands, 'command')} to search for.`]]])
  if (exploited.length) {
    const products = [...new Set(exploited.map(label))]
    lines.push(['Patch first', [[`CISA added ${count(exploited.length)} exploited ${plural(exploited.length, 'flaw')}, in ${join(products.length > 5 ? [...products.slice(0, 4), `${products.length - 4} other products`] : products)}.`]]])
  }
  const names = new Map<string, { name: string; n: number }>()
  for (const story of stories.flatMap(item => [item, ...item.also])) for (const { name, kind } of named.get(story.url) ?? []) if (kind !== 'tool') names.set(name, { name, n: (names.get(name)?.n ?? 0) + 1 })
  const top = [...names.values()].sort((a, b) => b.n - a.n).slice(0, 4)
  if (top.length) lines.push(['In the reports', [...top.flatMap(({ name, n }, i): [string, string?][] => [[i ? (i === top.length - 1 ? ' and ' : ', ') : ''], [name, `who/${nameSlug(name)}/`], [n > 1 ? ` (${n} reports)` : '']]), ['.']]])
  const inside = new Set(stories.flatMap(item => [item, ...item.also]).map(story => story.url))
  const silent = reports.filter(report => inside.has(report.url)).flatMap(commandsOf).filter(b => b.verdict.outcome === 'silent').length
  if (silent) lines.push(['Nobody watches', [[`No public Sigma rule finds ${count(silent)} of the commands in these reports`], ['. '], [MORE, 'missed/'], ['.']]])
  const techniques = new Map<string, number>()
  for (const item of sightings) if (item.published >= from && item.published <= to) for (const id of item.techniques) if (attack.techniques[id]) techniques.set(id, (techniques.get(id) ?? 0) + 1)
  const used = [...techniques].filter(([, n]) => n > 1).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 3)
  if (used.length) lines.push(['Most used', [[`${join(used.map(([id, n]) => `${attack.techniques[id]!.name} (${id}, ${n} reports)`))}.`]]])
  const days = `${longDate(from).replace(/, \d{4}$/, '')} to ${longDate(to)}`
  return {
    html: `<ul class="known brief-lines">${lines.map(([title, parts]) => `<li><strong>${title}.</strong> ${parts.map(([value, href]) => (href ? `<a href="${/^https?:/.test(href) ? escape(href) : `{root}${href}`}">${escape(value)}</a>` : escape(value))).join('')}</li>`).join('')}</ul>`,
    text: `Threats, ${days}\n${lines.map(([title, parts]) => `- ${title}: ${parts.map(([value]) => value).join('').replace(`${MORE}.`, '').trim()}${title === 'Hunt first' && lead ? ` ${/^https?:/.test(pageOf(lead) ?? '') ? pageOf(lead) : `${url}/${pageOf(lead) ?? ''}`}` : ''}`).join('\n')}\nMore: ${url}/week/`,
  }
}

const monday = (iso: string): string => before(iso, (new Date(`${iso}T00:00:00Z`).getUTCDay() + 6) % 7)

/** The finished weeks, Monday to Sunday, newest first. A week that HuntDeck saw only in part is left out. */
export function finishedWeeks(news: Pick<News, 'stories' | 'updated'>): { from: string; to: string }[] {
  const first = news.stories.reduce((least, story) => (story.published < least ? story.published : least), news.updated)
  const out: { from: string; to: string }[] = []
  for (let from = before(monday(news.updated), 7); from >= first; from = before(from, 7)) out.push({ from, to: before(from, -6) })
  return out.filter(({ from, to }) => news.stories.some(story => story.published >= from && story.published <= to))
}

function freshList(rules: readonly FreshRule[]): string {
  const row = (rule: FreshRule): string => `<li><a href="${escape(rule.url)}" rel="noopener">${text(rule.title)}</a><span class="meta">${escape(rule.source)}, ${rule.area}, ${longDate(rule.date).replace(/, \d{4}$/, '')}${rule.techniques.length ? `, ${rule.techniques.slice(0, 3).join(', ')}` : ''}</span></li>`
  return `<ul class="links two">${rules.slice(0, 16).map(row).join('')}</ul>${rules.length > 16 ? `<details class="more"><summary>${rules.length - 16} more</summary><ul class="links two">${rules.slice(16, 120).map(row).join('')}</ul></details>` : ''}`
}

export function todayPages(data: TodayData): Page[] {
  const { news } = data
  const reports = new Map(data.reports.map(report => [report.url, report]))
  const events = new Events(news.stories)
  const { lead, rest: others, all } = select(data, WEEK, events)
  const breaches = others.filter(story => story.kind === 'breach').sort((a, b) => b.published.localeCompare(a.published) || b.also.length - a.also.length || b.score - a.score)
  const rest = others.filter(story => story.kind !== 'breach')
  const pages = new Map([...data.dossiers ?? []].map(([id, item]) => [item.about.url, [id, item] as [string, Dossier]]))
  const row = (story: Ranked): string => storyRow(story, reports, pages, data.epss ?? {}, data.named)
  const today = news.updated
  const useful = all.filter(story => story.useful)
  const other = all.filter(story => !story.useful)
  const since = (days: number) => news.exploited.filter(item => daysBetween(item.added, today) < days)
  const fresh = data.fresh.filter(rule => daysBetween(rule.date, today) < 30)
  // The order above is by use, so a quiet day would leave no trace of itself.
  const inWeek = news.stories.filter(story => daysBetween(story.published, today) < WEEK)
  const day = inWeek.map(story => story.published).sort().at(-1)
  const newest = all.flatMap(story => [story, ...story.also].find(item => item.published === day) ?? [])
  const line = (story: Story): string => `<li>${outside(story.url, text(story.title))}<span class="meta">${escape(story.sourceName)}, ${longDate(story.published)}</span></li>`
  const pageOf = (story: Ranked): string | undefined => { const id = pages.get(story.url)?.[0] ?? reports.get(story.url)?.id; return id ? `reports/${id}/` : story.url }
  const short = inShort({ from: before(today, WEEK - 1), to: today, stories: all, exploited: news.exploited.filter(item => daysBetween(item.added, today) < WEEK) }, data, pageOf)
  const weeks = finishedWeeks(news)
  const weekOf = ({ from, to }: { from: string; to: string }) => ({
    stories: select({ news: { ...news, updated: to, stories: news.stories.filter(story => story.published <= to) }, reports: data.reports, commandsOf: data.commandsOf }, WEEK, events).all,
    exploited: news.exploited.filter(item => item.added >= from && item.added <= to),
  })
  const listNote = news.catalog ? `The list is from ${longDate(news.catalog)}.` : 'The list could not be read yet.'
  const checked = /^\d{4}-\d\d-\d\dT\d\d:\d\dZ$/.test(news.checked ?? '') ? `<p class="meta">Feeds last read <time id="checked" datetime="${news.checked}">${longDate(news.checked!.slice(0, 10)).replace(/, \d{4}$/, '')}, ${news.checked!.slice(11, 16)} UTC</time>. New reports are looked for several times a day.</p>` : ''
  const intro = `${heading('What to hunt today', `${dayName(today)}. The threat news of the last seven days, sorted by what you can act on.`, `${checked}<p class="since" id="since" role="status" hidden></p>`)}`
  const roles: [string, string, [string, string][]][] = [
    ['I hunt', 'Pick a question and answer it from your logs.', [['build/', 'Build a hunt query'], ['hunts/', `${data.hunts} ready-made hunts`], ['missed/', `${data.missed} attacks that public rules miss`], ['programs/', 'How attackers use a tool'], ['list/', 'My hunt list']]],
    ['I follow threats', 'Catch up, then dig into the source.', [['news/', 'All news by subject'], ['week/', 'This week on one page'], ['who/', 'Groups and malware'], ['now/', 'What attackers do now'], ['signs/', 'Addresses and hashes'], ['reports/', `${data.reports.length} reports with commands`]]],
    ['I write detections', 'Find the holes, then fill them.', [['week/#rules', 'New public rules'], ['rules/', 'KQL and Sigma rules'], ['my-rules/', 'Test my rules'], ['coverage/', 'ATT&amp;CK map']]],
  ]
  return [{
    path: '', title: 'HuntDeck', script: 'today.js', description: 'What to hunt today: new threat reports, exploited vulnerabilities and the commands to search for. Free, no account.',
    body: `${intro}
${lead ? leadStory(lead, reports.get(lead.url)!, data.commandsOf(reports.get(lead.url)!), pages.get(lead.url)?.[1]) : '<div class="empty"><p>No report of the last seven days has a command to search for.</p><p>The stories are below, and the <a href="{root}hunts/">ready-made hunts</a> always work.</p></div>'}
${newest.length ? `<section id="newest"><h2>Published ${day === today ? 'today' : longDate(day!).replace(/, \d{4}$/, '')}</h2><p>Everything from that day in UTC, with or without something to hunt. Articles about one event are one line.</p><ul class="links">${newest.slice(0, 12).map(line).join('')}</ul>${newest.length > 12 ? `<details class="more"><summary>${newest.length - 12} more</summary><ul class="links">${newest.slice(12).map(line).join('')}</ul></details>` : ''}</section>` : ''}
<section><h2>The last seven days in short</h2>${short.html}<div class="actions">${copyButton(short.text, 'Copy for your team')}<span class="meta">Plain text for a chat or a stand-up.</span></div></section>
<section><h2>Also worth your time</h2>${areaChips(rest.slice(0, 9))}<ul class="rows stories" id="stories">${rest.slice(0, 9).map(row).join('')}</ul><p class="meta" id="none" hidden>Nothing about this in the stories above. The page for the week has more.</p></section>
${breaches.length ? `<section><h2>Who was hit</h2><p>Breaches and outages that a victim or a publisher reported. The full list is with <a href="{root}news/#breach">all news by subject</a>.</p><ul class="rows stories brief">${breaches.slice(0, 6).map(row).join('')}</ul></section>
` : ''}<section><h2>Attackers use these flaws right now</h2><p>CISA, the US cyber agency, adds a flaw to this list when it has proof that someone exploits it. ${listNote}</p>${since(14).length ? exploitedCards(since(14).slice(0, 9)) : news.catalog ? '<p>Nothing was added in the last 14 days.</p>' : ''}</section>
<section class="strip"><div><h2>Missed a few days?</h2><p>${Count(all.length)} ${plural(all.length, 'story', 'stories')}, ${since(WEEK).length} newly exploited flaws and the latest public rules, on one page.</p></div><a class="button" href="{root}week/">See this week</a></section>
<section><h2>What do you do?</h2><div class="roles">${roles.map(([title, about, links]) => `<div class="role"><h3>${title}</h3><p>${about}</p><ul>${links.map(([href, name]) => `<li><a href="{root}${href}">${name}</a></li>`).join('')}</ul></div>`).join('')}</div></section>`,
  }, {
    path: 'week/', title: 'This week', script: 'today.js', wide: true, description: `Threat stories, exploited vulnerabilities and new public rules, ${longDate(before(today, WEEK - 1))} to ${longDate(today)}.`,
    body: `${heading('This week', `${longDate(before(today, WEEK - 1)).replace(/, \d{4}$/, '')} to ${longDate(today)}. Everything on one page, for people who missed a few days.`)}
<div class="stats">${([[all.length, `${plural(all.length, 'story', 'stories')} from ${new Set(all.flatMap(story => [story, ...story.also]).map(story => story.source)).size} publishers`, '#stories'], [all.filter(story => story.commands).length, 'with commands you can search for', '#stories'], [since(WEEK).length, 'flaws newly listed as exploited', '#exploited'], [fresh.length, `new public ${plural(fresh.length, 'rule')} in 30 days`, '#rules']] as const).filter(([n, , href]) => n || href !== '#rules').map(([n, label, href]) => `<a class="stat" href="${href}"><b>${n}</b><span>${label}</span></a>`).join('')}</div>
<section><h2>Biggest first</h2>${areaChips(useful)}<ul class="rows stories" id="stories">${useful.map(row).join('')}</ul><p class="meta" id="none" hidden>Nothing about this in the last seven days.</p>
${other.length ? `<details class="more"><summary>${other.length} more ${plural(other.length, 'post')} from the same publishers</summary><ul class="links">${other.map(line).join('')}</ul></details>` : ''}
<details class="more"><summary>How the order is made</summary><p>Fixed rules, no opinion. A flaw that CISA lists as exploited counts most, then exploitation that the report describes, then public exploit code. A real intrusion, a named group, a new flaw and commands to search for add to that. A post about the publisher's own product loses points. Every day costs points. Articles about the same flaw are one story. Posts with none of these are in the folded list. Only adverts, webinars and podcasts are left out.</p></details></section>
<section id="exploited"><h2>Newly exploited</h2><p>${listNote} Each flaw is on it because someone uses it.</p>${since(WEEK).length ? exploitedCards(since(WEEK)) : news.catalog ? '<p>Nothing was added in the last seven days.</p>' : ''}</section>
<section id="rules"><h2>New public rules</h2>${fresh.length ? `<p>What ${join([...new Set(fresh.map(rule => rule.source))])} added in the last 30 days, for every kind of log. Open one to read it at its publisher.</p>${freshList(fresh)}` : '<p>Sigma, Elastic and Splunk added none in the last 30 days. <a href="{root}rules/">Search the ones that exist</a>.</p>'}</section>
${weeks.length ? `<section id="earlier"><h2>Earlier weeks</h2><ul class="rows">${weeks.map(week => { const found = weekOf(week); return `<li><a href="{root}week/${week.from}/"><strong>${longDate(week.from).replace(/, \d{4}$/, '')} to ${longDate(week.to)}</strong><span>${found.stories.length} ${plural(found.stories.length, 'story', 'stories')}${found.stories[0] ? `. First: ${text(found.stories[0].title)}` : ''}</span></a></li>` }).join('')}</ul></section>` : ''}
<section><h2>Get it without visiting</h2><p>Add a feed to a reader, or to a channel in Teams or Slack. Each story brings its queries. <a href="{root}hunts.xml">Everything</a>, or only what you run: ${AREAS.map(area => `<a href="{root}hunts-${area.toLowerCase().replace(/\W+/g, '-')}.xml">${area}</a>`).join(', ')}.</p></section>`,
  }, newsPage(data, events, row), ...weeks.map((week, i): Page => {
    const { stories, exploited } = weekOf(week)
    const lines = inShort({ ...week, stories, exploited }, data, pageOf)
    const good = stories.filter(story => story.useful)
    const name = `${longDate(week.from).replace(/, \d{4}$/, '')} to ${longDate(week.to)}`
    return {
      path: `week/${week.from}/`, title: `Week of ${longDate(week.from)}`, script: 'today.js', wide: true, description: `Threat stories and newly exploited flaws, ${name}, in the order of what you could act on.`,
      body: `<p class="crumbs"><a href="{root}week/">This week</a> / ${name}</p>
${heading(name, 'A finished week, for a review or to catch up after a holiday. Biggest first, with what is known about each flaw today.')}
<div class="actions">${weeks[i + 1] ? `<a class="ghost" href="{root}week/${weeks[i + 1]!.from}/">Week before</a>` : ''}${i ? `<a class="ghost" href="{root}week/${weeks[i - 1]!.from}/">Week after</a>` : '<a class="ghost" href="{root}week/">The last seven days</a>'}</div>
<section><h2>In short</h2>${lines.html}<div class="actions">${copyButton(lines.text.replace(/week\/$/, `week/${week.from}/`), 'Copy for your team')}</div></section>
<section><h2>Biggest first</h2>${areaChips(good)}<ul class="rows stories" id="stories">${good.slice(0, 40).map(row).join('')}</ul><p class="meta" id="none" hidden>Nothing about this in that week.</p>${good.length > 40 ? `<p class="meta">${good.length - 40} smaller ones are left out.</p>` : ''}</section>
${exploited.length ? `<section><h2>Newly exploited</h2><p>What CISA added to its list that week.</p>${exploitedCards(exploited)}</section>` : ''}`,
    }
  })]
}

const SUBJECTS: Record<Kind, [title: string, about: string]> = {
  flaw: ['Exploited and critical flaws', 'What to patch, and what attackers already use.'],
  breach: ['Breaches and incidents', 'Who was hit, as the victim or a publisher reported it.'],
  campaign: ['Groups, campaigns and malware', 'Who attacks, and with what.'],
  law: ['Arrests, courts and policy', 'What police, courts and lawmakers did.'],
  research: ['Research and defense', 'Analysis and advice from security teams.'],
  other: ['Also in the news', 'The rest of what security newspapers wrote.'],
}
const NEWS_DAYS = 14
const SHOWN = 12

/** Everything of two weeks, sorted by subject, newest first. */
function newsPage(data: TodayData, events: Events, row: (story: Ranked) => string): Page {
  const { all } = select(data, NEWS_DAYS, events)
  const stories = [...all].sort((a, b) => b.published.localeCompare(a.published) || b.score - a.score)
  const bySubject = KINDS.map(kind => [kind, stories.filter(story => story.kind === kind)] as const).filter(([, list]) => list.length)
  const articles = all.flatMap(story => [story, ...story.also])
  const publishers = new Set(articles.map(story => story.sourceName))
  return {
    path: 'news/', title: 'All news by subject', script: 'today.js', wide: true, description: `Security news of the last ${NEWS_DAYS} days by subject: exploited flaws, breaches, campaigns, arrests and research.`,
    body: `${heading('All news by subject', `The last ${NEWS_DAYS} days from ${publishers.size} publishers, newest first. Several articles about one event are one entry.`)}
<div class="stats">${bySubject.map(([kind, list]) => `<a class="stat" href="#${kind}"><b>${list.length}</b><span>${SUBJECTS[kind][0]}</span></a>`).join('')}</div>
<form class="filters" id="news-filters" hidden><input name="q" type="search" placeholder="Try ransomware, Ivanti or CVE-2026" aria-label="Search the news" autocomplete="off"></form>
${areaChips(stories)}
<p class="meta" id="none" hidden>Nothing about this in the last ${NEWS_DAYS} days.</p>
${bySubject.map(([kind, list]) => `<section id="${kind}" data-subject><h2>${SUBJECTS[kind][0]}</h2><p>${SUBJECTS[kind][1]}</p><ul class="rows stories brief">${list.slice(0, SHOWN).map(row).join('')}</ul>${list.length > SHOWN ? `<details class="more"><summary>${list.length - SHOWN} more</summary><ul class="rows stories brief">${list.slice(SHOWN).map(row).join('')}</ul></details>` : ''}</section>`).join('\n')}
<section><h2>How this page is made</h2><p>HuntDeck reads the feeds of its publishers several times a day. Fixed words in the headline and the teaser decide the subject, so a story can land in the wrong place. From newspapers it shows only the headline and the start of the teaser, and the article stays with them. Articles are joined when they name the same flaw or share enough rare words within four days.</p>
<details class="more"><summary>Publishers with an article here</summary><p>${[...publishers].sort((a, b) => a.localeCompare(b)).map(escape).join(', ')}.</p></details></section>`,
  }
}

const heading = (title: string, lede: string, extra = ''): string => `<div class="page-head"><div><h1>${title}</h1><p class="lede">${lede}</p>${extra}</div></div>`
