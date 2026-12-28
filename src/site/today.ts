import { plainTypography } from '../editorial/style.ts'
import { Count, longDate, plural } from '../editorial/words.ts'
import { daysBetween, type Behaviour } from '../pipeline/ledger.ts'
import { AREAS, rank, type Exploited, type News, type Ranked } from '../pipeline/stories.ts'
import type { ReportRecord } from '../pipeline/store.ts'
import type { Rule } from '../engine/types.ts'
import { countSigns } from '../pipeline/signs.ts'
import type { Dossier } from './dossier.ts'
import type { Page } from './html.ts'
import { copyButton, ruleRow } from './result.ts'
import { escape } from './text.ts'

export interface TodayData {
  news: News
  reports: ReportRecord[]
  commandsOf: (report: ReportRecord) => Behaviour[]
  rules: readonly Rule[]
  commit: string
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

const RULES: Record<string, string> = {
  silent: '<strong>No public rule finds this.</strong> Search for it yourself.',
  inconclusive: 'The report shortens this one. Search for the part that is shown.',
  depends: 'A public rule may find this. It depends on details that the report leaves out.',
  weak: 'Only a hunting or low-severity rule finds this, so it would probably not raise an alert.',
  fires: 'Public rules would alert on this. Check that yours do.',
}

/** The story that leads the page, taken apart like an answer: each command beside what it means for you. */
function leadStory(story: Ranked, report: ReportRecord, items: Behaviour[], dossier?: Dossier): string {
  const commands = huntable(items)
  const silent = commands.filter(b => b.verdict.outcome === 'silent').length
  const page = `{root}reports/${report.id}/`
  return `<article class="triage lead t-${story.reasons.length ? 'serious' : 'check'}"><div class="flood">
<header><span class="mark" aria-hidden="true">!</span><h2>${text(story.title)}</h2><ul>${[...story.reasons, story.areas.join(', '), `${commands.length} ${plural(commands.length, 'command')} to search for`, silent ? `${silent} of them ${silent === 1 ? 'is' : 'are'} found by no public rule` : '', dossier?.hunts.length ? 'Tested hunt in KQL, Sigma, Splunk and ES|QL' : ''].filter(Boolean).map(line => `<li>${escape(line)}</li>`).join('')}</ul></header>
<p class="from">${text(story.summary)} <span class="byline-in">${outside(story.url, escape(story.sourceName))}, ${longDate(story.published)}</span></p>
<ol class="apart searches">${commands.slice(0, 3).map(b => `<li><a href="{root}behaviors/${b.id}/"><code>${escape(b.artifact.raw.length > 190 ? `${b.artifact.raw.slice(0, 186)} ...` : b.artifact.raw)}</code></a><p>${RULES[b.verdict.outcome]!}</p></li>`).join('')}</ol>
<div class="actions"><a class="primary" href="${page}">Open this hunt</a>${copyButton(commands.map(b => b.artifact.raw).join('\n'), commands.length === 1 ? 'Copy the command' : `Copy ${commands.length} commands`)}${outside(story.url, 'Read the report', 'ghost')}</div>
${story.also.length ? `<p class="more-on">Also on this: ${story.also.slice(0, 5).map(other => outside(other.url, escape(other.sourceName))).join(', ')}</p>` : ''}
</div></article>`
}

function storyRow(story: Ranked, reports: Map<string, ReportRecord>, pages: ReadonlyMap<string, [id: string, dossier: Dossier]>, epss: Record<string, number>): string {
  const [id, dossier] = pages.get(story.url) ?? [story.commands ? reports.get(story.url)?.id : undefined]
  const report = id
  const signs = dossier?.sighting ? countSigns(dossier.sighting.signs) : 0
  // A small chance is no news.
  const chance = story.exploited.length ? 0 : Math.max(0, ...story.cves.map(cve => epss[cve] ?? 0))
  const title = `<strong>${text(story.title)}</strong>`
  const also = story.also.filter((other, i, all) => other.source !== story.source && all.findIndex(item => item.source === other.source) === i)
  return `<li data-story="${story.added}" data-areas="${escape(story.areas.join('|'))}"><div>${report ? `<a href="{root}reports/${report}/">${title}</a>` : outside(story.url, title)}
<p>${text(story.summary)}</p>
<p class="tags">${story.reasons.map((reason, i) => `<span class="tag ${i ? '' : 'rare'}">${escape(reason)}</span>`).join('')}${story.commands ? `<span class="tag hunt">${story.commands} ${plural(story.commands, 'command')} to hunt</span>` : ''}${signs ? `<span class="tag">${signs} ${plural(signs, 'address or hash', 'addresses and hashes')}</span>` : ''}${chance >= .1 ? `<span class="tag">${Math.round(chance * 100)}% chance of exploitation in 30 days</span>` : ''}${story.areas.slice(0, 3).map(area => `<span class="tag">${area}</span>`).join('')}</p>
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
export function select({ news, reports, commandsOf }: Pick<TodayData, 'news' | 'reports' | 'commandsOf'>): Selection {
  const byUrl = new Map(reports.map(report => [report.url, report]))
  const recent = news.stories.filter(story => daysBetween(story.published, news.updated) < WEEK)
  const all = rank(recent, story => {
    const report = byUrl.get(story.url)
    const items = report ? commandsOf(report) : []
    return { commands: huntable(items).length, platforms: items.map(b => b.artifact.platform) }
  }, news.updated)
  const lead = all.find(story => story.commands)
  return { ...(lead && { lead }), rest: all.filter(story => story !== lead && story.useful), all }
}

export function todayPages(data: TodayData): Page[] {
  const { news, rules, commit } = data
  const reports = new Map(data.reports.map(report => [report.url, report]))
  const { lead, rest, all } = select(data)
  const pages = new Map([...data.dossiers ?? []].map(([id, item]) => [item.about.url, [id, item] as [string, Dossier]]))
  const row = (story: Ranked): string => storyRow(story, reports, pages, data.epss ?? {})
  const today = news.updated
  const useful = all.filter(story => story.useful)
  const other = all.filter(story => !story.useful)
  const since = (days: number) => news.exploited.filter(item => daysBetween(item.added, today) < days)
  const fresh = rules.filter(rule => rule.date && daysBetween(rule.date.replaceAll('/', '-'), today) < 30 && daysBetween(rule.date.replaceAll('/', '-'), today) >= 0).sort((a, b) => b.date.localeCompare(a.date))
  const listNote = news.catalog ? `The list is from ${longDate(news.catalog)}.` : 'The list could not be read yet.'
  const intro = `${heading('What to hunt today', `${dayName(today)}. The threat news of the last seven days, sorted by what you can act on.`, `<p class="since" id="since" role="status" hidden></p>`)}`
  const roles: [string, string, [string, string][]][] = [
    ['I hunt', 'Pick a question and answer it from your logs.', [['hunts/', `${data.hunts} ready-made hunts`], ['missed/', `${data.missed} attacks that public rules miss`], ['programs/', 'How attackers use a tool'], ['list/', 'My hunt list']]],
    ['I follow threats', 'Catch up, then dig into the source.', [['week/', 'This week on one page'], ['now/', 'What attackers do now'], ['signs/', 'Addresses and hashes'], ['reports/', `${data.reports.length} reports with commands`]]],
    ['I write detections', 'Find the holes, then fill them.', [['rules/', 'KQL and Sigma rules'], ['my-rules/', 'Test my rules'], ['coverage/', 'ATT&amp;CK map']]],
  ]
  return [{
    path: '', title: 'HuntDeck', script: 'today.js', description: 'What to hunt today: new threat reports, exploited vulnerabilities and the commands to search for. Free, no account.',
    body: `${intro}
${lead ? leadStory(lead, reports.get(lead.url)!, data.commandsOf(reports.get(lead.url)!), pages.get(lead.url)?.[1]) : '<div class="empty"><p>No report of the last seven days has a command to search for.</p><p>The stories are below, and the <a href="{root}hunts/">ready-made hunts</a> always work.</p></div>'}
<section><h2>Also worth your time</h2>${areaChips(rest.slice(0, 9))}<ul class="rows stories" id="stories">${rest.slice(0, 9).map(row).join('')}</ul><p class="meta" id="none" hidden>Nothing about this in the stories above. The page for the week has more.</p></section>
<section><h2>Attackers use these flaws right now</h2><p>CISA, the US cyber agency, adds a flaw to this list when it has proof that someone exploits it. ${listNote}</p>${since(14).length ? exploitedCards(since(14).slice(0, 9)) : news.catalog ? '<p>Nothing was added in the last 14 days.</p>' : ''}</section>
<section class="strip"><div><h2>Missed a few days?</h2><p>${Count(all.length)} ${plural(all.length, 'story', 'stories')}, ${since(WEEK).length} newly exploited flaws and the latest public rules, on one page.</p></div><a class="button" href="{root}week/">See this week</a></section>
<section><h2>What do you do?</h2><div class="roles">${roles.map(([title, about, links]) => `<div class="role"><h3>${title}</h3><p>${about}</p><ul>${links.map(([href, name]) => `<li><a href="{root}${href}">${name}</a></li>`).join('')}</ul></div>`).join('')}</div></section>`,
  }, {
    path: 'week/', title: 'This week', script: 'today.js', wide: true, description: `Threat stories, exploited vulnerabilities and new public rules, ${longDate(before(today, WEEK - 1))} to ${longDate(today)}.`,
    body: `${heading('This week', `${longDate(before(today, WEEK - 1)).replace(/, \d{4}$/, '')} to ${longDate(today)}. Everything on one page, for people who missed a few days.`)}
<div class="stats">${([[all.length, `${plural(all.length, 'story', 'stories')} from ${new Set(all.flatMap(story => [story, ...story.also]).map(story => story.source)).size} publishers`, '#stories'], [all.filter(story => story.commands).length, 'with commands you can search for', '#stories'], [since(WEEK).length, 'flaws newly listed as exploited', '#exploited'], [fresh.length, `new public ${plural(fresh.length, 'rule')} in 30 days`, '#rules']] as const).filter(([n, , href]) => n || href !== '#rules').map(([n, label, href]) => `<a class="stat" href="${href}"><b>${n}</b><span>${label}</span></a>`).join('')}</div>
<section><h2>Biggest first</h2>${areaChips(useful)}<ul class="rows stories" id="stories">${useful.map(row).join('')}</ul><p class="meta" id="none" hidden>Nothing about this in the last seven days.</p>
${other.length ? `<details class="more"><summary>${other.length} more ${plural(other.length, 'post')} from the same publishers</summary><ul class="links">${other.map(story => `<li>${outside(story.url, text(story.title))}<span class="meta">${escape(story.sourceName)}, ${longDate(story.published)}</span></li>`).join('')}</ul></details>` : ''}
<details class="more"><summary>How the order is made</summary><p>Fixed rules, no opinion. A flaw that CISA lists as exploited counts most, then exploitation that the report describes, then public exploit code. A real intrusion, a named group, a new flaw and commands to search for add to that. A post about the publisher's own product loses points. Every day costs points. Articles about the same flaw are one story. Posts with none of these are in the folded list. Only adverts, webinars and podcasts are left out.</p></details></section>
<section id="exploited"><h2>Newly exploited</h2><p>${listNote} Each flaw is on it because someone uses it.</p>${since(WEEK).length ? exploitedCards(since(WEEK)) : news.catalog ? '<p>Nothing was added in the last seven days.</p>' : ''}</section>
<section id="rules"><h2>New public rules</h2>${fresh.length ? `<p>Published for Sigma in the last 30 days. Open one to copy it.</p><ul class="rules boxed">${fresh.slice(0, 15).map(rule => ruleRow(rule, commit)).join('')}</ul>` : '<p>None in the last 30 days for programs, scripts, files, the registry or pipes. HuntDeck does not read rules for other logs yet, such as network, DNS and web server logs. <a href="{root}rules/">Search the ones that exist</a>.</p>'}</section>`,
  }]
}

const heading = (title: string, lede: string, extra = ''): string => `<div class="page-head"><div><h1>${title}</h1><p class="lede">${lede}</p>${extra}</div></div>`
