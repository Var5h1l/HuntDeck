import { plainTypography } from '../editorial/style.ts'
import { longDate, plural } from '../editorial/words.ts'
import type { Hunted } from '../engine/hunt.ts'
import { daysBetween } from '../pipeline/ledger.ts'
import { nameSlug, type Entry, type NameKind, type NamesByUrl } from '../pipeline/names.ts'
import { countSigns } from '../pipeline/signs.ts'
import type { Attack } from '../pipeline/knowledge.ts'
import { huntCard, type Dossier } from './dossier.ts'
import type { Page } from './html.ts'
import { escape, icon } from './text.ts'

export interface Mention { url: string; title: string; source: string; date: string; /** Its page here, when it has one. */ id?: string; /** The page of the story, when the news has it. */ page?: string; /** One of the names the report uses most. */ central: boolean }
export interface Who { slug: string; name: string; kind: NameKind; entry?: Entry; reports: Mention[] }

export interface Article { url: string; title: string; source: string; date: string }

const KINDS: Record<NameKind, [title: string, about: string, one: string]> = {
  group: ['Groups', 'Who is behind it, by the name the publisher gave them.', 'Group'],
  malware: ['Malware', 'Ransomware, stealers, backdoors and loaders.', 'Malware'],
  tool: ['Tools', 'Made for administrators or testers, and used by attackers.', 'Tool'],
}

/** Everyone and everything that the reports are about, most recent first. */
export function collectWho(named: NamesByUrl, entries: Entry[], articles: Iterable<Article>, dossiers: ReadonlyMap<string, Dossier>, storyOf: (url: string) => string | undefined = () => undefined): Map<string, Who> {
  const byId = new Map(entries.map(entry => [entry.id, entry]))
  const pages = new Map([...dossiers].map(([id, item]) => [item.about.url, id]))
  const out = new Map<string, Who>()
  for (const article of new Map([...articles].map(item => [item.url, item])).values()) (named.get(article.url) ?? []).forEach(({ name, kind, id }, i) => {
    const slug = nameSlug(name)
    const entry = id ? byId.get(id) : undefined
    const who = out.get(slug) ?? { slug, name, kind, ...(entry && { entry }), reports: [] }
    const page = pages.get(article.url)
    const story = storyOf(article.url)
    who.reports.push({ ...article, title: plainTypography(article.title), ...(page && { id: page }), ...(story && { page: story }), central: i < 3 })
    out.set(slug, who)
  })
  for (const who of out.values()) who.reports.sort((a, b) => b.date.localeCompare(a.date) || a.title.localeCompare(b.title))
  return new Map([...out].sort(([, a], [, b]) => b.reports[0]!.date.localeCompare(a.reports[0]!.date) || b.reports.length - a.reports.length || a.name.localeCompare(b.name)))
}

const MOST = 25

/** The tested hunts from the reports about it. Commands that contain its name go first, and for a tool they are the only ones that count. */
export function huntsFor(who: Who, dossiers: ReadonlyMap<string, Dossier>): Hunted[] {
  const names = [who.name, ...who.entry?.also ?? []].map(name => name.toLowerCase()).filter(name => name.length > 3)
  const says = (hunt: Hunted): boolean => names.some(name => hunt.raw.toLowerCase().includes(name))
  const all = (list: Mention[]): Hunted[] => list.flatMap(item => (item.id ? dossiers.get(item.id)?.hunts ?? [] : []))
  const central = who.reports.filter(item => item.central)
  const own = who.kind === 'tool' ? all(who.reports).filter(says) : all(central)
  const unique = [...new Map(own.map(hunt => [JSON.stringify([hunt.kind, hunt.platform, hunt.program, [...hunt.all].sort()]), hunt])).values()]
  return unique.map((hunt, i) => ({ hunt, i })).sort((a, b) => Number(says(b.hunt)) - Number(says(a.hunt)) || (a.hunt.normal ?? 0) - (b.hunt.normal ?? 0) || a.i - b.i).slice(0, MOST).map(({ hunt }) => hunt)
}

const reportList = (reports: Mention[]): string => `<ul class="rows">${reports.map(item => `<li><a href="${item.page ? `{root}${item.page}` : item.id ? `{root}reports/${item.id}/` : escape(item.url)}"${item.page || item.id ? '' : ' rel="noopener"'}><strong>${escape(item.title)}</strong><span>${escape(item.source)}</span></a><time class="meta" datetime="${item.date}">${longDate(item.date)}</time></li>`).join('')}</ul>`

export interface WhoData {
  who: ReadonlyMap<string, Who>
  dossiers: ReadonlyMap<string, Dossier>
  attack: Attack
  normal: number
  updated: string
  /** Public Sigma rules for a technique. */
  rulesFor: (technique: string) => number
}

function whoPage(who: Who, { dossiers, attack, normal, updated, rulesFor }: WhoData): Page {
  const { name, kind, entry, reports, slug } = who
  const hunts = huntsFor(who, dossiers)
  const signs = reports.filter(item => item.central && item.id && daysBetween(item.date, updated) <= 90).map(item => ({ item, n: countSigns(dossiers.get(item.id!)?.sighting?.signs ?? {}) })).filter(({ n }) => n)
  const techniques = (entry?.techniques ?? []).filter(id => attack.techniques[id]).map(id => ({ id, name: attack.techniques[id]!.name, rules: rulesFor(id) }))
  const open = techniques.filter(item => !item.rules)
  const covered = techniques.filter(item => item.rules).sort((a, b) => a.rules - b.rules || a.id.localeCompare(b.id))
  const attackLink = entry && `https://attack.mitre.org/${entry.kind === 'group' ? 'groups' : 'software'}/${entry.id}/`
  const say = (item: typeof techniques[number]): string => `<a href="${item.rules ? `{root}techniques/${item.id.slice(0, 5)}/` : `https://attack.mitre.org/techniques/${item.id.replace('.', '/')}/`}"${item.rules ? '' : ' rel="noopener"'}>${escape(item.name)} <small>${item.id}</small></a>`
  return {
    path: `who/${slug}/`, title: `${name}: reports and hunts`, description: `${reports.length} public ${plural(reports.length, 'report')} about ${name}, with ${hunts.length ? 'tested hunts for what the attackers ran' : 'its techniques'}.`,
    body: `<p class="crumbs"><a href="{root}who/">Groups and malware</a> / ${KINDS[kind][2]}</p>
<div class="page-head"><div><h1>${escape(name)}</h1><p class="lede">${entry ? `${escape(plainTypography(entry.about))}` : `${KINDS[kind][2]}, by the name that publishers use. MITRE ATT&amp;CK does not describe it under this name.`}</p>${entry?.also?.length ? `<p>Also called ${entry.also.slice(0, 12).map(escape).join(', ')}.</p>` : ''}</div></div>
<div class="actions">${hunts.length ? `<a class="primary" href="#hunt">Hunt for it</a><a class="ghost" href="{root}build/?who=${slug}">Change this hunt</a>` : ''}${attackLink ? `<a class="ghost" href="${attackLink}" rel="noopener">Open in ATT&amp;CK</a>` : ''}</div>
${hunts.length ? `<section><p>${kind === 'tool' ? `These are commands with ${escape(name)} in them, from public reports.` : `This is what attackers ran in the reports about ${escape(name)}. Other groups use some of the same commands, so a hit is a reason to look and no proof of who it was.`}</p>${huntCard(hunts, { title: `Hunt for ${name}`, url: `https://huntdeck.tech/who/${slug}/`, source: 'HuntDeck, from public threat reports', date: updated }, normal)}</section>` : ''}
<section><h2>${reports.length} ${plural(reports.length, 'report')}</h2>${reportList(reports.slice(0, 20))}${reports.length > 20 ? `<details class="more"><summary>${reports.length - 20} older ${plural(reports.length - 20, 'report')}</summary>${reportList(reports.slice(20))}</details>` : ''}</section>
${signs.length ? `<section><h2>Addresses and hashes</h2><p>From the reports of the last 90 days that are mostly about ${escape(name)}. Open one to copy them as a query.</p><ul class="links">${signs.slice(0, 8).map(({ item, n }) => `<li><a href="{root}reports/${item.id}/#signs">${n} ${plural(n, 'entry', 'entries')}</a><span class="meta">${escape(item.title)}, ${longDate(item.date)}</span></li>`).join('')}</ul></section>` : ''}
${techniques.length ? `<section><h2>What ATT&amp;CK says it does</h2><p>${techniques.length} ${plural(techniques.length, 'technique')}, from all public reports that MITRE has read. ${open.length ? `For ${open.length} of them, no public Sigma rule exists for the logs that HuntDeck reads.` : 'Each has at least one public Sigma rule.'}</p>
${open.length ? `<h3>No public rule</h3><p>${open.map(say).join(', ')}.</p>` : ''}${covered.length ? `<h3>Public rules exist, fewest first</h3><ul class="plain two">${covered.slice(0, 40).map(item => `<li>${say(item)} <span class="meta">${item.rules} ${plural(item.rules, 'rule')}</span></li>`).join('')}</ul>${covered.length > 40 ? `<p class="meta">and ${covered.length - 40} more in ATT&amp;CK</p>` : ''}` : ''}</section>` : ''}
<p class="meta">HuntDeck lists a report here when its headline has the name, or its text says it at least three times. Publishers use different names for the same attackers, so two pages can be about one group.</p>`,
  }
}

export function whoPages(data: WhoData): Page[] {
  const all = [...data.who.values()]
  const recent = (who: Who): number => who.reports.filter(item => daysBetween(item.date, data.updated) < 30).length
  const hot = all.filter(who => who.kind !== 'tool' && recent(who)).sort((a, b) => recent(b) - recent(a) || b.reports[0]!.date.localeCompare(a.reports[0]!.date)).slice(0, 6)
  const row = (who: Who): string => {
    const n = huntsFor(who, data.dossiers).length
    return `<li data-row><a href="{root}who/${who.slug}/"><strong>${escape(who.name)}</strong><span>${who.entry?.also?.length ? `Also ${who.entry.also.slice(0, 5).map(escape).join(', ')}. ` : ''}${who.reports.length} ${plural(who.reports.length, 'report')}${n ? `, ${n} tested ${plural(n, 'hunt')}` : ''}</span></a><time class="meta" datetime="${who.reports[0]!.date}">${longDate(who.reports[0]!.date)}</time></li>`
  }
  return [{
    path: 'who/', title: 'Groups and malware', script: 'filter.js', wide: true, description: `${all.length} attacker groups, malware families and tools from public threat reports, each with hunts to copy.`,
    body: `<div class="page-head"><div><h1>Groups and malware</h1><p class="lede">${all.length} names from public threat reports. Open one to get its reports and one hunt for what the attackers ran.</p></div><input id="filter" type="search" placeholder="Try Akira or Storm-0501" aria-label="Filter names" autocomplete="off" hidden></div>
${hot.length ? `<section><h2>In the news this month</h2><div class="cards tools">${hot.map(who => { const n = huntsFor(who, data.dossiers).length; return `<a class="card" href="{root}who/${who.slug}/"><strong>${escape(who.name)}</strong><span class="clamp">${escape(plainTypography(who.reports[0]!.title))}</span><em>${recent(who)} ${plural(recent(who), 'report')} in 30 days${n ? `, ${n} tested ${plural(n, 'hunt')}` : ''}</em></a>` }).join('')}</div></section>` : ''}
${(Object.keys(KINDS) as NameKind[]).map(kind => { const list = all.filter(who => who.kind === kind); return `<section data-group id="${kind}"><h2>${KINDS[kind][0]} <span class="meta">${list.length}</span></h2><p>${KINDS[kind][1]}</p><ul class="rows">${list.map(row).join('')}</ul></section>` }).join('\n')}
<p class="meta">Names, other names and techniques come from MITRE ATT&amp;CK where it has them. ${icon('reports')} The date is the day of the newest report here, and not the day of an attack.</p>`,
  }, ...all.map(who => whoPage(who, data))]
}
