import { readFile, writeFile } from 'node:fs/promises'
import { Events, isRoundup, kindOf, type Kind } from './events.ts'
import { daysBetween } from './ledger.ts'

export const AREAS = ['Windows', 'Linux', 'macOS', 'Cloud', 'Identity', 'Network devices', 'Web servers', 'Supply chain'] as const
export type Area = typeof AREAS[number]

/** One article from a feed. Facts and a short quotation, never the article. */
export interface Story {
  url: string
  source: string
  sourceName: string
  title: string
  published: string
  /** The day HuntDeck first saw it, so a page can say what is new since a visit. */
  added: string
  summary: string
  /** Only the vulnerabilities it is about. */
  cves: string[]
  /** Those of them that CISA lists as exploited. */
  exploited: string[]
  /** From a newspaper. HuntDeck shows the headline and the teaser of its feed, and never opens the article. */
  press?: true
  /** The article itself was read for addresses, hashes and techniques. The number says by which version of the reader. */
  read?: true | number
}

/** One entry of CISA's Known Exploited Vulnerabilities catalog, which is in the public domain. */
export interface Exploited { cve: string; vendor: string; product: string; name: string; text: string; added: string; ransomware: boolean }

export interface News {
  updated: string
  /** The moment the feeds were last read, in UTC. */
  checked?: string
  /** The day of the CISA list in use. Empty when it was never read. */
  catalog: string
  exploited: Exploited[]
  /** FIRST's forecast for each vulnerability in use here: the chance of exploitation within 30 days, from 0 to 1. */
  epss?: Record<string, number>
  epssDay?: string
  stories: Story[]
}

const FILE = 'data/news.json'
export const KEPT_DAYS = 45
/** Older stories stay for the pages of past weeks. */
export const ARCHIVE_DAYS = 400
export const CATALOG = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

export const FORECAST = 'https://api.first.org/data/v1/epss?cve='

/** Reads FIRST's answer. Anything unexpected throws, and the last forecast stays. */
export function readForecast(text: string): { day: string; scores: Record<string, number> } {
  const { data } = JSON.parse(text) as { data?: { cve: string; epss: string; date: string }[] }
  if (!Array.isArray(data)) throw new Error('not an EPSS answer')
  const valid = data.filter(item => /^CVE-\d{4}-\d{4,7}$/.test(item.cve) && Number(item.epss) >= 0 && Number(item.epss) <= 1)
  return { day: valid[0]?.date ?? '', scores: Object.fromEntries(valid.map(item => [item.cve, Math.round(Number(item.epss) * 1000) / 1000])) }
}

export async function loadNews(): Promise<News> {
  try { return JSON.parse(await readFile(FILE, 'utf8')) as News } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { updated: '', catalog: '', exploited: [], stories: [] }
    throw error
  }
}
export const saveNews = (news: News): Promise<void> => writeFile(FILE, `${JSON.stringify(news, null, 1)}\n`)

/** Posts that sell, invite or celebrate. They are the only ones left out. */
const PROMOTION = /\bwebinar|\bnamed an? .*\bleader\b|\bleader in\b|\bgartner\b|\bforrester\b|\bmarketscape\b|\bmagic quadrant\b|\bstormcast\b|\bpodcast\b|\boffice hours\b|\bcustomer (?:story|stories)\b|\bcase study\b|\bnow (?:generally )?available\b|\bgeneral availability\b|^(?:announcing|introducing|celebrating|welcome|join us|meet us)\b|\bpartner(?:ship|s with)\b|\bawards?\b|\bwe.re hiring\b|\bcfp\b|\bnewsletter\b|\bsponsor|\bwhat.s new in\b|\bproduct update|\broadmap\b|\bROI\b|\bburnout\b|\bacquisition\b|\bwrapped\b|\breplay\b|\binsights edition\b|\bnew \w+(?: \w+)? feature$|\bvisionary\b|\bfrost radar\b|\bbest .*\b(?:tools|vendors|platforms|software|solutions)\b|\btop .*\b(?:tools|vendors|alternatives|companies|platforms)\b|\balternatives (?:in|for|to)\b|\bvirtual event\b|\bbuyer.s guide\b|\bhow to choose\b|\bvendors compared\b|\bproduct showcase\b|\bnew infosec products\b|\bcybersecurity jobs\b|^sponsored\b|\bwebcast\b/i
export const isPromotion = (title: string): boolean => PROMOTION.test(title)

const CVE = /\bCVE-\d{4}-\d{4,7}\b/gi
export const cvesIn = (text: string): string[] => [...new Set((text.match(CVE) ?? []).map(id => id.toUpperCase()))]

/**
 * The vulnerabilities an article is about: only those in its headline or summary.
 * The text also names old ones in passing, and those say nothing about this story.
 */
export const mainCves = (title: string, summary: string): string[] => cvesIn(`${title} ${summary}`).slice(0, 6)

const isProse = (text: string): boolean => text.length > 60 && /[.!?](?:\s|$)|\.\.\.|\u2026/.test(text) && text.split(',').length < text.split(' ').length / 3

/** Feeds put bylines, headings or a list of tags where the summary belongs. */
export function teaser(summary: string, paragraphs: string[] = [], most = 260): string {
  const clean = (text: string): string => text.replace(/\s+/g, ' ').trim().replace(/\s*\[(?:\.\.\.|\u2026)\]$/, '')
    // A heading that lost its line break.
    .replace(/^(?:Overview|Introduction|Background|Summary|Executive [Ss]ummary|Key (?:[Tt]akeaways|[Ff]indings|[Pp]oints))(?=[A-Z])/, '')
    .replace(/^(?:(?:key (?:takeaways|notes|points|findings)|introduction|executive summary|overview|summary|background)\s*:?\s+(?=[A-Z]))+/i, '')
  const first = clean(summary)
  const useful = /^(?:written|research) by\b/i.test(first) || !isProse(first)
    ? paragraphs.map(clean).find(text => isProse(text) && text.length > 90 && !/^(?:written|research|posted|published) (?:by|on)\b/i.test(text)) ?? '' : first
  if (useful.length <= most) return useful
  // Stop at the end of a sentence when there is one.
  const cut = useful.slice(0, most)
  const end = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('? '))
  return end > most / 3 ? cut.slice(0, end + 1) : `${cut.slice(0, cut.lastIndexOf(' '))} ...`
}

const AREA: Record<Area, RegExp> = {
  Windows: /\bwindows\b|\bpowershell\b|\bactive directory\b|\bkerberos\b|\biis\b|\bexchange server\b|\bsharepoint server\b|\bsystem access\b|\bdll\b|\blsass\b|\bdefender\b/i,
  Linux: /\blinux\b|\bbpf\b|\bebpf\b|\bvsphere\b|\besxi\b|\bsystemd\b|\bubuntu\b/i,
  macOS: /\bmacos\b|\bmac users?\b|\bosx\b/i,
  Cloud: /\baws\b|\bazure\b|\bgcp\b|\bgoogle cloud\b|\bcloud(?!flare| check)\b|\bkubernetes\b|\bcontainers?\b|\bmicrosoft 365\b|\bm365\b|\bsaas\b|\bs3\b/i,
  Identity: /\bphish|\baitm\b|\bentra\b|\bokta\b|\boauth\b|\bmfa\b|\bidentit(?:y|ies)\b|\bsession tokens?\b|\bkerberos\b|\bdevice code\b/i,
  'Network devices': /\bivanti\b|\bfortinet|\bforti\w+\b|\bcisco (?:asa|ios|catalyst|sd-wan|secure)|\bpan-os\b|\bcitrix\b|\bnetscaler\b|\bsonicwall\b|\bvpn\b|\bfirewalls?\b|\brouters?\b|\bedge (?:devices?|appliances?)\b|\bjuniper\b|\bf5\b|\bbig-ip\b/i,
  'Web servers': /\bweb ?shells?\b|\biis\b|\bapache\b|\bnginx\b|\bwordpress\b|\bdrupal\b|\bnode\.?js\b|\bphp\b|\btomcat\b|\bcrushftp\b|\bmoveit\b|\bunauthenticated attackers?\b|\bself-hosted\b/i,
  'Supply chain': /\bsupply[- ]chain\b|\bnpm\b|\bpypi\b|\bmalicious (?:packages?|extensions?)\b|\bgithub actions?\b|\bdependency confusion\b/i,
}
export const areasOf = (text: string, platforms: Iterable<string> = []): Area[] => {
  const seen = new Set(platforms)
  return AREAS.filter(area => AREA[area].test(text) || seen.has(area.toLowerCase()))
}

export interface Ranked extends Story {
  kind: Kind
  areas: Area[]
  /** Commands in the report that someone can search for. */
  commands: number
  /** Other articles about the same event. */
  also: Story[]
  score: number
  /** The score before its age counts. */
  value: number
  /** Something in it helps a defender act. The rest is general reading. */
  useful: boolean
  /** Why it ranks where it does, in words. */
  reasons: string[]
}

const PUBLIC_EXPLOIT = /\b(?:public(?:ly available)?|released|working) (?:"[^"]+" )?(?:exploit|proof[- ]of[- ]concept|poc)\b|\bexploit code\b/i
const IN_USE = /\bin the wild\b|\bactively exploit|\bunder active\b|\bis seeing exploitation\b|\bmass exploitation\b|\bwidespread\b.*\bexploit|\bzero-days?\b|\b0-days?\b/i
const INTRUSION = /\bransomware\b|\bintrusions?\b|\bbackdoors?\b|\bstealers?\b|\binfostealers?\b|\bwipers?\b|\brat\b|\bimplants?\b|\bbotnets?\b|\bmalware\b|\bcampaigns?\b|\bthreat (?:actor|group)\b|\bstorm-\d+\b|\bunc\d+\b|\buat-\d+\b|\bapt\d+\b|\blure\b|\bphishing\b/i
/** A named group, or someone who broke in, and not a class of attack. */
const ACTOR = /\b(?:storm-\d+|unc\d+|uat-\d+|apt[- ]?\d+|fin\d+|ta\d+|cl-[a-z]+-\d+|\w+ (?:castle|typhoon|blizzard|sleet|sandstorm|tempest|manticore|raven|spider|panda|kitten|bear))\b|\bthreat actors? (?:gained|used|deployed|exploited)\b/i
/** The publisher explains its own product. */
const OWN_PRODUCT = /\bhelps? (?:you|teams|organi[sz]ations|customers|defenders|protect)\b|\bhow we (?:built|solved|made)\b|\bwe built\b|\bnew (?:capabilit|feature)|^how to (?:export|manage|deploy|set up|choose|connect|integrate)\b/i

/** The subject that most articles about one event have. The first one wins a tie. */
const usual = (kinds: Kind[]): Kind => kinds.reduce((best, kind) => (kinds.filter(k => k === kind).length > kinds.filter(k => k === best).length ? kind : best))

/**
 * Sorts stories by what a defender can act on. The rules are fixed and published:
 * exploited first, then public exploit code, then a real intrusion with commands
 * to search for. Every day costs points.
 */
export function rank(stories: Story[], commandsOf: (story: Story) => { commands: number; platforms: string[] }, today: string, events = new Events(stories), perDay = 4): Ranked[] {
  const ranked = stories.map((story): Ranked => {
    const { commands, platforms } = commandsOf(story)
    const text = `${story.title}. ${story.summary}`
    const reasons: string[] = []
    let score = 0
    const add = (points: number, reason?: string): void => { score += points; if (reason) reasons.push(reason) }
    if (story.exploited.length) add(40, 'Exploited, says CISA')
    else if (IN_USE.test(text)) add(30, 'Exploited, says the report')
    if (PUBLIC_EXPLOIT.test(text)) add(25, 'Exploit code is public')
    if (INTRUSION.test(text)) add(12)
    if (ACTOR.test(text)) add(10)
    if (story.cves.length) add(12)
    if (/\bhunt(?:ing|s)?\b|\bdetect(?:ion|ing)?\b|\babused?\b/i.test(story.title)) add(8)
    const kind = kindOf(story)
    if (kind === 'breach') add(14)
    if (kind === 'law') add(4)
    if (isRoundup(story.title)) add(-60)
    if (OWN_PRODUCT.test(text)) add(-15)
    if (commands) add(20 + Math.min(commands, 10))
    const useful = score > 0
    const value = score
    add(-perDay * Math.max(0, daysBetween(story.published, today)))
    return { ...story, kind, areas: areasOf(text, platforms), commands, also: [], score, value, useful, reasons }
  }).sort((a, b) => b.score - a.score || b.published.localeCompare(a.published) || a.url.localeCompare(b.url))
  // Four publishers on one event are one story. The research leads, because it has what to search for.
  const out: Ranked[] = []
  for (const story of ranked) {
    const at = out.findIndex(other => [other, ...other.also].some(one => events.same(one, story)))
    if (at < 0) { out.push(story); continue }
    const first = out[at]!
    const swap = Boolean(first.press && !story.press)
    const [lead, more] = swap ? [story, first] : [first, story]
    out[at] = {
      ...lead, also: [...first.also, ...(swap ? [{ ...more, also: [] }] : [more])], areas: AREAS.filter(area => lead.areas.includes(area) || more.areas.includes(area)),
      kind: usual([kindOf(lead), ...[...first.also, more].map(kindOf)]), score: first.score, value: Math.max(lead.value, more.value), useful: first.useful || story.useful,
      cves: [...new Set([...lead.cves, ...more.cves])], exploited: [...new Set([...lead.exploited, ...more.exploited])],
      reasons: [...new Set([...first.reasons, ...story.reasons])].filter((reason, _, all) => reason !== 'Exploited, says the report' || !all.includes('Exploited, says CISA')),
    }
  }
  return out
}

interface CatalogEntry { cveID: string; vendorProject: string; product: string; vulnerabilityName: string; dateAdded: string; shortDescription: string; knownRansomwareCampaignUse: string }

/** Reads the CISA list. Anything unexpected throws, so a broken answer never empties the page. */
export function readCatalog(text: string, today: string): { day: string; ids: Set<string>; recent: Exploited[] } {
  const { dateReleased, vulnerabilities } = JSON.parse(text) as { dateReleased?: string; vulnerabilities?: CatalogEntry[] }
  if (!Array.isArray(vulnerabilities) || vulnerabilities.length < 500 || !/^\d{4}-\d\d-\d\d/.test(dateReleased ?? '')) throw new Error('not the CISA list')
  const valid = vulnerabilities.filter(item => /^CVE-\d{4}-\d{4,7}$/.test(item.cveID) && /^\d{4}-\d\d-\d\d$/.test(item.dateAdded))
  return {
    day: dateReleased!.slice(0, 10), ids: new Set(valid.map(item => item.cveID)),
    recent: valid.filter(item => daysBetween(item.dateAdded, today) <= ARCHIVE_DAYS)
      .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || a.cveID.localeCompare(b.cveID))
      .map(item => ({
        cve: item.cveID, vendor: item.vendorProject, product: item.product, name: item.vulnerabilityName, text: item.shortDescription.slice(0, 500),
        added: item.dateAdded, ransomware: item.knownRansomwareCampaignUse === 'Known',
      })),
  }
}

/** Adds what is new, drops what is old and marks what CISA lists. */
export function updateNews(news: News, found: Omit<Story, 'added' | 'exploited'>[], catalog: ReturnType<typeof readCatalog> | undefined, today: string): News {
  const stories = new Map(news.stories.map(story => [story.url, story]))
  for (const item of found) if (!stories.has(item.url)) stories.set(item.url, { ...item, added: today, exploited: [] })
  return {
    ...news, updated: today, catalog: catalog?.day ?? news.catalog, exploited: catalog?.recent ?? news.exploited.filter(item => daysBetween(item.added, today) <= ARCHIVE_DAYS),
    stories: [...stories.values()].filter(story => daysBetween(story.published, today) <= ARCHIVE_DAYS && story.published <= today && !isPromotion(story.title)
      && (!story.press || daysBetween(story.published, today) <= KEPT_DAYS || ['flaw', 'breach'].includes(kindOf(story))))
      .map(story => ({ ...story, exploited: catalog ? story.cves.filter(cve => catalog.ids.has(cve)) : story.exploited }))
      .sort((a, b) => b.published.localeCompare(a.published) || a.url.localeCompare(b.url)),
  }
}
