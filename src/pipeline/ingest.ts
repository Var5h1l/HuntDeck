import { isLabPost } from '../engine/noise.ts'
import type { Extractor } from '../engine/extract.ts'
import { articleHtml, get, HIDDEN, isOwnArticle, parseFeed, type FeedItem, type Source } from './feeds.ts'
import { parseReport, type ParsedReport } from './report.ts'
import { loadNamed, loadNames, Names, saveNamed, type Named } from './names.ts'
import { countSigns, loadSigns, mergeSigns, saveSigns, signsIn, type Sighting } from './signs.ts'
import { CATALOG, FORECAST, isPromotion, KEPT_DAYS, loadNews, mainCves, readCatalog, readForecast, saveNews, teaser, updateNews, type News, type Story } from './stories.ts'
import { checksIn, cluesIn, countClues } from './clues.ts'
import { daysBetween } from './ledger.ts'
import { loadReports, loadSeen, saveReport, saveSeen, slugify, type ReportRecord } from './store.ts'

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** Feeds append the site name or a date stamp to the title. */
export const cleanTitle = (title: string, source: string): string =>
  title.replace(HIDDEN, '').replace(new RegExp(`\\s*\\|\\s*${source}$`, 'i'), '').replace(/,?\s*\((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [A-Z][a-z]{2} \d+\w*\)$/, '')

/** Feeds that carry less than this many characters are treated as teasers. */
const FULL_TEXT = 4000

/** What the reader takes from an article. A higher number makes it open the articles of the last weeks once more. */
const READ = 2

type Found = Omit<Story, 'added' | 'exploited'>

/** Every article counts as news, with or without commands to replay. */
function toStory(item: FeedItem, sourceName: string, parsed?: ParsedReport): Found {
  const title = cleanTitle(item.title, sourceName)
  return {
    url: item.url, source: item.source, sourceName, title, published: item.published,
    summary: teaser(item.summary, parsed?.blocks.filter(block => block.form === 'prose').slice(0, 12).map(block => block.text)),
    cves: mainCves(title, item.summary), ...(parsed && item.html.length >= FULL_TEXT && { read: READ }),
  }
}

const idOf = (item: Pick<FeedItem, 'published' | 'source' | 'title'>): string => `${item.published}-${item.source}-${slugify(item.title)}`

/** The facts of an article that a search can use. None when it names no address, hash, technique or file. */
export function toSighting(item: Pick<FeedItem, 'published' | 'source' | 'title' | 'url' | 'summary'>, sourceName: string, parsed: ParsedReport): Sighting | null {
  const title = cleanTitle(item.title, sourceName)
  const signs = signsIn(parsed.blocks.map(block => block.text).join('\n'), new URL(item.url).hostname.split('.').slice(-2).join('.'))
  const clues = cluesIn(parsed.blocks)
  const named = countClues(clues)
  const checks = checksIn(parsed.blocks)
  if (isLabPost(item.title) || (!countSigns(signs) && !parsed.techniques.length && !named && !checks.length)) return null
  return { id: idOf(item), url: item.url, source: item.source, sourceName, title, published: item.published, cves: mainCves(title, item.summary), techniques: parsed.techniques, signs, ...(named && { clues }), ...(checks.length && { checks }) }
}

/** The running text of an article. Commands and tables name files and not people. */
export const prose = (parsed: ParsedReport): string => parsed.blocks.filter(block => block.form === 'prose').map(block => block.text).join('\n')

/** Opens articles that were news before HuntDeck collected addresses and hashes. */
export async function readAgain<T extends Pick<Story, 'published' | 'source' | 'sourceName' | 'title' | 'url' | 'summary'>>(stories: T[], done: (story: T, parsed: ParsedReport) => void): Promise<Sighting[]> {
  const bySource = Map.groupBy(stories, story => story.source)
  const lists = await Promise.all([...bySource.values()].map(async list => {
    const out: Sighting[] = []
    for (const story of list) {
      try {
        const parsed = parseReport(articleHtml(await get(story.url)))
        const sighting = toSighting(story, story.sourceName, parsed)
        if (sighting) out.push(sighting)
        done(story, parsed)
      } catch (error) {
        console.warn(`${story.source}: ${story.url}: ${(error as Error).message}`)
        if (/HTTP (?:403|429)/.test((error as Error).message)) break
      }
      await pause(500)
    }
    return out
  }))
  return lists.flat()
}

function toRecord(item: FeedItem, sourceName: string, extractor: Extractor, parsed: ParsedReport): ReportRecord | null {
  if (isLabPost(item.title)) return null
  const artifacts = extractor.extract(parsed.blocks)
  // A report with only file paths is an indicator list, not tradecraft.
  if (!artifacts.some(artifact => artifact.kind !== 'file')) return null
  return {
    id: idOf(item),
    source: item.source,
    sourceName,
    title: cleanTitle(item.title, sourceName),
    url: item.url,
    published: item.published,
    summary: item.summary,
    techniques: parsed.techniques,
    cves: parsed.cves,
    queries: parsed.queries,
    artifacts,
  }
}

const reason = (error: unknown): string => {
  const { message, cause } = error as Error
  return cause instanceof Error ? `${message}: ${cause.message}` : message
}

export interface IngestResult { source: string; status: 'ok' | 'failed'; items: number; kept: number; error?: string }

/** A list that cannot be read keeps the one from before, and the page shows its date. */
async function catalog(today: string): Promise<ReturnType<typeof readCatalog> | undefined> {
  try { return readCatalog(await get(CATALOG), today) } catch (error) {
    console.warn(`::warning::CISA list not read: ${reason(error)}`)
    return undefined
  }
}

/** The exploit forecast for every vulnerability on the news pages. */
async function forecast(news: News): Promise<News> {
  const recent = (day: string): boolean => daysBetween(day, news.updated) <= KEPT_DAYS
  const ids = [...new Set([...news.stories.filter(story => recent(story.published)).flatMap(story => story.cves), ...news.exploited.filter(item => recent(item.added)).map(item => item.cve)])]
  try {
    const parts: ReturnType<typeof readForecast>[] = []
    for (let i = 0; i < ids.length; i += 80) parts.push(readForecast(await get(`${FORECAST}${ids.slice(i, i + 80).join(',')}`, 'application/json')))
    return { ...news, epss: Object.assign({}, ...parts.map(part => part.scores)) as Record<string, number>, epssDay: parts.find(part => part.day)?.day ?? news.epssDay ?? '' }
  } catch (error) {
    console.warn(`::warning::EPSS not read: ${reason(error)}`)
    return news
  }
}

/** Longest quotation from a newspaper, in characters. */
const PRESS_TEASER = 200

/** Old articles opened in one run, so that a run stays short. */
const AGAIN = 90

/**
 * Reads each feed and skips anything already seen. Every article goes into the
 * news, and the ones that contain replayable tradecraft are stored as reports.
 * One failing source never stops the others.
 */
export async function ingest(sources: Source[], extractor: Extractor, pages = 1, today = new Date().toISOString().slice(0, 10)): Promise<IngestResult[]> {
  const [seen, news, exploited, signs, entries, named] = await Promise.all([loadSeen(), loadNews(), catalog(today), loadSigns(), loadNames(), loadNamed()])
  const names = new Names(entries)
  const name = (url: string, title: string, parsed: ParsedReport): void => {
    const list: Named[] = names.in(title, prose(parsed))
    if (list.length) named.set(url, list)
  }
  const sighted: Sighting[] = []
  const told = new Set(news.stories.map(story => story.url))
  const found: Found[] = []
  const results = await Promise.all(sources.map(async (source): Promise<IngestResult> => {
    let items = 0
    let kept = 0
    const bodies = new Set<string>()
    const visited = new Set<string>()
    let refused = 0
    try {
      for (let page = 1; page <= (source.paged ? pages : 1); page++) {
        const url = page === 1 ? source.feed : `${source.feed}?paged=${page}`
        let batch: FeedItem[]
        try { batch = parseFeed(await get(url), source.id) } catch (error) {
          if (page > 1) break
          throw error
        }
        // Some sites ignore the page number and send the first page again.
        batch = batch.filter(item => !visited.has(item.url) && isOwnArticle(item.url, source) && (!source.only || item.url.includes(source.only)) && (!source.since || item.published >= source.since))
        if (!batch.length) break
        for (const item of batch) visited.add(item.url)
        for (const item of batch) {
          items++
          if (source.press) {
            if (!told.has(item.url) && !isPromotion(item.title) && daysBetween(item.published, today) <= KEPT_DAYS) found.push({ ...toStory(item, source.name), summary: teaser(item.summary, [], PRESS_TEASER), press: true })
            continue
          }
          const isNews = !isPromotion(item.title) && daysBetween(item.published, today) <= KEPT_DAYS
          // Read before there was a news page. The feed still has the headline and the summary.
          if (seen[item.url] && isNews && !told.has(item.url)) found.push(toStory(item, source.name, item.html.length < FULL_TEXT ? undefined : parseReport(item.html)))
          if (seen[item.url] || refused >= 3) continue
          if (item.html.length < FULL_TEXT) {
            await pause(500)
            try {
              item.html = articleHtml(await get(item.url))
              // Two articles with one body means we read the page furniture.
              if (bodies.has(item.html)) throw new Error('no article body found on the page')
              bodies.add(item.html)
            } catch (error) {
              // Leave it unseen so that tomorrow's run tries again.
              if (/HTTP (?:403|429)/.test((error as Error).message)) refused++
              console.warn(`${source.id}: ${item.url}: ${(error as Error).message}`)
              continue
            }
          }
          seen[item.url] = item.published
          const parsed = parseReport(item.html)
          if (isNews) found.push(toStory(item, source.name, parsed))
          if (!isLabPost(item.title)) name(item.url, cleanTitle(item.title, source.name), parsed)
          const sighting = toSighting(item, source.name, parsed)
          if (sighting) sighted.push(sighting)
          const record = toRecord(item, source.name, extractor, parsed)
          if (record) { await saveReport(record); kept++ }
        }
      }
      return { source: source.id, status: 'ok', items, kept }
    } catch (error) {
      return { source: source.id, status: 'failed', items, kept, error: reason(error) }
    }
  }))
  // Reports of the last weeks that the feeds no longer carry.
  for (const report of await loadReports()) if (daysBetween(report.published, today) <= KEPT_DAYS && !told.has(report.url)) {
    found.push({ url: report.url, source: report.source, sourceName: report.sourceName, title: report.title, published: report.published, summary: teaser(report.summary), cves: mainCves(report.title, report.summary) })
  }
  const next = updateNews(news, found, exploited, today)
  const unread = next.stories.filter(story => story.read !== READ && !story.press && daysBetween(story.published, today) <= KEPT_DAYS).slice(0, AGAIN)
  sighted.push(...await readAgain(unread, (story, parsed) => { story.read = READ; name(story.url, story.title, parsed) }))
  await Promise.all([saveSeen(seen), saveNamed(named), saveNews({ ...await forecast(next), checked: new Date().toISOString().slice(0, 16) + 'Z' }), saveSigns(mergeSigns(signs, sighted, today))])
  return results
}
