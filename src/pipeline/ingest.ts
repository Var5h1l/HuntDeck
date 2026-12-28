import { isLabPost } from '../engine/noise.ts'
import type { Extractor } from '../engine/extract.ts'
import { articleHtml, get, parseFeed, type FeedItem, type Source } from './feeds.ts'
import { parseReport, type ParsedReport } from './report.ts'
import { CATALOG, isPromotion, KEPT_DAYS, loadNews, mainCves, readCatalog, saveNews, teaser, updateNews, type Story } from './stories.ts'
import { daysBetween } from './ledger.ts'
import { loadReports, loadSeen, saveReport, saveSeen, slugify, type ReportRecord } from './store.ts'

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** Feeds append the site name or a date stamp to the title. */
export const cleanTitle = (title: string, source: string): string =>
  title.replace(new RegExp(`\\s*\\|\\s*${source}$`, 'i'), '').replace(/,?\s*\((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [A-Z][a-z]{2} \d+\w*\)$/, '')

/** Feeds that carry less than this many characters are treated as teasers. */
const FULL_TEXT = 4000

type Found = Omit<Story, 'added' | 'exploited'>

/** Every article counts as news, with or without commands to replay. */
function toStory(item: FeedItem, sourceName: string, parsed?: ParsedReport): Found {
  const title = cleanTitle(item.title, sourceName)
  return {
    url: item.url, source: item.source, sourceName, title, published: item.published,
    summary: teaser(item.summary, parsed?.blocks.filter(block => block.form === 'prose').slice(0, 12).map(block => block.text)),
    cves: mainCves(title, item.summary),
  }
}

function toRecord(item: FeedItem, sourceName: string, extractor: Extractor, parsed: ParsedReport): ReportRecord | null {
  if (isLabPost(item.title)) return null
  const artifacts = extractor.extract(parsed.blocks)
  // A report with only file paths is an indicator list, not tradecraft.
  if (!artifacts.some(artifact => artifact.kind !== 'file')) return null
  return {
    id: `${item.published}-${item.source}-${slugify(item.title)}`,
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

/**
 * Reads each feed and skips anything already seen. Every article goes into the
 * news, and the ones that contain replayable tradecraft are stored as reports.
 * One failing source never stops the others.
 */
export async function ingest(sources: Source[], extractor: Extractor, pages = 1, today = new Date().toISOString().slice(0, 10)): Promise<IngestResult[]> {
  const [seen, news, exploited] = await Promise.all([loadSeen(), loadNews(), catalog(today)])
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
        batch = batch.filter(item => !visited.has(item.url) && (!source.only || item.url.includes(source.only)))
        if (!batch.length) break
        for (const item of batch) visited.add(item.url)
        for (const item of batch) {
          items++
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
  await Promise.all([saveSeen(seen), saveNews(updateNews(news, found, exploited, today))])
  return results
}
