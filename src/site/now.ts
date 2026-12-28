import { daysBetween } from '../pipeline/ledger.ts'
import type { Sighting } from '../pipeline/signs.ts'

export interface NowRow { id: string; reports: Sighting[]; earlier: number; trend?: 'new' | 'up' }
export interface Now { recent: number; before: number; rows: NowRow[] }

const RECENT = 30
const BEFORE = 90
/** One or two reports are no trend. */
const LEAST = 3

/** Which techniques the reports of the last 30 days name, against the 60 days before that. */
export function techniquesNow(sightings: Sighting[], today: string, known: (id: string) => boolean): Now {
  const named = sightings.filter(item => item.techniques.length)
  const recent = named.filter(item => daysBetween(item.published, today) < RECENT)
  const before = named.filter(item => daysBetween(item.published, today) >= RECENT && daysBetween(item.published, today) < BEFORE)
  const rows = [...new Set(recent.flatMap(item => item.techniques))].filter(known).flatMap((id): NowRow[] => {
    const reports = recent.filter(item => item.techniques.includes(id))
    if (reports.length < LEAST) return []
    const earlier = before.filter(item => item.techniques.includes(id)).length
    const grew = before.length > 0 && reports.length / recent.length >= 2 * earlier / before.length
    return [{ id, reports, earlier, ...(before.length && !earlier ? { trend: 'new' as const } : grew && { trend: 'up' as const }) }]
  })
  return { recent: recent.length, before: before.length, rows: rows.sort((a, b) => b.reports.length - a.reports.length || a.earlier - b.earlier || a.id.localeCompare(b.id)).slice(0, 24) }
}
