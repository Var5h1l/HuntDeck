import { plainTypography } from '../editorial/style.ts'
import { longDate, plural } from '../editorial/words.ts'
import type { Kind } from '../pipeline/events.ts'
import type { Ranked, Story } from '../pipeline/stories.ts'
import { offers, type Item } from './story.ts'
import { escape } from './text.ts'

/** The two boards of the front page: the cards of a day, and the week as blocks. */

const text = (value: string): string => escape(plainTypography(value))
const shortDate = (iso: string): string => longDate(iso).replace(/, \d{4}$/, '')

/** Each subject has a name, and a sign like the suit of a playing card. */
const SUITS: Record<Kind, [name: string, sign: string]> = {
  flaw: ['Flaw', '<path d="M12 3 21 8v8l-9 5-9-5V8z"/><path d="m13 7-3 5h4l-3 5"/>'],
  breach: ['Breach', '<rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7a4 4 0 0 1 7.7-1.5"/>'],
  campaign: ['Campaign', '<circle cx="12" cy="12" r="7.5"/><path d="M12 2v5M12 17v5M2 12h5M17 12h5"/>'],
  law: ['Law', '<path d="M12 3v18M7 21h10M5 7h14M5 7l-3 7a3 3 0 0 0 6 0zM19 7l-3 7a3 3 0 0 0 6 0z"/>'],
  research: ['Research', '<circle cx="10.5" cy="10.5" r="7"/><path d="m16 16 5.5 5.5"/>'],
  other: ['News', '<path d="M4 4h16v16H4zM8 9h8M8 13h8M8 17h5"/>'],
}
const suit = (kind: Kind): string => `<span class="suit"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${SUITS[kind][1]}</svg>${SUITS[kind][0]}</span>`

export interface Entry {
  /** The article of that day. */
  story: Story
  /** The event that it belongs to. */
  event: Ranked
  item?: Item
}

function tile({ story, event, item }: Entry, big = false): string {
  const href = item ? `{root}${item.path}` : /^https?:\/\//.test(story.url) ? story.url : ''
  const link = href ? `<a href="${escape(href)}"${item ? '' : ' rel="noopener"'}>${text(story.title)}</a>` : text(story.title)
  const has = item ? offers(item) : []
  const more = new Set(event.also.map(other => other.source).filter(source => source !== story.source)).size
  return `<li class="tile k-${event.kind}${big ? ' big' : ''}">${suit(event.kind)}<h3>${link}</h3>${big && story.summary ? `<p>${text(story.summary)}</p>` : ''}
<div class="foot">${has.length ? `<ul class="has">${has.slice(0, big ? 6 : 2).map(offer => `<li${offer.strong ? ' class="strong"' : ''}>${escape(offer.text)}</li>`).join('')}${!big && has.length > 2 ? `<li>+${has.length - 2}<span class="visually-hidden"> more</span></li>` : ''}</ul>` : ''}<span class="by">${escape(story.sourceName)}${more ? ` and ${more} ${plural(more, 'other')}` : ''}</span></div></li>`
}

/** One large card and up to eight small ones. Rows of four stay full, and the rest folds away. */
export function dayBoard(entries: readonly Entry[], lead?: Ranked): string {
  // The story at the top of the page is a few lines above, so another one gets the large card.
  const isLead = ({ event }: Entry): boolean => event.url === lead?.url
  const list = [...entries.filter(entry => !isLead(entry)), ...entries.filter(isLead)]
  const beside = Math.min(8, Math.floor((list.length - 1) / 4) * 4)
  const shown = beside ? 1 + beside : Math.min(list.length, 4)
  const rest = list.slice(shown)
  return `<ul class="board${beside ? '' : ' few'}">${list.slice(0, shown).map((entry, i) => tile(entry, !i && beside > 0)).join('')}</ul>${rest.length
    ? `<details class="more"><summary>${rest.length} more</summary><ul class="board few">${rest.map(entry => tile(entry)).join('')}</ul></details>` : ''}`
}

export interface WeekFacts {
  from: string
  to: string
  lead?: { title: string; summary: string; source: string; commands: number; href?: string }
  flaws: { total: number; products: string[] }
  names: { name: string; href: string; reports: number }[]
  /** Commands in the reports of the week, and how many of them no public rule finds. */
  commands: { total: number; silent: number }
  techniques: { id: string; name: string; reports: number }[]
}

/** Every command is a small card. The filled ones are found by nobody. */
function commandCards({ total, silent }: WeekFacts['commands']): string {
  if (total > 160) return ''
  const across = total > 60 ? 20 : 12
  const cell = (i: number): string => `<rect x="${i % across * 14 + 1}" y="${Math.floor(i / across) * 19 + 1}" width="10" height="15" rx="2"${i < silent ? ' class="on"' : ''}/>`
  return `<svg class="hands" viewBox="0 0 ${across * 14 - 2} ${Math.ceil(total / across) * 19 - 2}" aria-hidden="true">${Array.from({ length: total }, (_, i) => cell(i)).join('')}</svg>`
}

const SHOWN = 6

export function weekBoard({ from, to, lead, flaws, names, commands, techniques }: WeekFacts): string {
  const link = (href: string): string => (/^https?:\/\//.test(href) ? escape(href) : `{root}${escape(href)}`)
  const most = techniques[0]?.reports ?? 1
  const blocks = [
    lead ? `<div class="block first"><h3>Hunt first</h3><p class="say">${lead.href ? `<a href="${link(lead.href)}">${text(lead.title)}</a>` : text(lead.title)}</p>${lead.summary ? `<p class="about">${text(lead.summary)}</p>` : ''}<p class="by">${escape(lead.source)}${lead.commands ? `. ${lead.commands} ${plural(lead.commands, 'command')} to search for` : ''}</p></div>` : '',
    flaws.total ? `<div class="block patch"><h3>Patch first</h3><p class="figure"><b>${flaws.total}</b> <span>exploited ${plural(flaws.total, 'flaw')} added by CISA</span></p><ul class="has">${flaws.products.slice(0, SHOWN).map(name => `<li>${escape(name)}</li>`).join('')}${flaws.products.length > SHOWN ? `<li>${flaws.products.length - SHOWN} more</li>` : ''}</ul></div>` : '',
    names.length ? `<div class="block names"><h3>In the reports</h3><ul>${names.map(({ name, href, reports }) => `<li><a href="{root}${escape(href)}">${escape(name)}</a>${reports > 1 ? ` <small>${reports} reports</small>` : ''}</li>`).join('')}</ul></div>` : '',
    commands.silent ? `<div class="block silent"><h3>Nobody watches</h3><div><p class="figure"><b>${commands.silent}</b> <span>of ${commands.total} ${plural(commands.total, 'command')} in these reports ${commands.silent === 1 ? 'is' : 'are'} found by no public Sigma rule</span></p>${commandCards(commands)}</div><p class="by"><a href="{root}missed/">See what rules miss</a></p></div>` : '',
    techniques.length ? `<div class="block used"><h3>Most used</h3><ul>${techniques.map(({ id, name, reports }) => `<li><span>${escape(name)} <small>${escape(id)}</small></span><b>${reports}<span class="visually-hidden"> reports</span></b><svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect width="${Math.round(100 * reports / most)}" height="4"/></svg></li>`).join('')}</ul></div>` : '',
  ].filter(Boolean)
  return blocks.length ? `<div class="week-board">${blocks.join('')}</div>` : `<p>Nothing to sum up from ${shortDate(from)} to ${shortDate(to)}.</p>`
}
