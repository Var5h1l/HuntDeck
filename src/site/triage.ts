import { DETAIL, HEADLINE, type Finding, type Precedent, type Triage } from '../triage/assess.ts'
import type { Decision } from '../triage/memory.ts'
import type { ProgramNote } from '../pipeline/knowledge.ts'
import { defang } from '../toolbox.ts'
import { programOf } from '../engine/events.ts'
import { isAlerting } from '../engine/verdict.ts'
import type { Step, Story } from '../triage/story.ts'
import { BLIND, RANK, STORY } from '../triage/story.ts'
import { copyButton, microsoftQueries, ruleRow } from './result.ts'
import { escape, icon, short } from './text.ts'
import { longDate } from '../editorial/words.ts'

export interface Seen extends Precedent { id: string; text: string; more: number }
export interface TriageContext { root: string; commit: string; seen(id: string): Seen | undefined; note?: ProgramNote | undefined; decision?: Decision | undefined; text: string; live?: boolean; id?: string }

const MARK = { serious: '!', check: '?', normal: '✓', unknown: '–' } as const

export function decisionLine({ answer, note, date, raw }: Decision, current = raw): string {
  return `<div class="decided ${answer}"><strong>${answer === 'normal' ? 'Marked as normal here' : 'Marked as an attack'} on ${longDate(date)}.</strong>${note ? ` ${escape(note)}` : ''}${raw === current ? '' : `<p class="meta">That time it was <code>${escape(short(raw, 220))}</code></p>`}</div>`
}

/** The two numbers behind a label. */
const measured = ({ normal, attacks }: Finding, of?: number): string => (attacks === undefined || normal === undefined || !of ? ''
  : `<span class="measured">In ${attacks} attack ${attacks === 1 ? 'report' : 'reports'}, on ${normal} of ${of} normal machines</span>`)

function branch(step: Step, cards: ReadonlyMap<Step, string>, depth = 0): string {
  const { entry, result, children, hidden } = step
  const own = RANK[result.level] < 2
  const command = `<code>${escape(short(entry.artifact.raw.replace(/\s+/g, ' '), 220))}</code>`
  const card = cards.get(step)
  return `<li class="t-${result.level}"><div class="step"><b class="dot" title="${HEADLINE[result.level]}">${MARK[result.level]}</b><div>${card ? `<a href="#${card}">${command}</a>` : command}<p class="meta">${escape([!depth && entry.parent ? `started by ${programOf(`"${entry.parent}"`)}` : '', entry.time, entry.user, entry.host].filter(Boolean).join(', '))}</p>${own && result.reasons[0] ? `<p>${escape(result.reasons.find(text => / started /.test(text)) ?? result.reasons[0])}</p>` : ''}</div></div>${children.length || hidden ? `<ul>${children.map(child => branch(child, cards, depth + 1)).join('')}${hidden ? `<li class="folded">${hidden} ordinary ${hidden === 1 ? 'process' : 'processes'} not shown</li>` : ''}</ul>` : ''}</li>`
}

/** What happened around an alert. `cards` holds the address of the answer for each step. */
export function storyCard(story: Story, cards: ReadonlyMap<Step, string>, text: string): string {
  const { level, total, flagged, hosts, users, from, to, roots, linked } = story
  const list = (names: string[], one: string, many: string): string => (names.length ? `${names.length === 1 ? one : many} ${names.slice(0, 5).map(name => `<strong>${escape(name)}</strong>`).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}` : '')
  return `<article class="triage story t-${level}" data-level="${level}"><div class="flood"><header><b class="mark" aria-hidden="true">${MARK[level]}</b><h2>${STORY[level]}</h2><div><p>${flagged.length ? `${flagged.length} of ${total} processes stand out` : `${total} processes, none of which stands out`}. ${[list(hosts, 'On', 'On'), list(users, 'as', 'as')].filter(Boolean).join(', ')}</p>${from ? `<p class="meta">The log covers ${escape(from)} to ${escape(to)}.</p>` : ''}${flagged.length ? '' : `<p>${BLIND}</p>`}</div></header></div>
${roots.length ? `<h3>What ran, and what started it</h3><ul class="tree">${roots.slice(0, 60).map(root => branch(root, cards)).join('')}</ul>${roots.length > 60 ? `<p class="meta">The first 60 of ${roots.length} branches are shown.</p>` : ''}` : ''}
${linked ? '' : '<p class="meta">The log has no process IDs, so steps are listed by time and not as a tree. Add the process ID and parent process ID columns to see who started what.</p>'}
<div class="actions"><button type="button" class="primary" data-copy="${escape(text)}">${icon('copy')}<span>Copy note for the ticket</span></button></div></article>`
}

/**
 * A command taken apart: one row for each known part, with its explanation beside it, and the text between
 * them on rows of its own. A row starts and ends with whole words. All of the text stays, in order.
 * `used` collects the parts that got a row, so a second layer does not repeat them. Returns HTML.
 */
export function takeApart(text: string, parts: readonly Finding[], used: Set<Finding>, of?: number): string {
  const row = (code: string, size: number, part?: Finding): string => `<li${part ? ` class="known${part.odd ? ' odd' : ''}"` : ''}><code${size > 70 ? ' class="long"' : ''}>${code}</code>${part ? `<p>${part.odd ? '<strong>Unusual.</strong> ' : ''}${escape(part.text)}${measured(part, of)}</p>` : ''}</li>`
  const plain = (words: string): string => (words.trim() ? row(escape(words.trim()), words.length) : '')
  const places = parts.filter(part => !used.has(part)).map(part => {
    // A long piece was cut for the ticket. Here it runs on to the end of the word.
    const cut = part.piece.endsWith(' ...'), start = cut ? part.piece.slice(0, -4) : part.piece
    const at = start ? text.indexOf(start) : -1
    return { at, end: at + start.length + (cut && at >= 0 ? /^[^\s"']*/.exec(text.slice(at + start.length))![0].length : 0), part }
  }).filter(place => place.at >= 0).sort((a, b) => a.at - b.at)
  let html = '', from = 0
  places.forEach(({ at, end, part }, i) => {
    if (at < from) return
    used.add(part)
    const next = places.slice(i + 1).find(place => place.at >= end)?.at ?? text.length
    const head = from + /\S*$/.exec(text.slice(from, at))!.index
    const tail = Math.min(next, end + /^\S*/.exec(text.slice(end))![0].length)
    html += plain(text.slice(from, head)) + row(`${escape(text.slice(head, at))}<mark>${escape(text.slice(at, end))}</mark>${escape(text.slice(end, tail))}`, tail - head, part)
    from = tail
  })
  return html + plain(text.slice(from))
}

/** One kind of evidence under its name. The body is HTML. */
const fact = (title: string, body: string): string => (body ? `<section class="fact"><h3>${title}</h3><div>${body}</div></section>` : '')

/** One answer for one command. Every line can be traced to its source. */
export function triageCard(result: Triage, context: TriageContext): string {
  const { artifact, normal, parent, level, reasons, matches, verdict, microsoft, decoded, parts, questions, indicators } = result
  const { root, commit, note, decision, live } = context
  const seen = matches.flatMap(match => { const item = context.seen(match.id); return item ? [{ match, item }] : [] })
  const rules = [...verdict.hits].sort((a, b) => Number(isAlerting(b)) - Number(isAlerting(a)))
  const last = decoded.at(-1)
  const used = new Set<Finding>()
  const taken = takeApart(artifact.raw, parts, used, normal?.of)
  const inside = last ? takeApart(short(last.text, 3000), parts, used, normal?.of) : ''
  const rest = parts.filter(part => !used.has(part))
  return `<article class="triage t-${level}" data-level="${level}"${context.id ? ` id="${context.id}"` : ''}>
<div class="flood"><header><b class="mark" aria-hidden="true">${MARK[level]}</b><h2>${HEADLINE[level]}</h2><ul>${(reasons.length ? reasons : [DETAIL[level]]).map(text => `<li>${escape(text)}</li>`).join('')}</ul></header>
${parent ? `<p class="from"><code>${escape(parent)}</code> started</p>` : ''}<ul class="apart">${taken}</ul>
${inside ? `<p class="from">Decoded, it says</p><ul class="apart">${inside}</ul>` : ''}
${rest.length ? `<p class="from">It also contains</p><ul class="apart">${rest.map(part => takeApart(part.piece.replace(/ \.\.\.$/, ''), [{ ...part, piece: part.piece.replace(/ \.\.\.$/, '') }], new Set(), normal?.of)).join('')}</ul>` : ''}</div>
<div class="evidence"><aside>
${decision ? decisionLine(decision, artifact.raw) : ''}
${fact('Check next', questions.length ? `<ul class="todo">${questions.map(text => `<li><label><input type="checkbox"><span>${escape(text)}</span></label></li>`).join('')}</ul>` : '')}
<div class="actions">${live ? `<button type="button" class="primary" data-ticket="${escape(context.text)}">${icon('copy')}<span>Copy note for the ticket</span></button><button type="button" class="ghost" data-decide="normal">Normal here</button><button type="button" class="ghost" data-decide="bad">This was an attack</button><button type="button" class="ghost" data-link>Copy link</button>` : copyButton(context.text, 'Copy note for the ticket')}</div>
${live ? '<form class="decide" hidden><label>Why? The next person will read this.<input name="note" maxlength="300" autocomplete="off" placeholder="Inventory script, change 4711"></label><button type="submit" class="primary">Save</button></form>' : ''}
</aside><div>
${fact('Seen in real attacks', seen.length ? `<ul class="seen">${seen.map(({ match, item }) => `<li><span class="tag${match.same ? ' rare' : ''}">${match.same ? 'Same command' : 'Similar'}</span><div><a href="${escape(item.url)}" rel="noopener">${escape(item.title)}</a><p class="meta">${escape(item.source)}, ${longDate(item.date)}${item.more ? `, and ${item.more} more ${item.more === 1 ? 'report' : 'reports'}` : ''}. <a href="${root}behaviors/${escape(item.id)}/">Details</a></p><code>${escape(short(item.text, 200))}</code></div></li>`).join('')}</ul>` : '')}
${fact('Rules', rules.length || microsoft.length ? `<details class="how"><summary>${rules.length ? `${rules.length} public Sigma ${rules.length === 1 ? 'rule matches' : 'rules match'}` : 'Microsoft has KQL for this'}. Get the KQL to look for it on other computers</summary>${rules.length ? `<ul class="rules">${rules.slice(0, 8).map(rule => ruleRow(rule, commit)).join('')}</ul>` : ''}${microsoftQueries(microsoft)}</details>` : '')}
${fact('Indicators', indicators.length ? `<details class="how"><summary>${indicators.length} ${indicators.length === 1 ? 'address, hash or CVE' : 'addresses, hashes or CVEs'}</summary><ul class="links">${indicators.map(({ type, value }) => `<li><span class="tag">${type}</span><code>${escape(defang(value))}</code></li>`).join('')}</ul></details>` : '')}
${fact('What is normal', note ? `<dl class="advice"><dt>Normal</dt><dd>${escape(note.normal)}</dd><dt>Suspicious</dt><dd>${escape(note.odd)}</dd></dl>` : parts.length ? '' : '<p class="meta">HuntDeck has no notes on this command.</p>')}
</div></div>
</article>`
}
