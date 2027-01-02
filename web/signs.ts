import { LANGUAGES, writeSigns, type About, type Language, type Signs } from '../src/engine/hunt.ts'
import type { SignKind } from '../src/pipeline/signs.ts'
import { escape } from '../src/site/text.ts'
import { $, copyText, csv, failed, load, matches, readLanguage, root, save, syncForm, toast, writeLanguage } from './shared.ts'

/** Addresses and hashes on the page of one report, or all of them on their own page. */
interface Entry { kind: SignKind; value: string; reports: { id: string; /** Where its page is, when that is not below `reports`. */ page?: string; title: string; source: string; date: string }[] }
type Shipped = { id: string; title: string; source: string; date: string; signs: Partial<Record<SignKind, string[]>> }[]

const real = (text: string): string => text.replaceAll('[.]', '.').replace(/^hxxp/i, 'http')
/** More than this makes a query that most consoles refuse. */
const MOST = 1000

function copyQuery(entries: Entry[], about: About, language: Language): void {
  const signs: Signs = {}
  let n = 0
  for (const { kind, value } of entries) if (kind !== 'url' && n < MOST) { (signs[kind] ??= []).push(real(value)); n++ }
  if (!n) { toast('Web addresses cannot be searched like this. Choose domains instead.'); return }
  copyText(writeSigns(language, signs, about))
  setTimeout(() => toast(`Copied ${n.toLocaleString('en-US')} ${n === 1 ? 'entry' : 'entries'} as ${LANGUAGES[language]}${n === MOST ? ', the most that fit in one query' : ''}`), 50)
}
const table = (entries: Entry[]): string => csv([['kind', 'value', 'first reported', 'reports', 'links'],
  ...entries.map(({ kind, value, reports }) => [kind, real(value), reports.at(-1)!.date, reports.map(item => item.title).join('; '), reports.map(item => item.page ?? (item.id && `https://huntdeck.tech/reports/${item.id}/`)).filter(Boolean).join(' ')])])
const listed = (entries: Entry[]): string => entries.map(({ value }) => real(value)).join('\n')

const card = document.querySelector<HTMLElement>('[data-signs]')
if (card) {
  const title = document.querySelector('h1')!.textContent!
  const { signs: link = '', source = '', date = '' } = card.dataset
  const id = location.pathname.split('/').filter(Boolean).at(-1) ?? ''
  const entries = [...card.querySelectorAll<HTMLElement>('[data-sign]')].map((node): Entry => ({ kind: node.dataset.sign as SignKind, value: node.textContent!, reports: [{ id, page: `https://huntdeck.tech${location.pathname}`, title, source, date }] }))
  card.querySelector<HTMLElement>('[data-sign-actions]')!.hidden = false
  card.addEventListener('click', event => {
    const button = (event.target as Element).closest('button')
    if (button?.matches('[data-sign-query]')) copyQuery(entries, { title, url: link, source, date }, readLanguage())
    if (button?.matches('[data-sign-list]')) copyText(listed(entries))
    if (button?.matches('[data-sign-csv]')) save('huntdeck-signs.csv', table(entries), 'text/csv')
  })
}

const form = document.getElementById('sign-filters') as HTMLFormElement | null
if (form) void load<Shipped>('signs.json').then(all => {
  const merged = new Map<string, Entry>()
  for (const { signs, ...report } of all) for (const [kind, values] of Object.entries(signs) as [SignKind, string[]][]) for (const value of values) {
    const entry = merged.get(`${kind} ${value}`)
    if (entry) entry.reports.push(report)
    else merged.set(`${kind} ${value}`, { kind, value, reports: [report] })
  }
  const entries = [...merged.values()]
  const text = new Map(entries.map(entry => [entry, `${entry.value} ${real(entry.value)} ${entry.reports.map(item => `${item.title} ${item.source}`).join(' ')}`.toLowerCase()]))
  const newest = Date.parse(all[0]?.date ?? '')
  const names: Record<SignKind, string> = { ip: 'IP address', domain: 'Domain', url: 'Web address', sha256: 'SHA-256', sha1: 'SHA-1', md5: 'MD5' }
  const results = $('results')
  let shown = 50
  let list: Entry[] = []
  const language = form.elements.namedItem('lang') as HTMLSelectElement
  language.value = readLanguage()
  const draw = (): void => {
    results.innerHTML = list.length ? `<ul class="sign-list">${list.slice(0, shown).map(({ kind, value, reports }) => `<li><span class="tag">${names[kind]}</span><div><code>${escape(value)}</code><p class="meta">${reports.slice(0, 3).map(item => `<a href="${root}reports/${escape(item.id)}/">${escape(item.title)}</a>, ${escape(item.source)}, ${item.date}`).join('<br>')}${reports.length > 3 ? `<br>and ${reports.length - 3} more` : ''}</p></div></li>`).join('')}</ul>${list.length > shown ? '<button type="button" class="ghost wide-button" id="more">Show more</button>' : ''}`
      : '<div class="empty"><p>Nothing matches. Try a longer period or a shorter word.</p></div>'
    document.getElementById('more')?.addEventListener('click', () => { shown += 200; draw() })
  }
  $('sign-bar').hidden = false
  syncForm(form, ({ q = '', kind, days, lang }) => {
    writeLanguage(lang as Language)
    list = entries.filter(entry => (!kind || entry.kind === kind) && (!q || matches(text.get(entry)!, q.replace(/^hxxp/i, 'http')))
      && (!days || (newest - Date.parse(entry.reports[0]!.date)) / 86_400_000 < Number(days)))
    shown = 50
    $('shown').textContent = `${list.length.toLocaleString('en-US')} of ${entries.length.toLocaleString('en-US')}`
    draw()
  })
  $('sign-bar').addEventListener('click', event => {
    const button = (event.target as Element).closest('button')
    if (!button) return
    if (!list.length) { toast('Nothing is selected'); return }
    if (button.matches('[data-sign-query]')) copyQuery(list, { title: 'Addresses and hashes from recent threat reports', url: '', source: 'HuntDeck', date: new Date().toISOString().slice(0, 10) }, language.value as Language)
    if (button.matches('[data-sign-list]')) copyText(listed(list))
    if (button.matches('[data-sign-csv]')) save('huntdeck-signs.csv', table(list), 'text/csv')
  })
}).catch(error => { $('results').insertAdjacentHTML('afterbegin', `<p class="meta">${escape(failed(error))}</p>`) })
