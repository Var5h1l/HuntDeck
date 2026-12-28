import { readOnly } from '../src/safe.ts'
import type { Saved } from '../src/site/result.ts'
import { copyButton } from '../src/site/result.ts'
import { escape, LABEL, short } from '../src/site/text.ts'
import type { Language } from '../src/engine/hunt.ts'
import { $, copyText, debounce, failed, load, matches, readLanguage, readList, root, toast, writeLanguage, writeList, type Known } from './shared.ts'

/** The frame around every page: theme, menu, search, hunt list and copy buttons. */
const theme = $<HTMLButtonElement>('theme')
theme.hidden = false
theme.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
  document.documentElement.dataset.theme = next
  try { localStorage.setItem('huntdeck-theme', next) } catch { /* applies to this page only */ }
})

/** The hand of cards. The browser opens one at a time; a click elsewhere or Escape puts it back. */
const hand = [...document.querySelectorAll<HTMLDetailsElement>('.hand details')]
addEventListener('click', event => { for (const card of hand) if (!card.contains(event.target as Node)) card.open = false })
addEventListener('keydown', event => {
  const card = event.key === 'Escape' && hand.find(item => item.open)
  if (card) { card.open = false; card.querySelector('summary')!.focus() }
})

function count(): void {
  const n = readList().filter(item => item.state === 'todo').length
  for (const badge of document.querySelectorAll<HTMLElement>('[data-count]')) { badge.textContent = String(n); badge.hidden = !n }
}
document.addEventListener('huntdeck:list', count)
addEventListener('storage', () => document.dispatchEvent(new Event('huntdeck:list')))
count()

/** The query language someone picked once is the one they use, so every page opens with it. */
function showLanguage(language: Language, keep = false): void {
  if (keep) writeLanguage(language)
  for (const tab of document.querySelectorAll<HTMLElement>('[data-lang-tab]')) tab.setAttribute('aria-pressed', String(tab.dataset.langTab === language))
  for (const pane of document.querySelectorAll<HTMLElement>('[data-lang]')) pane.hidden = pane.dataset.lang !== language
}
for (const tabs of document.querySelectorAll<HTMLElement>('.langs')) tabs.hidden = false
if (document.querySelector('.langs')) showLanguage(readLanguage())

document.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-add], [data-copy], [data-copy-query], [data-copy-file], [data-lang-tab]')
  if (!target) return
  if (target.dataset.langTab) { showLanguage(target.dataset.langTab as Language, true); return }
  if (target.dataset.copyQuery !== undefined) { copyText(target.closest('.query')!.querySelector('pre')!.textContent!); return }
  if (target.dataset.copyFile) {
    // The text is handed over as a promise, because Safari forgets the click while the file loads.
    const text = fetch(target.dataset.copyFile).then(response => { if (!response.ok) throw new Error(`HTTP ${response.status}`); return response.text() })
    const done = typeof ClipboardItem === 'function'
      ? navigator.clipboard.write([new ClipboardItem({ 'text/plain': text.then(value => new Blob([value], { type: 'text/plain' })) })]) : text.then(value => navigator.clipboard.writeText(value))
    void done.then(() => toast('Copied. Paste it into any AI chat, or into your notes.'), error => toast(failed(error)))
    return
  }
  if (target.dataset.copy !== undefined) {
    copyText(target.dataset.copy)
    return
  }
  const added = [JSON.parse(target.dataset.add!) as Saved | Saved[]].flat()
  const list = readList()
  const fresh = added.filter(item => !list.some(other => other.raw === item.raw))
  if (fresh.length) writeList([...list, ...fresh.map(item => ({ ...item, state: 'todo' as const, note: '' }))])
  toast(!fresh.length ? 'Already on your hunt list' : fresh.length === 1 ? 'Added to your hunt list' : `${fresh.length} commands added to your hunt list`)
})

/** Each query is its own small file, so opening one costs little. */
function showKql(details: HTMLDetailsElement): void {
  const id = details.dataset.kql
  if (!id || !details.open || details.dataset.done) return
  details.dataset.done = '1'
  const body = document.createElement('div')
  body.innerHTML = '<p class="meta">Loading</p>'
  details.append(body)
  void fetch(`${root}kql/${encodeURIComponent(id)}.kql`).then(async response => {
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const text = await response.text()
    const missed = details.closest('.near') ? '<p class="meta"><strong>This has the same gap as the rule, so it would miss the command above.</strong></p>' : ''
    body.innerHTML = `${missed}<pre><code>${escape(text)}</code></pre><div class="actions">${copyButton(text, 'Copy KQL')}<span class="meta">For advanced hunting in Microsoft Defender XDR</span></div>`
  }).catch(error => { delete details.dataset.done; body.innerHTML = `<p class="meta">${escape(failed(error))}</p>` })
}
document.addEventListener('toggle', event => { if (event.target instanceof HTMLDetailsElement) showKql(event.target) }, true)
for (const details of document.querySelectorAll<HTMLDetailsElement>('details[data-kql][open]')) showKql(details)

interface Entry { group: string; title: string; hint: string; href: string }
const palette = $<HTMLDialogElement>('palette')
const field = $<HTMLInputElement>('palette-input')
const results = $('palette-results')
const find = $<HTMLButtonElement>('find')
find.hidden = false
if (/Mac|iPhone|iPad/.test(navigator.userAgent)) find.querySelector('kbd')!.textContent = '\u2318 K'

const openPalette = (): void => {
  if (palette.open) return
  palette.showModal()
  field.select()
  void search()
}
find.addEventListener('click', openPalette)
document.addEventListener('keydown', event => {
  const typing = (event.target as Element).closest?.('input, textarea, select')
  if (((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') || (event.key === '/' && !typing)) { event.preventDefault(); openPalette() }
})
palette.addEventListener('click', event => { if (event.target === palette || (event.target as Element).id === 'palette-close') palette.close() })

let latest = 0
async function search(): Promise<void> {
  const turn = ++latest
  const query = field.value.trim()
  try {
    const entries = await load<Entry[]>('index.json')
    // The command list is larger, so it loads with the first real query.
    const known = query.length > 1 ? await load<Known[]>('behaviors.json') : []
    if (turn !== latest) return
    const pages = query ? entries.filter(entry => matches(`${entry.title} ${entry.hint}`.toLowerCase(), query)) : entries.filter(entry => entry.group === 'Pages')
    const groups = Map.groupBy(pages, entry => entry.group)
    const commands = known.filter(b => matches(b.text.toLowerCase(), query))
    if (commands.length) groups.set('Attacker commands', commands.slice(0, 5).map(b => ({ group: '', title: short(readOnly(b.text), 90), hint: LABEL[b.outcome], href: `behaviors/${b.id}/` })))
    const rows = [...groups].map(([group, items]) => `<h2>${escape(group)}</h2>${items.slice(0, group === 'Pages' ? 12 : 5).map(item => `<a href="${root}${escape(item.href)}"><span>${escape(item.title)}</span><small>${escape(short(item.hint, 60))}</small></a>`).join('')}`)
    if (query) rows.push(`<h2>Keep looking</h2><a href="${root}rules/?q=${encodeURIComponent(query)}"><span>Find rules for "${escape(short(query, 40))}"</span></a><a href="${root}behaviors/?q=${encodeURIComponent(query)}"><span>Find attacks with "${escape(short(query, 40))}"</span></a>`)
    results.innerHTML = rows.join('')
    results.querySelector('a')?.classList.add('active')
  } catch (error) { if (turn === latest) results.innerHTML = `<p class="meta">${escape(failed(error))}</p>` }
}
field.addEventListener('input', debounce(() => void search()))
field.addEventListener('keydown', event => {
  const links = [...results.querySelectorAll('a')]
  const at = links.findIndex(link => link.classList.contains('active'))
  if (event.key === 'Enter') { event.preventDefault(); links[at]?.click() }
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
  event.preventDefault()
  const next = links[(at + (event.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length]
  links[at]?.classList.remove('active')
  next?.classList.add('active')
  next?.scrollIntoView({ block: 'nearest' })
})
