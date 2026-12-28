import { LANGUAGES, write, type Hunted, type Language } from '../src/engine/hunt.ts'
import { escape, short } from '../src/site/text.ts'
import { $, copyText, failed, load, matches, readLanguage, root, save, syncForm, toast, writeLanguage } from './shared.ts'

/** Every tested hunt, to choose from. The page writes one query out of the ones you keep. */
interface Shipped extends Hunted { id: string; date: string; source: string; title: string; /** Its page below the site root. */ page: string; who: string[]; missed: boolean }

/** More than this and nobody can read the result. */
const MOST = 25
const PAGE = 40
const form = $<HTMLFormElement>('build-form')
const results = $('results')
const output = $('output')
const NAMES: Record<Hunted['platform'], string> = { windows: 'Windows', linux: 'Linux', macos: 'macOS' }
const FILES: Record<Language, string> = { kql: 'kql', sigma: 'yml', spl: 'spl', esql: 'esql' }

void load<Shipped[]>('hunts.json').then(all => {
  const text = new Map(all.map(item => [item, `${item.raw} ${item.title} ${item.source}`.toLowerCase()]))
  const newest = Math.max(...all.map(item => Date.parse(item.date)))
  const who = form.elements.namedItem('who') as HTMLSelectElement
  const names = new Map([...who.options].map(option => [option.value, option.text]))
  /** What the reader switched on or off by hand. */
  const chosen = new Map<string, boolean>()
  let list: Shipped[] = []
  let shown = PAGE
  let language = readLanguage()
  let title = ''
  const picked = (): Shipped[] => {
    let room = MOST - list.filter(item => chosen.get(item.id)).length
    return list.filter(item => chosen.get(item.id) ?? room-- > 0)
  }
  const query = (): string => write(language, picked(), { title, url: location.href, source: 'HuntDeck, from public threat reports', date: new Date(newest).toISOString().slice(0, 10) })
  const drawQuery = (): void => {
    const now = picked()
    const noise = now.reduce((sum, item) => sum + (item.normal ?? 0), 0)
    output.hidden = !now.length
    const unknown = now.filter(item => item.normal === undefined).length
    $('sum').textContent = `Finds ${now.length} ${now.length === 1 ? 'thing' : 'things'} that attackers did.${unknown < now.length ? noise ? ` It also returns up to ${noise} ${noise === 1 ? 'command' : 'commands'} from normal machines.` : ' It returns none of the commands from normal machines.' : ''}${unknown ? ` ${unknown === now.length ? 'None' : unknown} of them ${unknown === 1 ? 'was' : 'were'} ${unknown === now.length ? '' : 'not '}compared with normal machines, because the sample has only Windows commands.` : ''}`
    $('query').textContent = now.length ? query() : ''
    for (const tab of output.querySelectorAll<HTMLElement>('[data-language]')) tab.setAttribute('aria-pressed', String(tab.dataset.language === language))
    $('copy').lastElementChild!.textContent = `Copy ${LANGUAGES[language]}`
  }
  const draw = (): void => {
    const on = new Set(picked().map(item => item.id))
    results.innerHTML = list.length ? `<ul class="picks">${list.slice(0, shown).map(item => `<li><input type="checkbox" id="p-${item.id}" data-pick="${item.id}"${on.has(item.id) ? ' checked' : ''}><label for="p-${item.id}"><code>${escape(short(item.raw, 200))}</code></label><p class="meta"><a href="${root}${item.page}">${escape(item.title)}</a>. ${escape(item.source)}, ${item.date}, ${NAMES[item.platform]}.${item.missed ? ' <strong>No public rule finds it.</strong>' : ''}${item.normal ? ` Also finds ${item.normal} normal ${item.normal === 1 ? 'command' : 'commands'}.` : ''}</p></li>`).join('')}</ul>${list.length > shown ? '<button type="button" class="ghost wide-button" id="more">Show more</button>' : ''}`
      : '<div class="empty"><p>No tested hunt matches. Try a longer period, or another word.</p></div>'
    document.getElementById('more')?.addEventListener('click', () => { shown += 120; draw() })
    drawQuery()
  }
  syncForm(form, ({ q = '', who: name, platform, days, missed, quiet }) => {
    list = all.filter(item => (!platform || item.platform === platform) && (!name || item.who.includes(name)) && (!q || matches(text.get(item)!, q))
      && (!days || (newest - Date.parse(item.date)) / 86_400_000 < Number(days)) && (!missed || item.missed) && (!quiet || item.normal === 0))
    shown = PAGE
    chosen.clear()
    title = `Hunt for ${[name ? names.get(name) : q || 'recent attacks', platform && `on ${NAMES[platform as Hunted['platform']]}`].filter(Boolean).join(' ')}`
    $('shown').textContent = `${list.length.toLocaleString('en-US')} of ${all.length.toLocaleString('en-US')} tested hunts match.${list.length > MOST ? ` The first ${MOST} are in the query. Tick others to add them.` : ''}`
    draw()
  })
  results.addEventListener('change', event => {
    const box = event.target as HTMLInputElement
    if (!box.dataset.pick) return
    chosen.set(box.dataset.pick, box.checked)
    // Removing one makes room, but another must not slip in unseen.
    for (const item of list.slice(0, shown)) { const node = document.getElementById(`p-${item.id}`) as HTMLInputElement | null; if (node) chosen.set(item.id, node.checked) }
    for (const item of list.slice(shown)) if (!chosen.has(item.id)) chosen.set(item.id, false)
    drawQuery()
  })
  output.addEventListener('click', event => {
    const button = (event.target as Element).closest<HTMLElement>('button')
    if (button?.dataset.language) { language = button.dataset.language as Language; writeLanguage(language); drawQuery() }
    if (button?.id === 'copy') copyText(query())
    if (button?.id === 'save') { save(`huntdeck-hunt.${FILES[language]}`, `${query()}\n`); toast('Saved') }
  })
}).catch(error => { $('shown').textContent = failed(error) })
