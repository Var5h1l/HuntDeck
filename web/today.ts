/** The daily page: shows only the areas you care about, and marks what is new since your last visit. */
const AREA = 'huntdeck-area'
const VISIT = 'huntdeck-visit'
const read = (key: string): string | null => { try { return localStorage.getItem(key) } catch { return null } }
const write = (key: string, value: string): void => { try { localStorage.setItem(key, value) } catch { /* works for this visit */ } }

const rows = [...document.querySelectorAll<HTMLElement>('[data-story]')]
const chips = document.getElementById('areas')
const none = document.getElementById('none')

const field = document.querySelector<HTMLInputElement>('#news-filters input')
let chosen = ''

function show(area = chosen): void {
  chosen = area
  const query = (field?.value ?? '').toLowerCase().split(/\s+/).filter(Boolean)
  if (chips) for (const chip of chips.querySelectorAll<HTMLElement>('[data-area]')) chip.setAttribute('aria-pressed', String(chip.dataset.area === area))
  for (const row of rows) {
    const text = query.length ? row.textContent!.toLowerCase() : ''
    row.hidden = (area !== '' && !row.dataset.areas!.split('|').includes(area)) || !query.every(word => text.includes(word))
  }
  for (const section of document.querySelectorAll<HTMLElement>('[data-subject]')) {
    section.hidden = ![...section.querySelectorAll<HTMLElement>('[data-story]')].some(row => !row.hidden)
    const more = section.querySelector('details')
    if (more) more.open = Boolean(area || query.length)
  }
  if (none) none.hidden = rows.some(row => !row.hidden)
}
if (field) {
  field.form!.hidden = false
  field.form!.addEventListener('submit', event => event.preventDefault())
  field.addEventListener('input', () => show())
}
if (chips) {
  chips.hidden = false
  chips.addEventListener('click', event => {
    const area = (event.target as Element).closest<HTMLElement>('[data-area]')?.dataset.area
    if (area === undefined) return
    write(AREA, area)
    show(area)
  })
  const saved = read(AREA) ?? ''
  if ([...chips.querySelectorAll<HTMLElement>('[data-area]')].some(chip => chip.dataset.area === saved)) show(saved)
}

// Two dates, so that opening the page twice in one day does not hide what was new in the morning.
const today = new Date().toISOString().slice(0, 10)
const [last = '', earlier = ''] = (read(VISIT) ?? '').split(' ')
const since = last === today ? earlier : last
write(VISIT, `${today} ${since}`)
const line = document.getElementById('since')
if (/^\d{4}-\d\d-\d\d$/.test(since)) {
  const fresh = rows.filter(row => row.dataset.story! > since)
  for (const row of fresh) {
    const tag = document.createElement('span')
    tag.className = 'tag new'
    tag.textContent = 'New for you'
    row.querySelector('.tags')?.prepend(tag)
  }
  if (line) {
    line.textContent = fresh.length ? `${fresh.length} of the stories below ${fresh.length === 1 ? 'is' : 'are'} new since your last visit.` : 'No new story since your last visit.'
    line.hidden = false
  }
}

// The page is the same for everyone, so the visitor's own clock is put in here.
const checked = document.querySelector<HTMLTimeElement>('#checked')
const moment = new Date(checked?.dateTime ?? '')
if (checked && !Number.isNaN(moment.getTime())) {
  const hours = Math.floor((Date.now() - moment.getTime()) / 3_600_000)
  const clock = moment.toLocaleString('en-US', { month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit' })
  checked.textContent = `${clock} your time${hours >= 1 && hours < 48 ? `, ${hours} ${hours === 1 ? 'hour' : 'hours'} ago` : ''}`
}
