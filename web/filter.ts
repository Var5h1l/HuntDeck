/** Filters rows on a page by their text. Without script everything stays visible. */
const field = document.querySelector<HTMLInputElement>('#filter')
const groups = [...document.querySelectorAll<HTMLElement>('[data-group]')]
const rows = [...document.querySelectorAll<HTMLElement>('[data-row], [data-group] .commands > li')]
  // A row in a group is also found by the name of the group.
  .map(row => ({ row, text: `${row.closest('[data-group]')?.querySelector('h2')?.textContent ?? ''} ${row.textContent}`.toLowerCase() }))
if (field) {
  field.hidden = false
  field.addEventListener('input', () => {
    const words = field.value.toLowerCase().trim().split(/\s+/)
    for (const { row, text } of rows) row.hidden = !words.every(word => text.includes(word))
    for (const group of groups) group.hidden = !group.querySelector('li:not([hidden])')
  })
}
