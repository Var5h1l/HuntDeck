// Runs before the first paint, so the page does not flash in the wrong theme.
{
  const root = document.documentElement
  const system = matchMedia('(prefers-color-scheme: dark)')
  const saved = () => { try { return localStorage.getItem('huntdeck-theme') } catch { return null /* storage is blocked */ } }
  const apply = () => { const theme = saved(); root.dataset.theme = theme === 'light' || theme === 'dark' ? theme : system.matches ? 'dark' : 'light' }
  root.classList.add('js')
  apply()
  system.addEventListener('change', apply)
}
