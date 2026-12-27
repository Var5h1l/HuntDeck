// Fails when a package is too new, or does not come from the official registry.
// A hijacked release is usually found and removed within days, so a week of
// patience avoids most of them. Needs no packages itself and runs before any
// is installed.
import { readFile } from 'node:fs/promises'

const DAYS = 7
/** A security fix that cannot wait, as `name@version`. Read its changes first. */
const URGENT = new Set([])

const get = async url => {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(20_000) })
      if (response.ok) return await response.json()
      throw new Error(`${url} answered ${response.status}`)
    } catch (error) {
      if (attempt === 3) throw error
      await new Promise(resolve => setTimeout(resolve, attempt * 1000))
    }
  }
}

const problems = []
const jobs = []
const lock = JSON.parse(await readFile('package-lock.json', 'utf8'))
for (const [place, item] of Object.entries(lock.packages)) {
  if (!place) continue
  const name = item.name ?? place.split('node_modules/').pop()
  const id = `${name}@${item.version}`
  // The address has to name this very package, or the lock file could point at another one.
  if (!item.resolved?.startsWith(`https://registry.npmjs.org/${name}/-/`)) problems.push(`${id} does not come from the npm registry`)
  if (!item.integrity?.startsWith('sha512-')) problems.push(`${id} has no sha512 hash`)
  jobs.push({ id, date: async () => (await get(`https://registry.npmjs.org/${name.replace('/', '%2f')}`)).time?.[item.version] })
}
const python = await readFile('tools/requirements.txt', 'utf8')
for (const [, name, version, rest] of python.matchAll(/^([\w.-]+)==([^\s\\]+)((?:[^\n]*\\\n)*[^\n]*)/gm)) {
  const id = `${name}@${version}`
  if (!rest.includes('--hash=sha256:')) problems.push(`${id} has no sha256 hash`)
  // The newest file counts, because files can be added to an old release.
  jobs.push({ id, date: async () => (await get(`https://pypi.org/pypi/${name}/${version}/json`)).urls.map(file => file.upload_time_iso_8601).sort().at(-1) })
}
if (!jobs.some(job => job.id.startsWith('pysigma@'))) problems.push('no Python packages were found in tools/requirements.txt')

const count = jobs.length
const work = async () => {
  for (let job = jobs.pop(); job; job = jobs.pop()) {
    const date = await job.date()
    const age = (Date.now() - Date.parse(date)) / 86_400_000
    if (!(age >= DAYS) && !URGENT.has(job.id)) problems.push(date ? `${job.id} is ${age.toFixed(1)} days old. Wait until it is ${DAYS}, then run this again` : `${job.id} has no release date`)
  }
}
await Promise.all(Array.from({ length: 12 }, work))

if (problems.length) {
  console.error(problems.sort().join('\n'))
  process.exit(1)
}
console.log(`${count} packages: official source, pinned by hash, at least ${DAYS} days old`)
