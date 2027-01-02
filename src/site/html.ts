import { Marked } from 'marked'
import type { Site } from '../pipeline/publish.ts'
import { escape, icon, type Icon } from './text.ts'

const safeUrl = (href: string): string | null => (/^(?:https?:\/\/|\/|#)/i.test(href) ? href : null)

const id = (text: string): string => text.toLowerCase().replace(/<[^>]+>|&\w+;/g, '').replace(/[^\w]+/g, '-').replace(/^-|-$/g, '')

/**
 * Report titles and quotations are third-party text. Raw HTML is escaped and
 * only http links survive, so a hostile feed cannot place markup on the site.
 */
const marked = new Marked({
  gfm: true,
  renderer: {
    html: ({ text }) => escape(text),
    image: ({ text }) => escape(text),
    link({ href, tokens }) {
      const url = safeUrl(href)
      const text = this.parser.parseInline(tokens)
      return url ? `<a href="${escape(url)}">${text}</a>` : text
    },
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens)
      return `<h${depth} id="${id(text)}">${text}</h${depth}>\n`
    },
  },
})

export const markdown = (source: string): string => marked.parse(source, { async: false })

export interface Page {
  /** Directory path below the site root, with trailing slash, or a file name. */
  path: string
  title: string
  description: string
  body: string
  script?: string
  article?: { published: string }
  bodyAttributes?: string
  /** Uses the full width, for tables and the map. */
  wide?: boolean
  /** Address below the site root that replaced this page. */
  redirect?: string
  /** Has little of its own, so search engines may skip it. */
  quiet?: boolean
}

export const NAV: [group: string, items: [href: string, text: string, icon: Icon][]][] = [
  ['Today', [['', 'Today', 'home']]],
  ['News', [['week/', 'This week', 'briefs'], ['news/', 'All news by subject', 'reports']]],
  ['Hunts', [['build/', 'Build a hunt', 'tools'], ['hunts/', 'Ready-made hunts', 'hunts'], ['missed/', 'What rules miss', 'missed'], ['my-rules/', 'Test my rules', 'own'], ['list/', 'My hunt list', 'list']]],
  ['Look up', [['who/', 'Groups and malware', 'people'], ['now/', 'What attackers do now', 'alert'], ['signs/', 'Addresses and hashes', 'connect'], ['programs/', 'Attacker tools', 'tools'], ['behaviors/', 'Attack library', 'library'], ['rules/', 'KQL and Sigma rules', 'rules'], ['coverage/', 'ATT&CK map', 'coverage']]],
  ['Read', [['reports/', 'Threat reports', 'reports'], ['briefs/', 'Blog', 'briefs'], ['guide/', 'Guide', 'guide']]],
]

/** Three cards of a hand, the front one with a cursor. */
const LOGO = '<svg viewBox="0 0 32 32" aria-hidden="true"><rect x="8" y="5" width="14" height="20" rx="3" transform="rotate(-24 15 27)"/><rect x="9" y="5" width="14" height="20" rx="3" transform="rotate(-4 16 27)"/><g transform="rotate(16 17 27)"><rect class="front" x="10" y="5" width="14" height="20" rx="3"/><path d="M13.5 19h6"/></g></svg>'

export function layout(page: Page, site: Site, assets: string): string {
  const depth = page.path === '404.html' ? null : page.path.split('/').length - 1
  // The 404 page is served from any depth, so it needs absolute links.
  const root = depth === null ? `${new URL(site.url).pathname.replace(/\/$/, '')}/` : '../'.repeat(depth) || './'
  const url = `${site.url}/${page.path}`
  const title = page.path === '' ? `${site.name}: ${site.tagline}` : `${page.title} | ${site.name}`
  const structured = page.article && JSON.stringify({
    '@context': 'https://schema.org', '@type': 'TechArticle', headline: page.title, description: page.description,
    datePublished: page.article.published, url, publisher: { '@type': 'Organization', name: site.name, url: site.url },
    editor: { '@type': 'Person', ...site.author },
  }).replace(/</g, '\\u003c')
  const current = (href: string): string => (page.path.startsWith(href) && (href || !page.path) ? ' aria-current="page"' : '')
  const item = (href: string, text: string, name: Icon): string =>
    `<a href="${root}${href}"${current(href)}>${icon(name)}<span>${escape(text)}</span>${href === 'list/' ? '<b class="count" data-count hidden></b>' : ''}</a>`
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>${escape(title)}</title>
<meta name="description" content="${escape(page.description)}">
<link rel="canonical" href="${escape(url)}">
<meta property="og:title" content="${escape(page.path ? page.title : title)}">
<meta property="og:description" content="${escape(page.description)}">
<meta property="og:type" content="${page.article ? 'article' : 'website'}">
<meta property="og:url" content="${escape(url)}">
<meta property="og:image" content="${escape(site.url)}/social.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${root}favicon.svg" type="image/svg+xml">
<script src="${root}theme.js?${assets}"></script>
<link rel="stylesheet" href="${root}style.css?${assets}">
<link rel="alternate" type="application/rss+xml" title="${escape(site.name)} briefs" href="${root}feed.xml">
<link rel="alternate" type="application/rss+xml" title="${escape(site.name)} hunts" href="${root}hunts.xml">
${page.quiet ? '<meta name="robots" content="noindex">' : ''}${page.redirect ? `<meta http-equiv="refresh" content="0; url=${root}${page.redirect}"><meta name="robots" content="noindex">` : ''}
${structured ? `<script type="application/ld+json">${structured}</script>` : ''}
</head>
<body data-root="${root}"${page.bodyAttributes ? ` ${page.bodyAttributes}` : ''}>
<a class="skip" href="#main">Skip to content</a>
<header class="deck">
<a class="brand" href="${root}"${current('')}>${LOGO}${escape(site.name)}</a>
<nav class="hand" aria-label="Main">
${NAV.map(([group, items]) => items.length === 1 ? `<a class="pull${current(items[0]![0]) && ' here'}" href="${root}${items[0]![0]}"${current(items[0]![0])}>${group}</a>` : `<details name="deck"${items.some(([href]) => page.path.startsWith(href)) ? ' class="here"' : ''}><summary>${group}</summary><div>${items.map(entry => item(...entry)).join('')}</div></details>`).join('')}
</nav>
<div class="reach"><button type="button" class="find" id="find" hidden>${icon('search')}<span>Search</span><kbd>Ctrl K</kbd></button><button type="button" class="icon-button" id="theme" aria-label="Switch between light and dark" hidden>${icon('theme')}</button></div>
</header>
<main id="main"${page.wide ? ' class="wide"' : ''}>
${page.body.replaceAll('{root}', root)}
<footer class="site">
<p>Free and <a href="${escape(site.repository)}">open source</a>, maintained by <a href="${escape(site.author.url)}">${escape(site.author.name)}</a>. Updated several times a day from public threat reports and the CISA list. <a href="${root}about/">About</a>, <a href="${root}method/">How it works</a>, <a href="${root}hunts.xml">RSS with hunts</a>, <a href="${root}feed.xml">blog RSS</a>, <a href="${root}llms.txt">for AI tools</a></p>
<p>Detection rules belong to their authors under the <a href="https://github.com/SigmaHQ/Detection-Rule-License">Detection Rule License</a>. A result describes public rules against a piece of text. It says nothing about commercial products or your own rules.</p>
</footer>
</main>
<dialog class="palette" id="palette" aria-label="Search"><label class="visually-hidden" for="palette-input">Search</label><input id="palette-input" type="search" placeholder="Try certutil, ransomware or T1003" autocomplete="off" spellcheck="false"><div id="palette-results"></div><button type="button" class="ghost" id="palette-close">Close</button></dialog>
<div class="toast" id="toast" role="status"></div>
<script type="module" src="${root}app.js?${assets}"></script>
${page.script ? `<script type="module" src="${root}${page.script}?${assets}"></script>` : ''}
</body>
</html>
`
}
