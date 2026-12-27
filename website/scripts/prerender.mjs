// Turns the client build into a finished static site: the page as real HTML
// (what a crawler reads and what shows before any script runs), structured
// data, robots.txt, sitemap.xml and the images other places link to.
import { cp, readdir, readFile, rm, writeFile } from 'node:fs/promises'

const site = 'https://librats.com/'
const root = new URL('..', import.meta.url)
const dist = new URL('dist/', root)
const docs = new URL('../docs/', root)
const release = process.env.LIBRATS_VERSION ?? ''

const { render } = await import(new URL('.ssr/entry-server.js', root))

const jsonLd = {
  '@context': 'https://schema.org',
  '@graph': [
    { '@type': 'WebSite', '@id': `${site}#website`, url: site, name: 'librats' },
    {
      '@type': 'SoftwareSourceCode',
      '@id': `${site}#code`,
      name: 'librats',
      description: 'Peer-to-peer networking library in C++20 with bindings for other languages.',
      url: site,
      image: `${site}og.png`,
      codeRepository: 'https://github.com/librats/librats',
      programmingLanguage: ['C++', 'C', 'JavaScript', 'Python', 'Java', 'Rust', 'Swift', 'TypeScript'],
      runtimePlatform: ['Windows', 'Linux', 'macOS', 'Android', 'iOS'],
      license: 'https://opensource.org/license/mit',
      ...(release && { version: release }),
    },
  ],
}

const fonts = (await readdir(new URL('assets/', dist))).filter((f) => /^archivo.*\.woff2$/.test(f))
const head = [
  ...fonts.map((f) => `<link rel="preload" href="/assets/${f}" as="font" type="font/woff2" crossorigin />`),
  `<script type="application/ld+json">${JSON.stringify(jsonLd)}</script>`,
].join('\n    ')

const page = new URL('index.html', dist)
let html = await readFile(page, 'utf8')
for (const [mark, value] of [['<!--head-->', head], ['<!--app-->', render()]]) {
  if (!html.includes(mark)) throw new Error(`index.html has no ${mark}`)
  html = html.replace(mark, () => value)
}
await writeFile(page, html)

// docs/ stays the home of these: the READMEs and Doxygen use them from there.
for (const f of ['CNAME', 'logo.png', 'logo-rat.png', 'favicon.png']) await cp(new URL(f, docs), new URL(f, dist))

const today = new Date().toISOString().slice(0, 10)
await writeFile(
  new URL('sitemap.xml', dist),
  `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${site}</loc><lastmod>${today}</lastmod></url>
</urlset>
`,
)
// Doxygen writes the second one, for the API reference (SITEMAP_URL in Doxyfile).
await writeFile(
  new URL('robots.txt', dist),
  `User-agent: *
Allow: /

Sitemap: ${site}sitemap.xml
Sitemap: ${site}api/sitemap.xml
`,
)

await rm(new URL('.ssr/', root), { recursive: true })
console.log(`prerendered ${(html.length / 1024).toFixed(0)} KB, release ${release || '(none)'}`)
