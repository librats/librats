# librats.com

The project website: React and TypeScript, built with Vite and prerendered, so
the page that is served is complete HTML and works without JavaScript.

```bash
npm install
npm run dev                             # http://localhost:5173, with hot reload
npm run typecheck
LIBRATS_VERSION=4.0.1 npm run build     # the finished site in dist/
npm run preview                         # serves dist/
```

`LIBRATS_VERSION` is the release the download links point at. Without it they go
to the releases page.

On a push to `master`, `.github/workflows/pages.yml` builds the site for the latest
release, puts the Doxygen reference next to it under `/api`, and deploys both.

| To change | Edit |
|---|---|
| Install commands, subsystems, languages, platforms | `src/data.ts` |
| A code example | the file in `src/snippets/`, highlighted at build time |
| Benchmark numbers | `src/sections/Performance.tsx`, together with the main README |
| Title, description, social tags | `index.html` |
| Structured data, sitemap, robots.txt | `scripts/prerender.mjs` |

`logo.png`, `logo-rat.png`, `favicon.png` and `CNAME` live in `docs/`, where the
READMEs and Doxygen use them; the build copies them from there.

Section ids (`#features`, `#quickstart`, `#downloads`, …) are linked from outside.
Keep them when a section changes.
