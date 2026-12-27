import { readFile } from 'node:fs/promises'
import { extname } from 'node:path'
import react from '@vitejs/plugin-react'
import { createCssVariablesTheme, createHighlighter } from 'shiki'
import { defineConfig, type Plugin } from 'vite'

/** `import html from './x.cpp?hl'`: the file, highlighted at build time. */
function highlight(): Plugin {
  const lang: Record<string, string> = {
    '.cpp': 'cpp',
    '.js': 'javascript',
    '.ts': 'typescript',
    '.py': 'python',
    '.rs': 'rust',
  }
  const theme = createCssVariablesTheme({ name: 'site', variablePrefix: '--hl-' })
  const shiki = createHighlighter({ themes: [theme], langs: Object.values(lang) })
  return {
    name: 'highlight',
    enforce: 'pre',
    async load(id) {
      if (!id.endsWith('?hl')) return
      const file = id.slice(0, -'?hl'.length)
      this.addWatchFile(file)
      const source = (await readFile(file, 'utf8')).replace(/\r\n/g, '\n').trimEnd()
      const html = (await shiki).codeToHtml(source, { lang: lang[extname(file)], theme: 'site' })
      // Only the <code> contents: the component owns the <pre>.
      const code = html.slice(html.indexOf('<code>') + 6, html.lastIndexOf('</code>'))
      return { code: `export default ${JSON.stringify(code)}`, moduleType: 'js' }
    },
  }
}

export default defineConfig({
  plugins: [highlight(), react()],
  define: {
    // The latest release, e.g. "4.0.1" (set by .github/workflows/pages.yml).
    // Without it the download links go to the releases page.
    __RELEASE__: JSON.stringify(process.env.LIBRATS_VERSION ?? ''),
  },
})
