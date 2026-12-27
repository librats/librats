import { useEffect, useState } from 'react'
import { BrandIcon, Ext } from '../components/ui.tsx'
import { RAT, RAT_VIEWBOX } from '../components/rat.ts'
import { REPO } from '../data.ts'

const links = [
  ['#features', 'Features'],
  ['#quickstart', 'Quick start'],
  ['#nat', 'NAT traversal'],
  ['#performance', 'Performance'],
  ['#projects', 'Projects'],
  ['#downloads', 'Download'],
  ['#docs', 'Docs'],
  ['/api/index.html', 'API'],
]

export function Header() {
  const [open, setOpen] = useState(false)
  const [scrolled, setScrolled] = useState(false)

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24)
    onScroll()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  useEffect(() => {
    if (!open) return
    const close = () => setOpen(false)
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && close()
    const wide = matchMedia('(min-width: 70rem)')
    document.documentElement.classList.add('menu-open')
    window.addEventListener('keydown', onKey)
    wide.addEventListener('change', close)
    return () => {
      document.documentElement.classList.remove('menu-open')
      window.removeEventListener('keydown', onKey)
      wide.removeEventListener('change', close)
    }
  }, [open])

  return (
    <header className="header" data-scrolled={scrolled || undefined} data-open={open || undefined}>
      <div className="wrap header-row">
        <a href="/" className="brand">
          <svg viewBox={RAT_VIEWBOX} aria-hidden="true">
            <path fillRule="evenodd" d={RAT} />
          </svg>
          librats
        </a>
        <button
          type="button"
          className="menu-button"
          aria-expanded={open}
          aria-controls="menu"
          aria-label={open ? 'Close menu' : 'Open menu'}
          onClick={() => setOpen(!open)}
        >
          <span />
          <span />
        </button>
        <nav id="menu" className="menu" aria-label="Main">
          {links.map(([href, text]) => (
            <a key={href} href={href} onClick={() => setOpen(false)}>
              {text}
            </a>
          ))}
          <Ext href={REPO} className="button small">
            <BrandIcon name="github" />
            GitHub
          </Ext>
        </nav>
      </div>
    </header>
  )
}
