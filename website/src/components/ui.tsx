import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { brands, type Brand } from './brands.ts'

const strokes = {
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  check: 'm4 12.5 5.5 5.5L20 6.5',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  down: 'M12 3v13m-6-6 6 6 6-6M4 21h16',
  plus: 'M12 5v14M5 12h14',
}

export function Icon({ name }: { name: keyof typeof strokes }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <path d={strokes[name]} />
    </svg>
  )
}

export function BrandIcon({ name }: { name: string }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d={brands[name as Brand]} />
    </svg>
  )
}

/** Copies the string, or the text of whatever `text` returns at click time. */
export function CopyButton({ text, label = 'Copy' }: { text: string | (() => string); label?: string }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    await navigator.clipboard.writeText(typeof text === 'string' ? text : text())
    setCopied(true)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setCopied(false), 1600)
  }
  return (
    <button type="button" className="copy" data-copied={copied || undefined} onClick={copy} aria-label={copied ? 'Copied' : label}>
      <Icon name={copied ? 'check' : 'copy'} />
      <span aria-hidden="true">{copied ? 'Copied' : 'Copy'}</span>
    </button>
  )
}

/** Which tab is open, and the ARIA wiring with arrow keys that goes with it. */
export function useTabs<T extends string>(ids: readonly T[]) {
  const [active, setActive] = useState(ids[0])
  const base = useId()
  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const next = ids[(ids.indexOf(active) + step + ids.length) % ids.length]
    setActive(next)
    document.getElementById(`${base}-tab-${next}`)?.focus()
  }
  const tab = (id: T) => ({
    id: `${base}-tab-${id}`,
    role: 'tab' as const,
    type: 'button' as const,
    'aria-selected': id === active,
    'aria-controls': `${base}-panel-${id}`,
    tabIndex: id === active ? 0 : -1,
    onClick: () => setActive(id),
  })
  const panel = (id: T) => ({
    id: `${base}-panel-${id}`,
    role: 'tabpanel' as const,
    'aria-labelledby': `${base}-tab-${id}`,
    hidden: id !== active,
  })
  return { active, tab, panel, onKeyDown }
}

export function Heading({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="heading">
      <h2>{title}</h2>
      {children && <p>{children}</p>}
    </header>
  )
}

export function Ext({ href, className, children }: { href: string; className?: string; children: ReactNode }) {
  return (
    <a href={href} className={className} target="_blank" rel="noopener">
      {children}
    </a>
  )
}
