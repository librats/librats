import type { ReactNode } from 'react'

const token =
  /(?<comment>\/\/.*)|(?<string>"[^"]*"|(?<=#include )<[^>]+>)|(?<keyword>#include|\b(?:using|namespace|int|return|if|std)\b)|(?<type>\b[A-Z]\w+\b)/g

/** Just enough C++ highlighting for the one program the page writes itself. */
export function cpp(line: string): ReactNode[] {
  const out: ReactNode[] = []
  let end = 0
  for (const m of line.matchAll(token)) {
    out.push(line.slice(end, m.index))
    const kind = Object.entries(m.groups!).find(([, v]) => v !== undefined)![0]
    out.push(
      <span key={m.index} className={`t-${kind}`}>
        {m[0]}
      </span>,
    )
    end = m.index + m[0].length
  }
  out.push(line.slice(end))
  return out
}
