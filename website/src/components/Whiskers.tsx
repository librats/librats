import { useEffect, useRef } from 'react'
import { RAT_HEAD, RAT_HOLES } from './rat.ts'

type Point = readonly [number, number]
type Whisker = { root: Point; peer: Point; link: string; label: Point; next?: Point }

// The seven whiskers of the logo, each grown out to a peer. Logo coordinates.
const WHISKERS: Whisker[] = [
  { root: [133, 199], peer: [-92, 112], link: 'udp', label: [-92, 143] },
  { root: [140, 189], peer: [-80, 28], link: 'udp', label: [-80, 59] },
  { root: [149, 182], peer: [0, -28], link: 'tcp', label: [32, -24] },
  { root: [157, 177], peer: [108, 28], link: 'udp', label: [138, 32] },
  { root: [340, 225], peer: [548, 226], link: 'udp', label: [548, 257] },
  { root: [312, 246], peer: [462, 322], link: 'relay', label: [462, 354], next: [558, 372] },
  { root: [292, 262], peer: [372, 392], link: 'tcp', label: [402, 397] },
]

/** A tapered whisker from root to tip, bowed sideways by `bend`. */
function shape([rx, ry]: Point, [x, y]: Point, bend: number) {
  const len = Math.hypot(x - rx, y - ry)
  const nx = -(y - ry) / len
  const ny = (x - rx) / len
  const cx = rx + (x - rx) * 0.55 + nx * bend
  const cy = ry + (y - ry) * 0.55 + ny * bend
  const p = (px: number, py: number, w: number) => `${(px + nx * w).toFixed(1)} ${(py + ny * w).toFixed(1)}`
  return {
    d: `M${p(rx, ry, 6)}Q${p(cx, cy, 3)} ${p(x, y, 0.7)}L${p(x, y, -0.7)}Q${p(cx, cy, -3)} ${p(rx, ry, -6)}Z`,
    /** A point on the centre line, t = 0 at the head and 1 at the peer. */
    at: (t: number): Point => {
      const a = (1 - t) ** 2
      const b = 2 * t * (1 - t)
      return [a * rx + b * cx + t * t * x, a * ry + b * cy + t * t * y]
    },
  }
}

const move = ([x, y]: Point) => `translate(${x.toFixed(1)} ${y.toFixed(1)})`

export function Whiskers() {
  const svg = useRef<SVGSVGElement>(null)

  useEffect(() => {
    const el = svg.current!
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return

    const parts = [...el.querySelectorAll<SVGGElement>('[data-whisker]')].map((g, i) => ({
      ...WHISKERS[i],
      hair: g.querySelector<SVGPathElement>('.hair')!,
      node: g.querySelector<SVGGElement>('.peer')!,
      packet: g.querySelector<SVGCircleElement>('.packet')!,
      onward: g.querySelector<SVGLineElement>('.onward'),
      pull: [0, 0] as [number, number],
      bend: 0,
      speed: 0,
      // Packets start apart, so the head never blinks in unison.
      t: -0.3 - i * 0.55,
      outbound: i % 2 === 0,
    }))

    let pointer: Point | null = null
    const onMove = (e: PointerEvent) => {
      const m = el.getScreenCTM()
      if (m) pointer = [(e.clientX - m.e) / m.a, (e.clientY - m.f) / m.d]
    }
    const onLeave = () => (pointer = null)

    let frame = 0
    let last = 0
    const tick = (now: number) => {
      const dt = Math.min((now - last) / 1000, 0.05)
      last = now
      parts.forEach((w, i) => {
        // Peers drift, and lean towards a pointer that comes close.
        let px = 0
        let py = 0
        if (pointer) {
          const dx = pointer[0] - w.peer[0]
          const dy = pointer[1] - w.peer[1]
          const near = Math.max(0, 1 - Math.hypot(dx, dy) / 190)
          px = dx * near * 0.45
          py = dy * near * 0.45
        }
        w.pull[0] += (px - w.pull[0]) * dt * 6
        w.pull[1] += (py - w.pull[1]) * dt * 6
        const s = now / 1000
        const peer: Point = [
          w.peer[0] + Math.sin(s * 0.8 + i * 1.9) * 5 + w.pull[0],
          w.peer[1] + Math.cos(s * 0.65 + i * 2.3) * 5 + w.pull[1],
        ]

        // A packet that lands plucks its whisker.
        w.t += dt * 0.85
        if (w.t > 1) {
          w.speed += w.outbound ? 90 : 150
          w.t = -0.6 - Math.random() * 1.8
          w.outbound = Math.random() < 0.5
        }
        w.speed += (-w.bend * 260 - w.speed * 7) * dt
        w.bend += w.speed * dt

        const { d, at } = shape(w.root, peer, w.bend + Math.sin(s + i) * 4)
        w.hair.setAttribute('d', d)
        w.node.setAttribute('transform', move(peer))
        w.packet.setAttribute('visibility', w.t > 0 ? 'visible' : 'hidden')
        if (w.t > 0) w.packet.setAttribute('transform', move(at(w.outbound ? w.t : 1 - w.t)))
        w.onward?.setAttribute('x1', peer[0].toFixed(1))
        w.onward?.setAttribute('y1', peer[1].toFixed(1))
      })
      frame = requestAnimationFrame(tick)
    }

    // Nothing runs while the hero is off screen.
    const seen = new IntersectionObserver(([entry]) => {
      cancelAnimationFrame(frame)
      if (!entry.isIntersecting) return
      last = performance.now()
      frame = requestAnimationFrame(tick)
    })
    seen.observe(el)
    window.addEventListener('pointermove', onMove, { passive: true })
    document.documentElement.addEventListener('pointerleave', onLeave)
    return () => {
      cancelAnimationFrame(frame)
      seen.disconnect()
      window.removeEventListener('pointermove', onMove)
      document.documentElement.removeEventListener('pointerleave', onLeave)
    }
  }, [])

  return (
    <svg
      ref={svg}
      className="whiskers"
      viewBox="-118 -60 712 484"
      role="img"
      aria-label="The librats rat. Each of its whiskers reaches out to a peer over UDP, TCP or a relay."
    >
      {WHISKERS.map((w, i) => (
        <g key={i} data-whisker>
          {w.next && (
            <>
              <line className="onward" x1={w.peer[0]} y1={w.peer[1]} x2={w.next[0]} y2={w.next[1]} />
              <circle className="dot" cx={w.next[0]} cy={w.next[1]} r="9" />
            </>
          )}
          <path className="hair" d={shape(w.root, w.peer, 0).d} />
          <circle className="packet" r="5" visibility="hidden" />
          <g className="peer" transform={move(w.peer)}>
            <circle className="dot" r="11" />
            <text x={w.label[0] - w.peer[0]} y={w.label[1] - w.peer[1]}>
              {w.link}
            </text>
          </g>
        </g>
      ))}
      <path className="holes" d={RAT_HOLES} />
      <path className="head" fillRule="evenodd" d={RAT_HEAD} />
    </svg>
  )
}
