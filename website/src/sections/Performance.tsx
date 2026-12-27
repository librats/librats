import { useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import { Ext, Heading } from '../components/ui.tsx'
import { dir, REPO } from '../data.ts'

// README.md, "Benchmark Performance". Change the two together.
const loss = [0, 0.5, 1, 2, 5]
const series = [
  { id: 'rats', name: 'librats UDP', values: [90.4, 80.1, 78.8, 76.8, 62.9] },
  { id: 'go', name: 'go-libp2p QUIC', values: [94, 7.7, 5, 3.3, 1.7] },
  { id: 'rust', name: 'rust-libp2p QUIC', values: [92.3, 5.8, 4, 2.8, 1.3] },
]

const bars = [
  {
    title: 'Memory per connected peer',
    unit: 'KB, less is better',
    values: [24, 45, 135, 220],
  },
  {
    title: 'CPU per handshake',
    unit: 'ms, less is better',
    values: [1.35, 2.33, 5.6, 6.35],
    digits: 2,
  },
  {
    title: 'Small messages, one send() each',
    unit: 'thousand per second, more is better',
    values: [1633, 442, 126, 213],
  },
]
const libraries = ['librats', 'rust-libp2p', 'go-libp2p', 'js-libp2p']

const x = (l: number) => (l / 5) * 100
const y = (v: number) => 100 - v

function LossChart() {
  const [at, setAt] = useState<number | null>(null)
  const plot = useRef<HTMLDivElement>(null)

  const onMove = (e: PointerEvent) => {
    const box = plot.current!.getBoundingClientRect()
    const l = ((e.clientX - box.left) / box.width) * 5
    setAt(loss.reduce((best, v, i) => (Math.abs(v - l) < Math.abs(loss[best] - l) ? i : best), 0))
  }
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    setAt((i) => Math.min(loss.length - 1, Math.max(0, (i ?? -1) + step)))
  }

  return (
    <figure className="loss">
      <figcaption>
        <h3>What is left of a 100 Mbit/s link when packets get lost</h3>
        <p>One transfer, 40 ms round trip, random loss both ways. Mbit/s that arrived, more is better.</p>
      </figcaption>
      <ul className="legend">
        {series.map((s) => (
          <li key={s.id} className={`s-${s.id}`}>
            {s.name}
          </li>
        ))}
      </ul>
      <div className="chart">
        <div className="y-axis" aria-hidden="true">
          {[0, 25, 50, 75, 100].map((v) => (
            <span key={v} style={{ top: `${y(v)}%` }}>
              {v}
            </span>
          ))}
        </div>
        <div
          ref={plot}
          className="plot"
          tabIndex={0}
          role="group"
          aria-label="Chart: at 1% packet loss librats keeps 78.8 Mbit/s, go-libp2p 5.0 and rust-libp2p 4.0. Arrow keys read the points; the table below has every value."
          onPointerMove={onMove}
          onPointerDown={onMove}
          onPointerLeave={() => setAt(null)}
          onKeyDown={onKey}
          onBlur={() => setAt(null)}
        >
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            {[0, 25, 50, 75, 100].map((v) => (
              <path key={v} className="gridline" d={`M0 ${y(v)}H100`} />
            ))}
            {[...series].reverse().map((s) => (
              <polyline
                key={s.id}
                className={`s-${s.id}`}
                points={s.values.map((v, i) => `${x(loss[i])},${y(v)}`).join(' ')}
              />
            ))}
          </svg>
          {at !== null && <i className="crosshair" style={{ left: `${x(loss[at])}%` }} />}
          {[...series].reverse().flatMap((s) =>
            s.values.map((v, i) => (
              <i
                key={s.id + i}
                className={`point s-${s.id}`}
                data-on={i === at || undefined}
                style={{ left: `${x(loss[i])}%`, top: `${y(v)}%` }}
              />
            )),
          )}
          <span className="mark" style={{ left: '40%', top: `${y(76.8)}%` }}>
            librats
          </span>
          <span className="mark" style={{ left: '40%', top: `${y(3.3)}%` }}>
            go-libp2p, rust-libp2p
          </span>
          {at !== null && (
            <div className="tip" role="status" data-flip={at > 2 || undefined} style={{ left: `${x(loss[at])}%` }}>
              <p>{loss[at]}% lost</p>
              {series.map((s) => (
                <p key={s.id} className={`s-${s.id}`}>
                  <b>{s.values[at].toFixed(1)}</b> {s.name}
                </p>
              ))}
            </div>
          )}
        </div>
        <div className="x-axis" aria-hidden="true">
          {loss.map((l) => (
            <span key={l} style={{ left: `${x(l)}%` }}>
              {l}%
            </span>
          ))}
        </div>
      </div>
      <details>
        <summary>Show as a table</summary>
        <table>
          <thead>
            <tr>
              <th scope="col">Packets lost</th>
              {series.map((s) => (
                <th key={s.id} scope="col">
                  {s.name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loss.map((l, i) => (
              <tr key={l}>
                <th scope="row">{l}%</th>
                {series.map((s) => (
                  <td key={s.id}>{s.values[i].toFixed(1)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  )
}

export function Performance() {
  return (
    <section id="performance" className="wrap section">
      <Heading title="Fast where the network is not">
        Wi-Fi, mobile networks and long routes lose packets. At 1% loss librats delivers 16 times more than go-libp2p
        and 20 times more than rust-libp2p.
      </Heading>
      <LossChart />
      <div className="bars">
        {bars.map((b) => {
          const max = Math.max(...b.values)
          return (
            <figure key={b.title}>
              <figcaption>
                <h3>{b.title}</h3>
                <p>{b.unit}</p>
              </figcaption>
              <dl>
                {b.values.map((v, i) => (
                  <div key={libraries[i]} data-own={i === 0 || undefined}>
                    <dt>{libraries[i]}</dt>
                    <dd>
                      <i style={{ width: `${(v / max) * 100}%` }} />
                      <span>{v.toLocaleString('en-US', { minimumFractionDigits: b.digits })}</span>
                    </dd>
                  </div>
                ))}
              </dl>
            </figure>
          )
        })}
      </div>
      <p className="aside">
        Bars: TCP on both sides, two processes over loopback, encryption on, median of 5 runs. librats 4.0.1, go-libp2p
        0.55.0, rust-libp2p 0.57.1, js-libp2p 3.6.0 on a Ryzen AI 9 HX 370, December 2026. It does not win everything:
        go-libp2p and rust-libp2p move bulk data faster over TCP, and go-libp2p sends more small messages when the
        application batches them. See <Ext href={`${REPO}#-benchmark-performance`}>all the numbers</Ext> and{' '}
        <Ext href={dir('bench/cross')}>how to repeat them</Ext>.
      </p>
    </section>
  )
}
