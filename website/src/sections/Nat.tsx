import { useState } from 'react'
import { Heading } from '../components/ui.tsx'

type Outcome = 'works' | 'fails' | 'unused'
type Scene = {
  id: string
  name: string
  hint: string
  result: string
  story: string
  rungs: [Outcome, Outcome, Outcome, Outcome]
}

const rungs = ['Direct dial', 'Port mapping', 'Hole punch', 'Relay']
const words: Record<Outcome, string> = { works: 'connects', fails: 'no luck', unused: 'not needed' }

const scenes: Scene[] = [
  {
    id: 'cone',
    name: 'Ordinary NAT',
    hint: 'most home and mobile networks, CGNAT',
    result: 'Direct, over UDP',
    story:
      'A peer you both know sets the moment, and you dial each other at the same instant. Each packet going out opens the door for the one coming in.',
    rungs: ['fails', 'fails', 'works', 'unused'],
  },
  {
    id: 'upnp',
    name: 'Router with UPnP or NAT-PMP',
    hint: 'port forwarding on request',
    result: 'Direct',
    story: 'The router forwards your port when the node starts, and the node keeps the mapping fresh until it stops.',
    rungs: ['fails', 'works', 'unused', 'unused'],
  },
  {
    id: 'symmetric',
    name: 'Symmetric NAT',
    hint: 'a new port for every destination',
    result: 'Relayed, encrypted end to end',
    story:
      'No address you could give out is the one the packets would arrive on. A peer you both know carries the connection and sees only ciphertext.',
    rungs: ['fails', 'fails', 'fails', 'works'],
  },
  {
    id: 'blocked',
    name: 'UDP blocked',
    hint: 'some offices and hotels',
    result: 'Direct over TCP if the port is mapped, otherwise relayed',
    story: 'Punching needs UDP, so it is out. TCP carries the same encrypted protocol, straight or through a relay.',
    rungs: ['fails', 'works', 'fails', 'works'],
  },
  {
    id: 'public',
    name: 'Public address',
    hint: 'servers, some IPv6 networks',
    result: 'Direct',
    story: 'Nothing is in the way. Peers dial you and connect.',
    rungs: ['works', 'unused', 'unused', 'unused'],
  },
]

function Stage({ id }: { id: string }) {
  const walled = id !== 'public'
  const relayed = id === 'symmetric' || id === 'blocked'
  const direct = id !== 'symmetric'
  // The gap a direct link passes through: opened by the router or by the punch.
  const open = id === 'upnp' || id === 'cone' || id === 'blocked'
  return (
    <svg key={id} className="stage" viewBox="0 0 640 330" aria-hidden="true">
      {(id === 'cone' || relayed) && (
        <g>
          <path className={id === 'cone' ? 'path hint' : 'path live'} d="M96 226Q160 70 320 66" />
          <path className={id === 'cone' ? 'path hint' : 'path live'} d="M320 66Q480 70 544 226" />
        </g>
      )}
      {direct && id !== 'cone' && <path className="path live" d="M544 226H96" />}
      {id === 'cone' && (
        <>
          <path className="path live" d="M96 226H320" />
          <path className="path live" d="M544 226H320" />
        </>
      )}
      {id === 'symmetric' && <path className="path dead" d="M544 226H436" />}
      {walled && (
        <g className="wall">
          <path d={open ? 'M212 120V206M212 246V300' : 'M212 120V300'} />
          <text x="212" y="322">your NAT</text>
        </g>
      )}
      {id !== 'upnp' && walled && (
        <g className="wall">
          <path d={open ? 'M428 120V206M428 246V300' : 'M428 120V300'} />
          <text x="428" y="322">their NAT</text>
        </g>
      )}
      {direct && id !== 'cone' && (
        <circle className="courier" r="7">
          <animateMotion dur="1.8s" repeatCount="indefinite" path="M544 226H96" />
        </circle>
      )}
      {id === 'cone' && (
        <>
          <circle className="courier" r="7">
            <animateMotion dur="1.4s" repeatCount="indefinite" path="M96 226H320" />
          </circle>
          <circle className="courier" r="7">
            <animateMotion dur="1.4s" repeatCount="indefinite" path="M544 226H320" />
          </circle>
        </>
      )}
      {id === 'symmetric' && (
        <circle className="courier" r="7">
          <animateMotion dur="2.4s" repeatCount="indefinite" path="M544 226Q480 70 320 66Q160 70 96 226" />
        </circle>
      )}
      <g className="end">
        <circle cx="96" cy="226" r="24" />
        <text x="96" y="276">you</text>
        <circle cx="544" cy="226" r="24" />
        <text x="544" y="276">peer</text>
      </g>
      {(id === 'cone' || relayed) && (
        <g className="end shared">
          <circle cx="320" cy="66" r="18" />
          <text x="320" y="32">{relayed ? 'relay' : 'a peer you both know'}</text>
        </g>
      )}
    </svg>
  )
}

export function Nat() {
  const [id, setId] = useState(scenes[0].id)
  const scene = scenes.find((s) => s.id === id)!
  return (
    <section id="nat" className="fog">
      <div className="wrap section">
        <Heading title="Three ways through a NAT">
          Most devices sit behind a router that drops incoming connections. librats asks for a port, then punches, then
          relays, and a relayed link moves to a direct one as soon as it can. Pick a network to see what happens.
        </Heading>
        <div className="nat">
          <fieldset className="scenes">
            <legend className="sr">Your network</legend>
            {scenes.map((s) => (
              <label key={s.id}>
                <input type="radio" name="network" value={s.id} checked={s.id === id} onChange={() => setId(s.id)} />
                <span>
                  <b>{s.name}</b>
                  <span className="scene-hint">{s.hint}</span>
                  <span className="sr">. Result: {s.result}.</span>
                </span>
              </label>
            ))}
          </fieldset>
          <div className="nat-view" aria-live="polite">
            <Stage id={id} />
            <ol className="rungs">
              {rungs.map((r, i) => (
                <li key={r} data-outcome={scene.rungs[i]}>
                  <b>{r}</b>
                  <span>{words[scene.rungs[i]]}</span>
                </li>
              ))}
            </ol>
            <p className="nat-result">
              <b>{scene.result}.</b> {scene.story}
            </p>
          </div>
        </div>
        <p className="aside">
          <code>node.nat_status()</code> tells you which of these you are on. It compares how several peers see your
          UDP port, so there is no STUN server to run.
        </p>
      </div>
    </section>
  )
}
