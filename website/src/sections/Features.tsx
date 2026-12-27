import { useState } from 'react'
import { cpp } from '../components/cpp.tsx'
import { CopyButton, Heading, Icon } from '../components/ui.tsx'
import { SUBSYSTEMS } from '../data.ts'

const all = SUBSYSTEMS.flatMap((g) => g.items)

const core = [
  {
    title: 'UDP and TCP on one port',
    text: 'A dial tries UDP first and races TCP behind it, so a network that blocks UDP still connects. Your code sees the same peer either way.',
  },
  {
    title: 'Encrypted by default',
    text: 'Every connection runs Noise_XX: Curve25519 and ChaCha20-Poly1305, with forward secrecy.',
  },
  {
    title: 'Identity without a server',
    text: 'The id of a peer comes from its public key. Nobody else can claim it, and there are no certificates to manage.',
  },
  {
    title: 'Live messages',
    text: 'Give a video frame 150 ms to arrive. It comes in time or not at all, and never holds up the next one.',
  },
]

function program(attached: Set<string>): string[] {
  const used = all.filter((s) => attached.has(s.name))
  return [
    '#include <librats/node/node.h>',
    ...used.map((s) => `#include <librats/${s.header}>`),
    ...(used.length ? ['#include <memory>'] : []),
    '',
    'using namespace librats;',
    '',
    'int main() {',
    '    NodeConfig config;',
    '    config.protocol = "my_app/1.0";',
    '    Node node(config);',
    '',
    ...used.map((s) => `    node.add_subsystem(std::make_unique<${s.name}>(${s.args ?? ''}));`),
    ...(used.length ? [''] : []),
    '    if (Status started = node.start(); !started) return 1;',
    '    // ...',
    '}',
  ]
}

export function Features() {
  const [attached, setAttached] = useState(() => new Set(['DhtDiscovery', 'HolePunch', 'PubSub']))
  const lines = program(attached)
  const flags = all.filter((s) => s.flag && attached.has(s.name)).map((s) => `-D${s.flag}=ON`)

  const toggle = (name: string) =>
    setAttached((old) => {
      const next = new Set(old)
      if (!next.delete(name)) next.add(name)
      return next
    })

  return (
    <section id="features" className="wrap section">
      <Heading title="Start with a node, attach what you need">
        A bare <code>Node</code> is an encrypted transport with messages on named channels. Everything else is a
        subsystem you add before <code>start()</code>, and you pay only for what you add.
      </Heading>

      <ul className="core">
        {core.map((c) => (
          <li key={c.title}>
            <h3>{c.title}</h3>
            <p>{c.text}</p>
          </li>
        ))}
      </ul>

      <div className="builder">
        <div className="builder-list">
          {SUBSYSTEMS.map((g) => (
            <fieldset key={g.group}>
              <legend>{g.group}</legend>
              {g.items.map((s) => (
                <label key={s.name} className="module">
                  <input type="checkbox" checked={attached.has(s.name)} onChange={() => toggle(s.name)} />
                  <span className="module-mark" aria-hidden="true">
                    <Icon name={attached.has(s.name) ? 'check' : 'plus'} />
                  </span>
                  <span>
                    <b>{s.name}</b>
                    <span className="module-text">{s.text}</span>
                  </span>
                </label>
              ))}
            </fieldset>
          ))}
        </div>

        <div className="builder-code">
          <div className="code">
            <div className="code-bar">
              <span>main.cpp</span>
              <CopyButton text={() => program(attached).join('\n') + '\n'} label="Copy main.cpp" />
            </div>
            <pre tabIndex={0} aria-label="Generated program">
              <code>
                {lines.map((line, i) => (
                  // Keyed by content, so only a line that is new plays its entrance.
                  <span key={line || `blank after ${lines[i - 1]}`} className={line ? 'made' : undefined}>
                    {cpp(line)}
                    {'\n'}
                  </span>
                ))}
              </code>
            </pre>
            {flags.length > 0 && <p className="code-note">Build librats with {flags.join(' ')}</p>}
          </div>
        </div>
      </div>
    </section>
  )
}
