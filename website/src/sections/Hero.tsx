import { BrandIcon, CopyButton, Ext, useTabs } from '../components/ui.tsx'
import { Whiskers } from '../components/Whiskers.tsx'
import { INSTALL, REPO } from '../data.ts'

const ids = INSTALL.map((i) => i.id)

function Install() {
  const { tab, panel, onKeyDown } = useTabs(ids)
  return (
    <div className="install">
      <div role="tablist" aria-label="Package manager" onKeyDown={onKeyDown}>
        {INSTALL.map(({ id }) => (
          <button key={id} {...tab(id)}>
            {id}
          </button>
        ))}
      </div>
      {INSTALL.map(({ id, command }) => (
        <div key={id} {...panel(id)}>
          <code>{command}</code>
          <CopyButton text={command} label={`Copy ${id} command`} />
        </div>
      ))}
    </div>
  )
}

export function Hero() {
  return (
    <section className="hero">
      <div className="wrap hero-grid">
        <div className="hero-text">
          <h1>Small, fast P2P networking for real applications</h1>
          <p className="lead">
            librats connects your programs to each other directly. Encrypted, over UDP or TCP, through home routers,
            with no server in between. Written in C++20, with bindings for Node.js, Python, Java, Rust, Swift and React
            Native.
          </p>
          <Install />
          <div className="actions">
            <a href="#quickstart" className="button accent">
              Get started
            </a>
            <Ext href={REPO} className="button ghost">
              <BrandIcon name="github" />
              View on GitHub
            </Ext>
          </div>
        </div>
        <Whiskers />
      </div>
    </section>
  )
}
