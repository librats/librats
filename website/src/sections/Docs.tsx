import { Ext, Heading, Icon } from '../components/ui.tsx'
import { RAT, RAT_VIEWBOX } from '../components/rat.ts'
import { dir, file, REPO } from '../data.ts'

const docs = [
  { href: '/api/index.html', title: 'API reference', text: 'Node, NodeConfig, every subsystem and the C API, generated from the headers.' },
  { href: `${REPO}#readme`, title: 'Guide', text: 'Every feature with an example, build options, and how to add librats to a project.' },
  { href: file('ARCHITECTURE.md'), title: 'Architecture', text: 'The layers, the wire protocol, the threading model, and how to write a subsystem.' },
  { href: dir('examples'), title: 'Examples', text: 'Small programs, one feature each, and a chat that uses all of them.' },
  { href: `${dir('nodejs')}#readme`, title: 'Node.js guide', text: 'From npm install to file transfer, with TypeScript definitions.' },
  { href: `${dir('python')}#readme`, title: 'Python guide', text: 'From pip install to a chat with no server.' },
  { href: `${dir('rust')}#readme`, title: 'Rust guide', text: 'From cargo add to handlers, errors and backpressure.' },
  { href: `${dir('android')}#readme`, title: 'Android guide', text: 'Gradle setup and the Java API.' },
  { href: file('CONTRIBUTING.md'), title: 'Contributing', text: 'Development setup, code style and tests.' },
]

export function Docs() {
  return (
    <section id="docs" className="wrap section">
      <Heading title="Documentation" />
      <ul className="docs">
        {docs.map((d) => (
          <li key={d.title}>
            <a href={d.href} {...(d.href.startsWith('http') && { target: '_blank', rel: 'noopener' })}>
              <h3>
                {d.title} <Icon name="arrow" />
              </h3>
              <p>{d.text}</p>
            </a>
          </li>
        ))}
      </ul>
    </section>
  )
}

export function Footer() {
  return (
    <footer className="footer dark">
      <div className="wrap footer-row">
        <svg viewBox={RAT_VIEWBOX} aria-hidden="true">
          <path fillRule="evenodd" d={RAT} />
        </svg>
        <nav aria-label="Footer">
          <Ext href={REPO}>GitHub</Ext>
          <Ext href={`${REPO}/issues`}>Issues</Ext>
          <Ext href={`${REPO}/releases`}>Releases</Ext>
          <Ext href="https://www.npmjs.com/package/librats">npm</Ext>
          <Ext href="https://pypi.org/project/librats/">PyPI</Ext>
          <Ext href="https://crates.io/crates/librats">crates.io</Ext>
          <Ext href="https://vcpkg.io/en/package/librats">vcpkg</Ext>
          <Ext href="https://conan.io/center/recipes/librats">Conan</Ext>
        </nav>
        <p>
          librats is free software under the <Ext href={file('LICENSE')}>MIT License</Ext>.
        </p>
      </div>
    </footer>
  )
}
