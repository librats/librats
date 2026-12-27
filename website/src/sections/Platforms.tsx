import { BrandIcon, Ext, Heading } from '../components/ui.tsx'
import { dir, file, LANGUAGES, PLATFORMS, type Support } from '../data.ts'

const Badge = ({ support }: { support: Support }) => (
  <span className="badge" data-support={support}>
    {support === 'full' ? 'Supported' : 'In development'}
  </span>
)

export function Platforms() {
  return (
    <section id="platforms" className="wrap section">
      <Heading title="Platforms and languages">
        “In development” means it works from the repository, but the API still moves. Need another language? Anything
        with a C FFI can bind <Ext href={file('src/librats/bindings/rats.h')}>rats.h</Ext> the way these do.
      </Heading>
      <div className="support">
        <div>
          <h3>Languages</h3>
          <ul>
            {LANGUAGES.map((l) => (
              <li key={l.name}>
                <BrandIcon name={l.icon} />
                <div>
                  <Ext href={dir(l.path)}>{l.name}</Ext>
                  <p>{l.how}</p>
                </div>
                <Badge support={l.support} />
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Platforms</h3>
          <ul>
            {PLATFORMS.map((p) => (
              <li key={p.name}>
                <BrandIcon name={p.icon} />
                <div>
                  <b>{p.name}</b>
                  <p>{p.build}</p>
                  {p.note && <p>{p.note}</p>}
                </div>
                <Badge support={p.support} />
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  )
}
