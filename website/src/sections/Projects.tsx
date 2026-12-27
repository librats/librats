import ratcast from '../assets/ratcast.webp'
import ratsSearch from '../assets/rats-search.webp'
import rasync from '../assets/rasync.webp'
import ultravnc from '../assets/ultravnc.webp'
import { Ext, Heading, Icon } from '../components/ui.tsx'
import { REPO } from '../data.ts'

export function Projects() {
  return (
    <section id="projects" className="wash">
      <div className="wrap section">
        <Heading title="Built with librats">
          Using it in your own project?{' '}
          <Ext href={`${REPO}/issues/new?title=Project%20Showcase%20Request&labels=showcase`}>Tell us</Ext> and it will
          be listed here.
        </Heading>
        <div className="projects">
          <article className="project pictured">
            <Ext href="https://github.com/librats/rats-search" className="shot">
              <img
                src={ratsSearch}
                width="1400"
                height="929"
                loading="lazy"
                alt="Rats Search window: search results on the left, the details and files of one torrent beside them"
              />
            </Ext>
            <h3>Rats Search</h3>
            <p>
              A BitTorrent search engine for the desktop. It collects torrents from the DHT, indexes them for full-text
              search, and lets clients search each other directly over librats.
            </p>
            <p className="links">
              <Ext href="https://github.com/librats/rats-search">
                GitHub <Icon name="arrow" />
              </Ext>
              <Ext href="https://github.com/librats/rats-search/releases">
                Download <Icon name="down" />
              </Ext>
            </p>
          </article>
          <article className="project pictured">
            <Ext href="https://ratcast.app" className="shot">
              <img
                src={ratcast}
                width="1400"
                height="835"
                loading="lazy"
                alt="A ratcast room, drawn: a shared screen with the people watching it beside it"
              />
            </Ext>
            <h3>ratcast</h3>
            <p>
              Calls and screen sharing for watching things together, up to 4K at 60 fps. Make a room, send the link, and
              the picture goes straight to each friend, encrypted end to end. No account needed.
            </p>
            <p className="links">
              <Ext href="https://ratcast.app">
                Website <Icon name="arrow" />
              </Ext>
              <Ext href="https://github.com/librats/ratcast">
                GitHub <Icon name="arrow" />
              </Ext>
            </p>
          </article>
          <article className="project">
            <img src={ultravnc} width="150" height="56" loading="lazy" alt="" />
            <h3>UltraVNC</h3>
            <p>Remote desktop sessions over a peer-to-peer connection, with no port open to the internet.</p>
            <p className="links">
              <Ext href="https://github.com/ultravnc/ultravnc-librats">
                GitHub <Icon name="arrow" />
              </Ext>
            </p>
          </article>
          <article className="project">
            <img src={rasync} width="198" height="160" loading="lazy" alt="" />
            <h3>rasync</h3>
            <p>File synchronization between computers, on the discovery, encryption and file transfer of librats.</p>
            <p className="links">
              <Ext href="https://github.com/librats/rasync">
                GitHub <Icon name="arrow" />
              </Ext>
            </p>
          </article>
        </div>
      </div>
    </section>
  )
}
