import { useEffect, useState } from 'react'
import { BrandIcon, CopyButton, Ext, Heading, Icon } from '../components/ui.tsx'
import { asset, INSTALL, RELEASE, REPO } from '../data.ts'

const builds = [
  {
    id: 'windows',
    icon: 'windows',
    name: 'Windows',
    note: 'Static library, built with MSVC',
    files: [
      { text: 'x64', href: asset('librats-windows-x64', 'zip') },
      { text: 'ARM64', href: asset('librats-windows-arm64', 'zip') },
    ],
  },
  {
    id: 'linux',
    icon: 'linux',
    name: 'Linux',
    note: 'Static library, built on Ubuntu 24.04. For an older glibc, build from source',
    files: [
      { text: 'x64', href: asset('librats-linux-x64', 'zip') },
      { text: 'ARM64', href: asset('librats-linux-arm64', 'zip') },
    ],
  },
  {
    id: 'macos',
    icon: 'apple',
    name: 'macOS',
    note: 'Static library for Apple Silicon. For Intel, build from source',
    files: [{ text: 'ARM64', href: asset('librats-macos-arm64', 'zip') }],
  },
  {
    id: 'android',
    icon: 'android',
    name: 'Android',
    note: 'Java API with the native libraries, or the C++ library for the NDK',
    files: [
      { text: 'AAR', href: asset('librats-release', 'aar') },
      { text: 'NDK arm64', href: asset('librats-android-arm64', 'zip') },
      { text: 'NDK arm32', href: asset('librats-android-arm32', 'zip') },
    ],
  },
]

const source = `git clone --recursive https://github.com/librats/librats.git
cd librats
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release -j`

const fetchContent = `include(FetchContent)
FetchContent_Declare(librats
  GIT_REPOSITORY https://github.com/librats/librats.git
  GIT_TAG ${RELEASE || 'master'})
FetchContent_MakeAvailable(librats)
target_link_libraries(my_app PRIVATE rats)`

function visitorSystem() {
  const ua = navigator.userAgent
  if (/android/i.test(ua)) return 'android'
  if (/windows/i.test(ua)) return 'windows'
  if (/iphone|ipad/i.test(ua)) return ''
  if (/mac/i.test(ua)) return 'macos'
  return /linux/i.test(ua) ? 'linux' : ''
}

const Block = ({ title, code }: { title: string; code: string }) => (
  <div className="code">
    <div className="code-bar">
      <span>{title}</span>
      <CopyButton text={code} label={`Copy: ${title}`} />
    </div>
    <pre tabIndex={0} aria-label={title}>
      <code>{code}</code>
    </pre>
  </div>
)

export function Downloads() {
  // Known only in the browser, so the prerendered page marks nothing.
  const [system, setSystem] = useState('')
  useEffect(() => setSystem(visitorSystem()), [])

  return (
    <section id="downloads" className="fog">
      <div className="wrap section">
        <Heading title={RELEASE ? `Get librats ${RELEASE}` : 'Get librats'}>
          From a package manager, as a ready build, or from source.{' '}
          <Ext href={`${REPO}/releases/latest`}>Release notes</Ext>
        </Heading>

        <ul className="managers">
          {INSTALL.map(({ id, command }) => (
            <li key={id}>
              <code>{command}</code>
              <CopyButton text={command} label={`Copy ${id} command`} />
            </li>
          ))}
        </ul>

        <ul className="builds">
          {builds.map((b) => (
            <li key={b.id} data-yours={b.id === system || undefined}>
              <BrandIcon name={b.icon} />
              <div>
                <h3>{b.name}</h3>
                <p>{b.note}</p>
              </div>
              <div className="files">
                {b.files.map((f) => (
                  <a key={f.text} href={f.href} className="button small" aria-label={`Download for ${b.name}, ${f.text}`}>
                    <Icon name="down" />
                    {f.text}
                  </a>
                ))}
              </div>
            </li>
          ))}
        </ul>
        <p className="aside">
          The desktop archives hold the library, its headers, the CMake package for <code>find_package(rats)</code>, a{' '}
          <code>pkg-config</code> file and the <code>rats-client</code> program to try things out.
        </p>

        <div className="source">
          <Block title="Build from source" code={source} />
          <Block title="Add to a CMake project" code={fetchContent} />
        </div>
      </div>
    </section>
  )
}
