import { useRef } from 'react'
import { CopyButton, Ext, Heading, useTabs } from '../components/ui.tsx'
import { dir, file } from '../data.ts'
import node from '../snippets/node.cpp?hl'
import nodejs from '../snippets/node.js?hl'
import python from '../snippets/python.py?hl'
import rust from '../snippets/rust.rs?hl'
import reactNative from '../snippets/react-native.ts?hl'
import discovery from '../snippets/discovery.cpp?hl'
import json from '../snippets/json.cpp?hl'
import pubsub from '../snippets/pubsub.cpp?hl'
import files from '../snippets/files.cpp?hl'
import nat from '../snippets/nat.cpp?hl'
import live from '../snippets/live.cpp?hl'

const groups = [
  {
    title: 'A first node',
    items: [
      { id: 'cpp', name: 'C++', file: 'main.cpp', html: node },
      { id: 'nodejs', name: 'Node.js', file: 'chat.js', html: nodejs },
      { id: 'python', name: 'Python', file: 'chat.py', html: python },
      { id: 'rust', name: 'Rust', file: 'main.rs', html: rust },
      { id: 'react-native', name: 'React Native', file: 'node.ts', html: reactNative },
    ],
  },
  {
    title: 'More in C++',
    items: [
      { id: 'discovery', name: 'Peer discovery', file: 'discovery.cpp', html: discovery },
      { id: 'json', name: 'JSON messages', file: 'json.cpp', html: json },
      { id: 'pubsub', name: 'Publish and subscribe', file: 'pubsub.cpp', html: pubsub },
      { id: 'files', name: 'File transfer', file: 'files.cpp', html: files },
      { id: 'nat-code', name: 'NAT traversal', file: 'nat.cpp', html: nat },
      { id: 'live', name: 'Live messages', file: 'live.cpp', html: live },
    ],
  },
]
const items = groups.flatMap((g) => g.items)

export function QuickStart() {
  const { tab, panel, onKeyDown } = useTabs(items.map((i) => i.id))
  const box = useRef<HTMLDivElement>(null)
  return (
    <section id="quickstart" className="dark">
      <div className="wrap section">
        <Heading title="Quick start">
          Small programs you can paste and run. The{' '}
          <Ext href={dir('examples')}>examples directory</Ext> has more, up to a{' '}
          <Ext href={file('examples/08_full_chat.cpp')}>complete chat</Ext> whose peers find each other with no
          addresses typed in.
        </Heading>
        <div className="snippets">
          <div role="tablist" aria-label="Examples" className="snippet-tabs" onKeyDown={onKeyDown}>
            {groups.map((g) => (
              <div key={g.title} role="presentation">
                <p>{g.title}</p>
                {g.items.map((i) => (
                  <button key={i.id} {...tab(i.id)}>
                    {i.name}
                  </button>
                ))}
              </div>
            ))}
          </div>
          <div className="code" ref={box}>
            {items.map((i) => (
              <div key={i.id} {...panel(i.id)}>
                <div className="code-bar">
                  <span>{i.file}</span>
                  <CopyButton
                    text={() => box.current!.querySelector('[role=tabpanel]:not([hidden]) code')!.textContent + '\n'}
                    label={`Copy ${i.file}`}
                  />
                </div>
                <pre tabIndex={0} aria-label={`${i.name} example`}>
                  <code dangerouslySetInnerHTML={{ __html: i.html }} />
                </pre>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  )
}
