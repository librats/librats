import { Header } from './sections/Header.tsx'
import { Hero } from './sections/Hero.tsx'
import { Features } from './sections/Features.tsx'
import { QuickStart } from './sections/QuickStart.tsx'
import { Nat } from './sections/Nat.tsx'
import { Performance } from './sections/Performance.tsx'
import { Projects } from './sections/Projects.tsx'
import { Platforms } from './sections/Platforms.tsx'
import { Downloads } from './sections/Downloads.tsx'
import { Docs, Footer } from './sections/Docs.tsx'

export function App() {
  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <Header />
      <main id="main">
        <Hero />
        <Features />
        <QuickStart />
        <Nat />
        <Performance />
        <Projects />
        <Platforms />
        <Downloads />
        <Docs />
      </main>
      <Footer />
    </>
  )
}
