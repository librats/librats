import { createRoot, hydrateRoot } from 'react-dom/client'
import { App } from './App.tsx'
import './styles.css'

const root = document.getElementById('root')!
// The published page is prerendered; only `npm run dev` starts from nothing.
if (root.firstElementChild) hydrateRoot(root, <App />)
else createRoot(root).render(<App />)
