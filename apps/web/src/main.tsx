import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles.css';

// SAFER is light-only: drop any theme a previous version stored.
try {
  window.localStorage.removeItem('vexfix.theme');
} catch {
  // Storage unavailable; nothing to clean up.
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
