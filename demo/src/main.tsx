import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App';

const COPIED_LABEL = 'Copied';
const FAILED_LABEL = 'Press Ctrl+C';
const RESET_DELAY_MS = 1800;

function wireCopyButtons() {
  const status = document.createElement('div');
  status.className = 'visually-hidden';
  status.setAttribute('role', 'status');
  document.body.append(status);

  document.querySelectorAll<HTMLButtonElement>('button[data-copy-from]').forEach((button) => {
    const idleLabel = button.textContent ?? 'Copy';
    let resetTimer: number | undefined;
    button.addEventListener('click', async () => {
      const source = document.getElementById(button.dataset.copyFrom ?? '');
      if (!source) return;
      window.clearTimeout(resetTimer);
      try {
        await navigator.clipboard.writeText(source.textContent ?? '');
        button.textContent = COPIED_LABEL;
        button.dataset.state = 'copied';
        status.textContent = 'Copied to clipboard';
      } catch {
        window.getSelection()?.selectAllChildren(source);
        button.textContent = FAILED_LABEL;
      }
      resetTimer = window.setTimeout(() => {
        button.textContent = idleLabel;
        delete button.dataset.state;
        status.textContent = '';
      }, RESET_DELAY_MS);
    });
  });
}

wireCopyButtons();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
