// Tiny top-of-page route progress bar (replaces nprogress): a single fixed div
// driven by CSS transitions. start() crawls toward ~80%; done() completes and fades.
import '@/styles/progress.css'

let bar = null
let hideTimer = null

function ensureBar() {
  if (!bar || !bar.isConnected) {
    bar = document.createElement('div')
    bar.className = 'route-progress-bar'
    document.body.appendChild(bar)
  }
  return bar
}

export function start() {
  if (hideTimer) {
    clearTimeout(hideTimer)
    hideTimer = null
  }
  const el = ensureBar()
  el.classList.remove('done')
  // Force reflow so a re-start mid-fade replays the crawl transition.
  void el.offsetWidth
  el.classList.add('active')
}

export function done() {
  const el = ensureBar()
  el.classList.add('done')
  hideTimer = setTimeout(() => {
    el.classList.remove('active', 'done')
    hideTimer = null
  }, 400)
}
