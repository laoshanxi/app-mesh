// Minimal POSIX path helpers covering what the UI needs (path-browserify is a
// Node polyfill Vite does not require). Semantics match path.posix closely
// enough for URL/route path manipulation.

function normalize(p) {
  const isAbsolute = p.startsWith('/')
  const segments = []
  for (const part of p.split('/')) {
    if (!part || part === '.') continue
    if (part === '..') {
      if (segments.length && segments[segments.length - 1] !== '..') segments.pop()
      else if (!isAbsolute) segments.push('..')
    } else {
      segments.push(part)
    }
  }
  const joined = segments.join('/')
  if (isAbsolute) return '/' + joined
  return joined || '.'
}

function join(...parts) {
  const filtered = parts.filter((part) => typeof part === 'string' && part !== '')
  if (filtered.length === 0) return '.'
  return normalize(filtered.join('/'))
}

// Resolves to an absolute path; the browser has no cwd, so a relative result
// anchors at '/' — the same behavior path-browserify had (its cwd is '/').
function resolve(...parts) {
  let resolved = ''
  for (let i = parts.length - 1; i >= 0; i--) {
    const part = parts[i]
    if (typeof part !== 'string' || part === '') continue
    resolved = resolved ? part + '/' + resolved : part
    if (part.startsWith('/')) return normalize(resolved)
  }
  return normalize('/' + resolved)
}

export default {
  resolve,
  posix: { normalize, join }
}
