// Normalize a token to the form LIME emits: lowercase, alnum/underscore only.
function normalizeToken(token) {
  return token.toLowerCase().replace(/[^a-z0-9_]+/g, '')
}

export function buildWeightMap(mlImportantWords) {
  const map = new Map()
  if (!Array.isArray(mlImportantWords)) return map
  for (const entry of mlImportantWords) {
    if (!entry || typeof entry.word !== 'string') continue
    const key = normalizeToken(entry.word)
    if (!key) continue
    // If a token appears twice with different weights, keep the larger magnitude.
    if (!map.has(key) || Math.abs(entry.weight) > Math.abs(map.get(key))) {
      map.set(key, entry.weight)
    }
  }
  return map
}

// Split text into alternating word/whitespace chunks preserving the original spacing.
export function tokenizeText(text) {
  if (!text) return []
  return text.split(/(\s+)/).map((chunk) => ({
    text: chunk,
    isWhitespace: /^\s+$/.test(chunk),
  }))
}

// Map a LIME weight to a styled CSS class.
// Positive weights push toward "phishing" → red tier; negative push toward "legit" → green tier.
export function weightToClass(weight) {
  if (weight === undefined || weight === null) return ''
  const mag = Math.abs(weight)
  if (mag < 0.01) return ''
  if (weight > 0) {
    if (mag >= 0.10) return 'bg-red-500/70 text-white font-semibold px-1 rounded'
    if (mag >= 0.05) return 'bg-red-400/60 text-red-950 font-medium px-1 rounded'
    return 'bg-red-200/70 text-red-900 px-1 rounded'
  }
  if (mag >= 0.10) return 'bg-emerald-500/40 text-emerald-950 font-medium px-1 rounded'
  if (mag >= 0.05) return 'bg-emerald-300/50 text-emerald-900 px-1 rounded'
  return 'bg-emerald-100/60 text-emerald-900 px-1 rounded'
}

export function lookupWeight(weightMap, rawToken) {
  return weightMap.get(normalizeToken(rawToken))
}
