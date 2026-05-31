import { useState } from 'react'

const LAYER_META = {
  ml:         { label: 'ML classifier',  color: 'bg-indigo-500' },
  behavioral: { label: 'Behavioral',     color: 'bg-pink-500' },
  url:        { label: 'URL structural', color: 'bg-sky-500' },
  tls:        { label: 'TLS / X.509',    color: 'bg-emerald-500' },
  ct:         { label: 'CT logs',        color: 'bg-teal-500' },
  domain:     { label: 'DNS + WHOIS',    color: 'bg-amber-500' },
  homograph:  { label: 'Homograph',      color: 'bg-rose-500' },
  header:     { label: 'Headers',        color: 'bg-violet-500' },
  threat:     { label: 'Threat intel',   color: 'bg-slate-500' },
}

export default function LayerBreakdown({ result }) {
  const [hover, setHover] = useState(null)

  if (!result || !result.weighted_contributions) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 p-4 text-xs italic text-slate-400">
        Layer breakdown will appear after a scan.
      </div>
    )
  }

  const contribs = result.weighted_contributions
  const weights  = result.weights_used || {}
  const layerScores = result.layer_scores || {}

  // Bar segments are proportional to weighted contribution (already 0-100 in
  // total). We render a stacked bar where each segment width is its share.
  const total = Math.max(
    1,
    Object.values(contribs).reduce((s, v) => s + v, 0),
  )

  const segments = Object.keys(LAYER_META)
    .filter((k) => contribs[k] !== undefined)
    .map((k) => ({
      key: k,
      meta: LAYER_META[k],
      contrib: contribs[k] || 0,
      weight: weights[k] || 0,
      sub: layerScores[k] || 0,
    }))

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="mb-2 flex items-baseline justify-between">
        <h3 className="text-sm font-semibold text-slate-700">
          Layer breakdown (weighted contributions)
        </h3>
        <span className="text-xs text-slate-500">
          Final score:{' '}
          <span className="font-mono font-semibold text-slate-800">
            {result.final_score?.toFixed?.(1)}
          </span>{' '}
          / 100
        </span>
      </div>
      <p className="mb-3 text-xs text-slate-500">
        Each segment's width is that layer's weighted contribution to the final score.
        Hover to see the layer's raw sub-score and its weight in the blend.
      </p>
      <div className="flex h-7 w-full overflow-hidden rounded-md border border-slate-200">
        {segments.map((seg) => {
          const widthPct = (seg.contrib / total) * 100
          if (widthPct <= 0) return null
          return (
            <div
              key={seg.key}
              className={`${seg.meta.color} cursor-pointer transition-opacity ${
                hover && hover !== seg.key ? 'opacity-40' : ''
              }`}
              style={{ width: `${widthPct}%` }}
              onMouseEnter={() => setHover(seg.key)}
              onMouseLeave={() => setHover(null)}
              title={`${seg.meta.label}: contribution ${seg.contrib.toFixed(1)} (sub ${seg.sub.toFixed(0)} × weight ${seg.weight})`}
            />
          )
        })}
      </div>
      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-3">
        {segments.map((seg) => (
          <div
            key={seg.key}
            className="flex items-center gap-2"
            onMouseEnter={() => setHover(seg.key)}
            onMouseLeave={() => setHover(null)}
          >
            <span className={`inline-block h-2 w-2 rounded-full ${seg.meta.color}`} />
            <span className="text-slate-600">{seg.meta.label}</span>
            <span className="ml-auto font-mono tabular-nums text-slate-700">
              {seg.contrib.toFixed(1)}
            </span>
            <span className="font-mono tabular-nums text-slate-400">
              ({seg.sub.toFixed(0)} × {seg.weight})
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
