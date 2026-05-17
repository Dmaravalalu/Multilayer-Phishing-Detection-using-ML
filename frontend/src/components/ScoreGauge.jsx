const CLASSIFICATION_STYLES = {
  phishing: {
    ring: 'ring-red-500',
    bg: 'bg-red-50',
    text: 'text-red-700',
    label: 'Phishing',
  },
  suspicious: {
    ring: 'ring-amber-500',
    bg: 'bg-amber-50',
    text: 'text-amber-700',
    label: 'Suspicious',
  },
  legitimate: {
    ring: 'ring-emerald-500',
    bg: 'bg-emerald-50',
    text: 'text-emerald-700',
    label: 'Legitimate',
  },
}

export default function ScoreGauge({ result }) {
  if (!result) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 p-6 text-slate-400 text-sm">
        Submit an email to see the risk score.
      </div>
    )
  }
  const style = CLASSIFICATION_STYLES[result.classification] || CLASSIFICATION_STYLES.legitimate

  return (
    <div className={`rounded-xl border border-slate-200 ${style.bg} p-5 shadow-sm`}>
      <div className="flex items-center gap-5">
        <div className={`flex h-20 w-20 items-center justify-center rounded-full ring-4 ${style.ring} bg-white`}>
          <div className="text-center">
            <div className={`text-2xl font-bold ${style.text}`}>{result.final_score.toFixed(1)}</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-500">/ 100</div>
          </div>
        </div>
        <div>
          <div className={`text-xl font-semibold ${style.text}`}>{style.label}</div>
          <div className="text-xs text-slate-500 mt-1">Hybrid risk score</div>
        </div>
      </div>
      <dl className="mt-4 grid grid-cols-3 gap-2 text-xs text-slate-600">
        <div className="rounded bg-white/70 p-2">
          <dt className="font-medium text-slate-500">ML probability</dt>
          <dd className="text-base font-semibold text-slate-800">{(result.ml_probability * 100).toFixed(1)}%</dd>
        </div>
        <div className="rounded bg-white/70 p-2">
          <dt className="font-medium text-slate-500">URL score</dt>
          <dd className="text-base font-semibold text-slate-800">{(result.url_score * 100).toFixed(0)}%</dd>
        </div>
        <div className="rounded bg-white/70 p-2">
          <dt className="font-medium text-slate-500">Behavioral</dt>
          <dd className="text-base font-semibold text-slate-800">{(result.behavioral_score * 100).toFixed(0)}%</dd>
        </div>
      </dl>
    </div>
  )
}
