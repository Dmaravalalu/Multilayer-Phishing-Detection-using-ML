import { useMemo } from 'react'
import { buildWeightMap, lookupWeight, tokenizeText, weightToClass } from '../lib/highlight.js'

export default function HighlightedText({ text, mlImportantWords }) {
  const weightMap = useMemo(() => buildWeightMap(mlImportantWords), [mlImportantWords])
  const tokens = useMemo(() => tokenizeText(text), [text])

  if (!text) {
    return (
      <p className="italic text-slate-400">
        The scanned email body will appear here, with LIME-highlighted words.
      </p>
    )
  }

  return (
    <div className="whitespace-pre-wrap leading-relaxed text-slate-800 text-base">
      {tokens.map((tok, i) => {
        if (tok.isWhitespace) return <span key={i}>{tok.text}</span>
        const weight = lookupWeight(weightMap, tok.text)
        const cls = weightToClass(weight)
        if (!cls) return <span key={i}>{tok.text}</span>
        const tip =
          weight > 0
            ? `Pushes toward phishing (weight +${weight.toFixed(3)})`
            : `Pushes toward legitimate (weight ${weight.toFixed(3)})`
        return (
          <span key={i} className={cls} title={tip}>
            {tok.text}
          </span>
        )
      })}
    </div>
  )
}
