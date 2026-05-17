import { useState } from 'react'
import { scanEmail } from '../api/scan.js'
import EmailForm from './EmailForm.jsx'
import ScoreGauge from './ScoreGauge.jsx'
import HighlightedText from './HighlightedText.jsx'
import AlertsSidebar from './AlertsSidebar.jsx'

export default function Dashboard() {
  const [result, setResult] = useState(null)
  const [scannedText, setScannedText] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const handleSubmit = async (payload) => {
    setLoading(true)
    setError(null)
    try {
      const r = await scanEmail(payload)
      setResult(r)
      setScannedText(payload.emailText)
    } catch (e) {
      setError(e.message)
      setResult(null)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-slate-50">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div>
            <h1 className="text-lg font-bold text-slate-900">
              Multi-Layer Phishing Detector
            </h1>
            <p className="text-xs text-slate-500">
              ML + URL + Behavioral analysis with LIME-based explanations
            </p>
          </div>
          <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-medium text-indigo-700">
            v0.1.0
          </span>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl gap-6 px-6 py-6 lg:grid-cols-[1fr_360px]">
        <div className="space-y-6">
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-4 text-sm font-semibold text-slate-700">Submit an email</h2>
            <EmailForm onSubmit={handleSubmit} loading={loading} />
            {error && (
              <div className="mt-4 rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-800">
                {error}
              </div>
            )}
          </section>

          <ScoreGauge result={result} />

          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-3 text-sm font-semibold text-slate-700">
              Email body with LIME highlights
            </h2>
            <p className="mb-3 text-xs text-slate-500">
              <span className="rounded bg-red-200/70 px-1 text-red-900">Red</span> tokens push toward
              phishing; <span className="rounded bg-emerald-300/50 px-1 text-emerald-900">green</span> tokens
              push toward legitimate. Intensity tracks LIME weight magnitude.
            </p>
            <HighlightedText
              text={scannedText}
              mlImportantWords={result?.ml_important_words}
            />
          </section>
        </div>

        <AlertsSidebar result={result} />
      </main>
    </div>
  )
}
