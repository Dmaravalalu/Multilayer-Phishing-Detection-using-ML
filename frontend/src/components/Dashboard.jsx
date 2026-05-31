import { useState } from 'react'
import { scanEmail } from '../api/scan.js'
import EmailForm from './EmailForm.jsx'
import ScoreGauge from './ScoreGauge.jsx'
import HighlightedText from './HighlightedText.jsx'
import AlertsSidebar from './AlertsSidebar.jsx'
import LayerBreakdown from './LayerBreakdown.jsx'
import CnsTabs from './CnsTabs.jsx'
import LoginScreen from './LoginScreen.jsx'

export default function Dashboard() {
  // JWT is kept in-memory only (Phase 13 / 14 spec — no localStorage).
  const [token, setToken] = useState(null)
  const [user, setUser] = useState(null)

  const [result, setResult] = useState(null)
  const [scannedText, setScannedText] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const handleLogin = (newToken, username) => {
    setToken(newToken)
    setUser(username)
  }

  const handleLogout = () => {
    setToken(null)
    setUser(null)
    setResult(null)
    setScannedText('')
  }

  const handleSubmit = async (payload) => {
    setLoading(true)
    setError(null)
    try {
      const r = await scanEmail(payload, token)
      setResult(r)
      setScannedText(payload.emailText)
    } catch (e) {
      // Token expired? Force re-login.
      if (/401|Invalid token|Missing bearer/i.test(e.message)) {
        setToken(null)
        setUser(null)
      }
      setError(e.message)
      setResult(null)
    } finally {
      setLoading(false)
    }
  }

  if (!token) {
    return <LoginScreen onLogin={handleLogin} />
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
              ML + behavioral + URL + TLS + CT + DNS/WHOIS + homograph + headers + threat intel
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-medium text-indigo-700">
              v0.2.0 (CNS)
            </span>
            {user && (
              <span className="text-xs text-slate-500">
                signed in as <span className="font-mono">{user}</span>
              </span>
            )}
            <button
              onClick={handleLogout}
              className="rounded-md border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100"
            >
              Log out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        <LayerBreakdown result={result} />

        <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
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

            <CnsTabs result={result} />
          </div>

          <AlertsSidebar result={result} />
        </div>
      </main>
    </div>
  )
}
