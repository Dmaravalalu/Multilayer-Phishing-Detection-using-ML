import { useState } from 'react'
import { login as apiLogin } from '../api/scan.js'

export default function LoginScreen({ onLogin }) {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const { access_token } = await apiLogin({ username, password })
      onLogin(access_token, username)
    } catch (err) {
      setError(err.message || 'Login failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100">
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-sm rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <h1 className="mb-1 text-lg font-bold text-slate-900">Phishing Detector</h1>
        <p className="mb-5 text-xs text-slate-500">
          Sign in to scan emails. Tokens are kept in-memory only.
        </p>
        <label className="mb-3 block">
          <span className="block text-xs font-semibold uppercase tracking-wider text-slate-500">
            Username
          </span>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            required
          />
        </label>
        <label className="mb-4 block">
          <span className="block text-xs font-semibold uppercase tracking-wider text-slate-500">
            Password
          </span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            required
          />
        </label>
        {error && (
          <div className="mb-3 rounded-md border border-red-300 bg-red-50 p-2 text-xs text-red-800">
            {error}
          </div>
        )}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="mt-4 text-[11px] text-slate-400">
          Default credentials are configured via{' '}
          <code className="font-mono">DEMO_USERNAME</code> /{' '}
          <code className="font-mono">DEMO_PASSWORD</code> environment variables.
        </p>
      </form>
    </div>
  )
}
