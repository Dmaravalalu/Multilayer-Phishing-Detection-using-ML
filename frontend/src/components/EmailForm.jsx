import { useRef, useState } from 'react'
import { parseEml } from '../lib/emlParser.js'

const SAMPLE_PHISH = {
  sender: 'PayPal Security <support@paypa1-security.tk>',
  emailText:
    'URGENT: Your PayPal account has been suspended due to suspicious activity. ' +
    'Verify your account immediately within 24 hours to avoid permanent closure. ' +
    'Click here to confirm your identity at our secure portal: ' +
    'http://192.168.1.1/paypal-login. Failure to act now will result in account ' +
    'termination. Wire transfer privileges revoked. This is a final notice — ' +
    'please respond immediately!',
  htmlContent: '<p>Click <a href="http://evil.tk/login">paypal.com login</a></p>',
}

const SAMPLE_BENIGN = {
  sender: 'Bob <bob@company.com>',
  emailText:
    'Hi team, just confirming the quarterly review meeting is moved to Thursday 3pm. ' +
    'Please update your calendars. Conference room B is reserved. Let me know if ' +
    'anyone has a conflict and we can reschedule.',
  htmlContent: '',
}

export default function EmailForm({ onSubmit, loading }) {
  const [sender, setSender] = useState(SAMPLE_PHISH.sender)
  const [emailText, setEmailText] = useState(SAMPLE_PHISH.emailText)
  const [htmlContent, setHtmlContent] = useState(SAMPLE_PHISH.htmlContent)
  const [rawHeaders, setRawHeaders] = useState('')
  const [uploadInfo, setUploadInfo] = useState(null)
  const [uploadError, setUploadError] = useState(null)
  const fileInputRef = useRef(null)

  const handleSubmit = (e) => {
    e.preventDefault()
    onSubmit({ sender, emailText, htmlContent, rawHeaders })
  }

  const loadSample = (sample) => {
    setSender(sample.sender)
    setEmailText(sample.emailText)
    setHtmlContent(sample.htmlContent)
    setRawHeaders(sample.rawHeaders || '')
    setUploadInfo(null)
    setUploadError(null)
  }

  const handleEmlUpload = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploadError(null)
    try {
      const text = await file.text()
      const parsed = parseEml(text)
      setSender(parsed.sender)
      setEmailText(parsed.emailText)
      setHtmlContent(parsed.htmlContent)
      // Pass the full raw .eml content as raw_headers so Phase 10 forensics
      // can parse Received / Authentication-Results headers server-side.
      setRawHeaders(text)
      setUploadInfo({
        name: file.name,
        size: file.size,
        hasHtml: Boolean(parsed.htmlContent),
        textChars: parsed.emailText.length,
      })
    } catch (err) {
      setUploadError(err.message || 'Could not parse .eml file')
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500">
              Upload .eml file
            </label>
            <p className="mt-0.5 text-xs text-slate-500">
              Auto-fills sender, body, and HTML from a raw email file.
            </p>
          </div>
          <label className="cursor-pointer rounded-md bg-slate-800 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-700">
            Choose .eml
            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,message/rfc822,text/plain"
              onChange={handleEmlUpload}
              className="hidden"
            />
          </label>
        </div>
        {uploadInfo && (
          <p className="mt-2 text-xs text-emerald-700">
            Loaded <span className="font-mono">{uploadInfo.name}</span> ({uploadInfo.size} bytes) —
            {' '}{uploadInfo.textChars} chars of body{uploadInfo.hasHtml ? ', HTML part detected' : ', no HTML part'}.
          </p>
        )}
        {uploadError && (
          <p className="mt-2 text-xs text-red-700">{uploadError}</p>
        )}
      </div>

      <div>
        <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 mb-1">
          Sender
        </label>
        <input
          type="text"
          value={sender}
          onChange={(e) => setSender(e.target.value)}
          className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
          placeholder="Display Name <user@domain.com>"
          required
        />
      </div>

      <div>
        <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 mb-1">
          Email body (plain text)
        </label>
        <textarea
          value={emailText}
          onChange={(e) => setEmailText(e.target.value)}
          rows={12}
          className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
          required
        />
      </div>

      <div>
        <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 mb-1">
          HTML content (optional)
        </label>
        <textarea
          value={htmlContent}
          onChange={(e) => setHtmlContent(e.target.value)}
          rows={4}
          className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
          placeholder='<a href="http://evil.tk">paypal.com</a>'
        />
      </div>

      <div>
        <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 mb-1">
          Raw headers / .eml (optional, enables header forensics)
        </label>
        <textarea
          value={rawHeaders}
          onChange={(e) => setRawHeaders(e.target.value)}
          rows={4}
          className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
          placeholder={'Received: from ...\nAuthentication-Results: ...\nFrom: ...'}
        />
      </div>

      <div className="flex items-center gap-3">
        <button
          type="submit"
          disabled={loading}
          className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {loading ? 'Scanning…' : 'Scan email'}
        </button>
        <button
          type="button"
          onClick={() => loadSample(SAMPLE_PHISH)}
          className="rounded-md border border-slate-300 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100"
        >
          Load phishing sample
        </button>
        <button
          type="button"
          onClick={() => loadSample(SAMPLE_BENIGN)}
          className="rounded-md border border-slate-300 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100"
        >
          Load benign sample
        </button>
      </div>
    </form>
  )
}
