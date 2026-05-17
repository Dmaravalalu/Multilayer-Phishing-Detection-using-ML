const BEHAVIORAL_TYPE_LABEL = {
  urgency_language: 'Urgent language detected',
  excessive_caps: 'Excessive capitalization',
  excessive_symbols: 'Excessive symbol usage',
  attachment_indicator: 'Attachment indicators',
  sender_domain_mismatch: 'Sender domain mismatch',
  generic_greeting: 'Generic greeting',
}

const URL_FLAG_LABEL = {
  is_http: 'Insecure HTTP scheme',
  is_ip_url: 'Raw IP address used',
  has_at_symbol: '"@" in URL (obfuscation)',
  excessive_subdomains: 'Excessive subdomains',
  suspicious_tld: 'Suspicious TLD',
  punycode: 'Punycode (IDN) domain',
  anchor_mismatch: 'Link text ≠ destination',
  long_url: 'Unusually long URL',
}

const SEVERITY_STYLES = {
  high: 'border-l-red-500 bg-red-50 text-red-900',
  medium: 'border-l-amber-500 bg-amber-50 text-amber-900',
  low: 'border-l-slate-400 bg-slate-50 text-slate-700',
}

function Section({ title, count, children }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <header className="mb-2 flex items-baseline justify-between">
        <h3 className="text-sm font-semibold text-slate-700">{title}</h3>
        <span className="text-xs text-slate-400">{count}</span>
      </header>
      {count === 0 ? (
        <p className="text-xs italic text-slate-400">No findings.</p>
      ) : (
        <ul className="space-y-2">{children}</ul>
      )}
    </section>
  )
}

export default function AlertsSidebar({ result }) {
  if (!result) {
    return (
      <aside className="space-y-4">
        <Section title="URL alerts" count={0} />
        <Section title="Behavioral alerts" count={0} />
      </aside>
    )
  }

  return (
    <aside className="space-y-4">
      <Section title="URL alerts" count={result.url_alerts.length}>
        {result.url_alerts.map((alert, i) => (
          <li
            key={i}
            className={`rounded-md border-l-4 p-3 ${SEVERITY_STYLES[alert.severity] || SEVERITY_STYLES.low}`}
          >
            <div className="text-xs font-medium break-all">{alert.url}</div>
            <ul className="mt-1 flex flex-wrap gap-1">
              {alert.flags.map((flag) => (
                <li
                  key={flag}
                  className="rounded bg-white/70 px-2 py-0.5 text-[11px] font-medium text-slate-700"
                  title={flag}
                >
                  {URL_FLAG_LABEL[flag] || flag}
                </li>
              ))}
            </ul>
          </li>
        ))}
      </Section>

      <Section title="Behavioral alerts" count={result.behavioral_alerts.length}>
        {result.behavioral_alerts.map((alert, i) => (
          <li
            key={i}
            className={`rounded-md border-l-4 p-3 ${SEVERITY_STYLES[alert.severity] || SEVERITY_STYLES.low}`}
          >
            <div className="text-sm font-semibold">
              {BEHAVIORAL_TYPE_LABEL[alert.type] || alert.type}
            </div>
            <p className="mt-1 text-xs leading-snug">{alert.detail}</p>
          </li>
        ))}
      </Section>

      {result.ml_important_words?.length > 0 && (
        <Section title="Top words (LIME)" count={result.ml_important_words.length}>
          {result.ml_important_words.map((w, i) => (
            <li key={i} className="flex items-center justify-between text-xs">
              <span
                className={`rounded px-2 py-0.5 font-medium ${
                  w.weight > 0 ? 'bg-red-100 text-red-800' : 'bg-emerald-100 text-emerald-800'
                }`}
              >
                {w.word}
              </span>
              <span className="font-mono tabular-nums text-slate-500">
                {w.weight > 0 ? '+' : ''}
                {w.weight.toFixed(3)}
              </span>
            </li>
          ))}
        </Section>
      )}
    </aside>
  )
}
