import { useState } from 'react'

const TABS = [
  { key: 'certs',    label: 'Certificates' },
  { key: 'ct',       label: 'CT Logs' },
  { key: 'dns',      label: 'DNS & WHOIS' },
  { key: 'homo',     label: 'Homograph' },
  { key: 'headers',  label: 'Headers' },
  { key: 'ti',       label: 'Threat Intel' },
]

const FREE_CAS = ["let's encrypt", 'lets encrypt', 'letsencrypt', 'zerossl', 'buypass go']

function isFreeCa(issuer) {
  if (!issuer) return false
  const lc = issuer.toLowerCase()
  return FREE_CAS.some((p) => lc.includes(p))
}

function Chip({ tone = 'slate', children }) {
  const tones = {
    red:     'bg-red-100 text-red-800',
    orange:  'bg-orange-100 text-orange-800',
    amber:   'bg-amber-100 text-amber-800',
    green:   'bg-emerald-100 text-emerald-800',
    slate:   'bg-slate-100 text-slate-700',
    violet:  'bg-violet-100 text-violet-800',
  }
  return (
    <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${tones[tone] || tones.slate}`}>
      {children}
    </span>
  )
}

// --------------------------------------------------------------------------- //
// Certificates tab
// --------------------------------------------------------------------------- //

function CertsTab({ result }) {
  const findings = result?.tls_findings || []
  if (!findings.length) {
    return <Empty>No TLS findings (no HTTPS URLs scanned).</Empty>
  }
  return (
    <div className="space-y-3">
      {findings.map((f, i) => {
        const leaf = f.leaf || {}
        const age = leaf.age_days ?? null
        const youngCert = age !== null && age < 7
        const free = isFreeCa(leaf.issuer_common_name)
        const border =
          youngCert ? 'border-red-400' :
          free ? 'border-orange-400' :
          'border-slate-200'
        return (
          <div
            key={i}
            className={`rounded-lg border-2 ${border} bg-white p-3 text-xs`}
          >
            <div className="mb-1 flex items-center justify-between">
              <span className="break-all font-mono text-slate-700">{f.url}</span>
              <span className="ml-2 font-semibold text-slate-700">score {f.score}</span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-600">
              {leaf.issuer_common_name && (
                <Chip tone={free ? 'orange' : 'slate'}>
                  Issuer: {leaf.issuer_common_name}
                </Chip>
              )}
              {age !== null && (
                <Chip tone={youngCert ? 'red' : 'slate'}>Cert age: {age}d</Chip>
              )}
              {leaf.signature_hash_algorithm && (
                <Chip tone={leaf.signature_hash_algorithm.includes('sha1') ? 'red' : 'slate'}>
                  Sig: {leaf.signature_hash_algorithm}
                </Chip>
              )}
              <Chip tone={
                f.ocsp_status === 'revoked' ? 'red' :
                f.ocsp_status === 'good' ? 'green' : 'slate'
              }>
                OCSP: {f.ocsp_status}
              </Chip>
              {f.hsts_preload && <Chip tone="violet">HSTS preload</Chip>}
              {f.hostname_match === false && <Chip tone="red">Hostname mismatch</Chip>}
              {f.chain_verified === false && <Chip tone="red">Chain unverified</Chip>}
            </div>
            {f.findings?.length > 0 && (
              <ul className="mt-2 flex flex-wrap gap-1">
                {f.findings.map((flag) => (
                  <li key={flag} className="rounded bg-red-50 px-1.5 py-0.5 text-[10px] text-red-700">
                    {flag}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )
      })}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// CT Logs tab
// --------------------------------------------------------------------------- //

function CtTab({ result }) {
  const ct = result?.ct_findings || {}
  const perDomain = ct.per_domain || {}
  const lookalikes = ct.lookalikes || []
  const domains = Object.keys(perDomain)

  if (!domains.length && !lookalikes.length) {
    return <Empty>No CT records fetched.</Empty>
  }

  return (
    <div className="space-y-3">
      {domains.map((d) => {
        const info = perDomain[d] || {}
        const ageH = info.most_recent_cert_age_hours
        const fresh = ageH !== null && ageH !== undefined && ageH < 24
        return (
          <div key={d} className={`rounded-lg border bg-white p-3 text-xs ${fresh ? 'border-red-300' : 'border-slate-200'}`}>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-mono text-slate-700">{d}</span>
              <span className="text-slate-500">{info.total_certs ?? 0} certs</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {ageH !== null && ageH !== undefined && (
                <Chip tone={fresh ? 'red' : 'slate'}>
                  Latest cert: {Math.round(ageH)}h ago
                </Chip>
              )}
              {info.recent_issuers?.slice(0, 3).map((iss) => (
                <Chip key={iss} tone={isFreeCa(iss) ? 'orange' : 'slate'}>
                  {iss}
                </Chip>
              ))}
            </div>
          </div>
        )
      })}
      {lookalikes.length > 0 && (
        <div className="rounded-lg border border-red-300 bg-red-50/60 p-3 text-xs">
          <div className="mb-2 font-semibold text-red-800">
            Look-alike domains observed in CT ({lookalikes.length})
          </div>
          <ul className="space-y-1.5">
            {lookalikes.slice(0, 12).map((l) => (
              <li key={l.domain} className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-red-900">{l.domain}</span>
                <Chip tone="red">distance {l.edit_distance} from "{l.matched_brand}"</Chip>
                <Chip tone="slate">{Math.round(l.age_hours)}h old</Chip>
                <span className="text-slate-500 text-[11px]">{l.issuer}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// DNS & WHOIS tab
// --------------------------------------------------------------------------- //

function DnsTab({ result }) {
  const intel = result?.domain_intel || []
  if (!intel.length) {
    return <Empty>No DNS / WHOIS records collected.</Empty>
  }
  return (
    <div className="space-y-3">
      {intel.map((row) => {
        const dns = row.dns || {}
        const whois = row.whois || {}
        const dnssec = row.dnssec || {}
        const age = whois.age_days
        const youngDomain = age !== null && age !== undefined && age < 30
        return (
          <div key={row.domain}
               className={`rounded-lg border bg-white p-3 text-xs ${youngDomain ? 'border-red-300' : 'border-slate-200'}`}>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-mono text-slate-700">{row.domain}</span>
              <span className="text-slate-500">score {row.score}</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Chip tone={youngDomain ? 'red' : 'slate'}>
                Age: {age ?? 'unknown'}d
              </Chip>
              {whois.registrar && <Chip tone="slate">{whois.registrar}</Chip>}
              {whois.privacy_proxy_detected && <Chip tone="amber">Privacy proxy</Chip>}
              <Chip tone={dns.mx_records?.length ? 'green' : 'amber'}>
                MX: {dns.mx_records?.length ? 'yes' : 'missing'}
              </Chip>
              <Chip tone={dns.has_dmarc ? 'green' : 'amber'}>
                DMARC: {dns.has_dmarc ? 'yes' : 'missing'}
              </Chip>
              <Chip tone={dns.has_spf ? 'green' : 'amber'}>
                SPF: {dns.has_spf ? 'yes' : 'missing'}
              </Chip>
              <Chip tone={
                dnssec.status === 'signed_and_validated' ? 'green' :
                dnssec.status === 'signed_but_invalid' ? 'red' :
                'slate'
              }>
                DNSSEC: {dnssec.status || 'unknown'}
              </Chip>
            </div>
          </div>
        )
      })}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// Homograph tab
// --------------------------------------------------------------------------- //

function HomographTab({ result }) {
  const out = result?.homograph_findings || {}
  const per = out.per_domain || {}
  const domains = Object.keys(per)
  if (!domains.length) {
    return <Empty>No domains analyzed for homograph attacks.</Empty>
  }
  return (
    <div className="space-y-3">
      {domains.map((d) => {
        const f = per[d] || {}
        const suspect = f.is_suspect || f.mixed_script_alert || f.punycode_alert
        return (
          <div key={d} className={`rounded-lg border bg-white p-3 text-xs ${suspect ? 'border-red-300' : 'border-slate-200'}`}>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-mono text-slate-700">{d}</span>
              {f.closest_brand && (
                <span className="text-slate-500">
                  closest: <b>{f.closest_brand}</b> (dist {f.edit_distance})
                </span>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {f.punycode_alert && (
                <Chip tone="red">
                  Punycode: {f.ascii_form} ⇒ {f.unicode_form}
                </Chip>
              )}
              {f.mixed_script_alert && <Chip tone="red">Mixed script</Chip>}
              {f.is_suspect && <Chip tone="amber">Typosquat suspect</Chip>}
              {f.suspicious_tld && <Chip tone="amber">Suspicious TLD</Chip>}
              {f.contains_brand && <Chip tone="amber">Brand substring</Chip>}
            </div>
          </div>
        )
      })}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// Headers tab
// --------------------------------------------------------------------------- //

function HeadersTab({ result }) {
  const h = result?.header_forensics || {}
  if (h.status !== 'ok') {
    return <Empty>{h.status === 'unavailable' ? 'No raw headers were submitted.' : `Header parse status: ${h.status}`}</Empty>
  }
  const hops = h.received_chain || []
  const auth = h.auth_results || {}
  const addr = h.addresses || {}
  const anomalies = h.anomalies || []

  const verdictTone = (v) =>
    v === 'pass' ? 'green' :
    v === 'fail' ? 'red' :
    v === 'none' ? 'amber' :
    'slate'

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
        <div className="mb-2 font-semibold text-slate-700">Authentication-Results</div>
        <div className="flex flex-wrap gap-1.5">
          <Chip tone={verdictTone(auth.spf)}>SPF: {auth.spf}</Chip>
          <Chip tone={verdictTone(auth.dkim)}>DKIM: {auth.dkim}{auth.dkim_d ? ` (d=${auth.dkim_d})` : ''}</Chip>
          <Chip tone={verdictTone(auth.dmarc)}>DMARC: {auth.dmarc}</Chip>
          {auth.trusted_source && <Chip tone="slate">via {auth.trusted_source}</Chip>}
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
        <div className="mb-2 font-semibold text-slate-700">From / Reply-To</div>
        <div className="space-y-1">
          <div><span className="text-slate-500">From:</span> <span className="font-mono">{addr.from_raw}</span></div>
          {addr.reply_to_address && (
            <div><span className="text-slate-500">Reply-To:</span> <span className="font-mono">{addr.reply_to_address}</span></div>
          )}
          {addr.from_replyto_mismatch && (
            <div className="mt-1"><Chip tone="red">From ≠ Reply-To registered domain</Chip></div>
          )}
          {addr.display_name_brand_spoof && (
            <div className="mt-1">
              <Chip tone="red">
                Display name claims "{addr.display_name_brand_spoof}" — address domain is {addr.from_domain}
              </Chip>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
        <div className="mb-2 font-semibold text-slate-700">Received chain ({hops.length})</div>
        <ol className="space-y-2 border-l-2 border-slate-200 pl-3">
          {hops.map((hop, i) => (
            <li key={i} className="relative">
              <span className="absolute -left-[14px] mt-1 h-2 w-2 rounded-full bg-slate-400" />
              <div className="text-[11px] text-slate-500">{hop.timestamp || 'no timestamp'}</div>
              <div className="font-mono">
                <span className="text-slate-700">{hop.received_from || '?'}</span>
                <span className="text-slate-400"> ⇒ </span>
                <span className="text-slate-700">{hop.received_by || '?'}</span>
              </div>
              {hop.delay_from_previous_seconds !== null && hop.delay_from_previous_seconds !== undefined && (
                <div className="text-[10px] text-slate-400">
                  +{Math.round(hop.delay_from_previous_seconds)}s from previous hop
                </div>
              )}
            </li>
          ))}
        </ol>
      </div>

      {anomalies.length > 0 && (
        <div className="rounded-lg border border-red-300 bg-red-50/60 p-3 text-xs">
          <div className="mb-2 font-semibold text-red-800">Anomalies</div>
          <ul className="space-y-1">
            {anomalies.map((a, i) => (
              <li key={i}><b>{a.type}:</b> {a.detail}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// Threat intel tab
// --------------------------------------------------------------------------- //

function ThreatTab({ result }) {
  const ti = result?.threat_intel || {}
  if (!ti.keys_available) {
    return (
      <Empty>
        Threat-intel keys are not configured (set <code className="font-mono">VIRUSTOTAL_API_KEY</code> /
        <code className="font-mono"> GOOGLE_SAFE_BROWSING_KEY</code> to enable per-URL lookups).
      </Empty>
    )
  }
  const urls = ti.urls || []
  const attachments = ti.attachments || []
  if (!urls.length && !attachments.length) {
    return <Empty>No URLs / attachments submitted for lookup.</Empty>
  }
  return (
    <div className="space-y-3">
      {urls.map((u) => {
        const vt = u.virustotal || {}
        const pt = u.phishtank || {}
        return (
          <div key={u.sha256} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
            <div className="mb-1 break-all font-mono text-slate-700">{u.url}</div>
            <div className="flex flex-wrap gap-1.5">
              <Chip tone={vt.verdict === 'detected' ? 'red' : vt.verdict === 'clean' ? 'green' : 'slate'}>
                VirusTotal: {vt.verdict || vt.status || 'unavailable'}
              </Chip>
              <Chip tone={pt.verdict === 'detected' ? 'red' : pt.verdict === 'clean' ? 'green' : 'slate'}>
                Safe Browsing: {pt.verdict || pt.status || 'unavailable'}
              </Chip>
            </div>
          </div>
        )
      })}
      {attachments.map((a) => (
        <div key={a.sha256} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
          <div className="mb-1 font-mono text-slate-700">attachment sha256: {a.sha256}</div>
          <Chip tone={a.virustotal?.verdict === 'detected' ? 'red' : 'slate'}>
            VirusTotal: {a.virustotal?.verdict || a.virustotal?.status || 'unavailable'}
          </Chip>
        </div>
      ))}
    </div>
  )
}

// --------------------------------------------------------------------------- //
// Layout
// --------------------------------------------------------------------------- //

function Empty({ children }) {
  return (
    <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-4 text-xs italic text-slate-500">
      {children}
    </div>
  )
}

export default function CnsTabs({ result }) {
  const [active, setActive] = useState('certs')
  if (!result) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 p-4 text-xs italic text-slate-400">
        CNS evidence will appear after a scan.
      </div>
    )
  }
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h2 className="mr-4 text-sm font-semibold text-slate-700">CNS Evidence</h2>
        {TABS.map((t) => (
          <button
            key={t.key}
            onClick={() => setActive(t.key)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
              active === t.key
                ? 'bg-indigo-600 text-white'
                : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div>
        {active === 'certs'   && <CertsTab result={result} />}
        {active === 'ct'      && <CtTab result={result} />}
        {active === 'dns'     && <DnsTab result={result} />}
        {active === 'homo'    && <HomographTab result={result} />}
        {active === 'headers' && <HeadersTab result={result} />}
        {active === 'ti'      && <ThreatTab result={result} />}
      </div>
    </section>
  )
}
