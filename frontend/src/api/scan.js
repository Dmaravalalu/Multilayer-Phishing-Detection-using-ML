const API_BASE = ''

export async function login({ username, password }) {
  const response = await fetch(`${API_BASE}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (!response.ok) {
    const detail = await response.text()
    throw new Error(`Login failed (${response.status}): ${detail}`)
  }
  return response.json()
}

export async function scanEmail({ sender, emailText, htmlContent, rawHeaders }, token) {
  const headers = { 'Content-Type': 'application/json' }
  if (token) headers['Authorization'] = `Bearer ${token}`

  const response = await fetch(`${API_BASE}/api/v1/scan`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      sender,
      email_text: emailText,
      html_content: htmlContent || null,
      raw_headers: rawHeaders || null,
    }),
  })
  if (!response.ok) {
    const detail = await response.text()
    throw new Error(`Scan failed (${response.status}): ${detail}`)
  }
  return response.json()
}
