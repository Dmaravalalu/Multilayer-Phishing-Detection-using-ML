export async function scanEmail({ sender, emailText, htmlContent }) {
  const response = await fetch('/api/v1/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sender,
      email_text: emailText,
      html_content: htmlContent || null,
    }),
  })
  if (!response.ok) {
    const detail = await response.text()
    throw new Error(`Scan failed (${response.status}): ${detail}`)
  }
  return response.json()
}
