// Minimal .eml (RFC 822 / MIME) parser for the browser.
// Handles: header unfolding, multipart (incl. nested), quoted-printable, base64,
// and falls back to derived text when only HTML is present.

function unfoldHeaders(headerBlock) {
  return headerBlock.replace(/\r?\n[ \t]+/g, ' ')
}

function parseHeaders(headerBlock) {
  const unfolded = unfoldHeaders(headerBlock)
  const headers = {}
  for (const line of unfolded.split(/\r?\n/)) {
    const colonIdx = line.indexOf(':')
    if (colonIdx > 0) {
      const name = line.substring(0, colonIdx).trim().toLowerCase()
      const value = line.substring(colonIdx + 1).trim()
      headers[name] = value
    }
  }
  return headers
}

function decodeQuotedPrintable(input) {
  return input
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
}

function decodeBase64(input) {
  try {
    const clean = input.replace(/\s/g, '')
    const binary = atob(clean)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8').decode(bytes)
  } catch {
    return input
  }
}

function decodeBody(body, encoding) {
  const enc = (encoding || '').toLowerCase().trim()
  if (enc === 'quoted-printable') return decodeQuotedPrintable(body)
  if (enc === 'base64') return decodeBase64(body)
  return body
}

function splitParts(body, boundary) {
  const delim = '--' + boundary
  const closing = delim + '--'
  const parts = []
  const lines = body.split(/\r?\n/)
  let current = null
  for (const line of lines) {
    if (line === delim) {
      if (current !== null) parts.push(current.join('\n'))
      current = []
    } else if (line === closing) {
      if (current !== null) parts.push(current.join('\n'))
      current = null
    } else if (current !== null) {
      current.push(line)
    }
  }
  return parts
}

function parsePart(part) {
  const headerEnd = part.search(/\r?\n\r?\n/)
  if (headerEnd === -1) {
    return { type: 'text/plain', contentType: 'text/plain', encoding: '', content: part }
  }
  const headerBlock = part.substring(0, headerEnd)
  const content = part.substring(headerEnd).replace(/^\r?\n\r?\n/, '')
  const headers = parseHeaders(headerBlock)
  const contentType = headers['content-type'] || 'text/plain'
  const typeMatch = contentType.match(/^([^;]+)/)
  const type = typeMatch ? typeMatch[1].trim().toLowerCase() : 'text/plain'
  const encoding = headers['content-transfer-encoding'] || ''
  return { type, contentType, encoding, content: decodeBody(content, encoding) }
}

function htmlToText(html) {
  return html.replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/\s+/g, ' ')
    .trim()
}

// Decodes RFC 2047 "encoded-word" tokens commonly found in From headers,
// e.g. =?UTF-8?B?...?= or =?UTF-8?Q?...?=. Leaves plain text untouched.
function decodeEncodedWords(value) {
  return value.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, _charset, enc, data) => {
    if (enc.toUpperCase() === 'B') return decodeBase64(data)
    return decodeQuotedPrintable(data.replace(/_/g, ' '))
  })
}

export function parseEml(content) {
  const headerEnd = content.search(/\r?\n\r?\n/)
  if (headerEnd === -1) {
    return { sender: '', emailText: content, htmlContent: '' }
  }
  const headerBlock = content.substring(0, headerEnd)
  const body = content.substring(headerEnd).replace(/^\r?\n\r?\n/, '')
  const headers = parseHeaders(headerBlock)

  const sender = decodeEncodedWords(headers['from'] || '')
  const contentType = headers['content-type'] || 'text/plain'
  const encoding = headers['content-transfer-encoding'] || ''

  let emailText = ''
  let htmlContent = ''

  const boundaryMatch = contentType.match(/boundary="?([^";\s]+)"?/i)

  if (boundaryMatch) {
    const collect = (rawBody, boundary) => {
      const parts = splitParts(rawBody, boundary)
      for (const part of parts) {
        const parsed = parsePart(part)
        if (parsed.type.startsWith('multipart/')) {
          const nested = parsed.contentType.match(/boundary="?([^";\s]+)"?/i)
          if (nested) collect(parsed.content, nested[1])
        } else if (parsed.type === 'text/plain' && !emailText) {
          emailText = parsed.content
        } else if (parsed.type === 'text/html' && !htmlContent) {
          htmlContent = parsed.content
        }
      }
    }
    collect(body, boundaryMatch[1])
  } else {
    const decoded = decodeBody(body, encoding)
    if (contentType.toLowerCase().includes('text/html')) {
      htmlContent = decoded
    } else {
      emailText = decoded
    }
  }

  if (!emailText && htmlContent) {
    emailText = htmlToText(htmlContent)
  }

  return {
    sender,
    emailText: emailText.trim(),
    htmlContent: htmlContent.trim(),
  }
}
