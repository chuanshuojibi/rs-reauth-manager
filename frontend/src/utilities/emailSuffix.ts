export function normalizeEmailSuffix(value: string): string {
  const suffix = value.trim().replace(/^@/, '').toLowerCase()
  if (!suffix) return ''
  if (suffix.length > 253 || !suffix.includes('.') || suffix.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))
    throw new Error('邮箱后缀无效，请填写域名，例如 bb.com，不含邮箱用户名或网址')
  return suffix
}

export function emailWithSuffix(email: string, suffix: string): string {
  try {
    const domain = normalizeEmailSuffix(suffix)
    const original = email.trim()
    return domain && /^[^\s@]+@[^\s@]+$/.test(original) ? `${original.split('@')[0]}@${domain}` : ''
  } catch { return '' }
}

export function omniMailHost(input: string): string {
  const value = input.trim()
  if (!value) return ''
  const match = /^(?:https:\/\/)?([a-z0-9.-]+\.[a-z][a-z0-9-]*)(?::443)?(?:\/api)?\/?$/i.exec(value)
  if (match) {
    try { return normalizeEmailSuffix(match[1]) } catch { /* Show the API address format below. */ }
  }
  throw new Error('请填写 HTTPS 站点或 API 地址，例如 https://mail.example.com/api')
}
