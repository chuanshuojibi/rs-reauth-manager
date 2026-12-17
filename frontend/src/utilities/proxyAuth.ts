import type { ImportProxy } from '../types'

export function proxyAddress(proxy: ImportProxy, username: string, password: string, fullUrl: string): string {
  const address = fullUrl.trim()
  if (address && (username || password)) throw new Error('代理用户名和密码与完整地址只需填写一种')
  if (!address && !username && !password) return ''
  if (!address && (!username || !password)) throw new Error('请填写所选代理的用户名和密码，或粘贴完整认证地址')
  let endpoint: URL, url: URL
  try {
    endpoint = new URL(proxy.endpoint)
    url = new URL(address || proxy.endpoint)
    if (!address) {
      url.username = encodeURIComponent(username)
      url.password = encodeURIComponent(password)
    }
  } catch { throw new Error('代理地址格式无效') }
  if (!url.username && !url.password) throw new Error('代理地址缺少认证信息')
  const result = url.href
  url.username = ''
  url.password = ''
  if (url.href !== endpoint.href) throw new Error('登录代理与所选 CPR 代理地址不一致')
  return result
}
