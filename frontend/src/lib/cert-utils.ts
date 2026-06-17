import { getCertStatus, issueCert, issueCertDns, updateRoute, deleteRoute } from '@/lib/api'
import type { SslMode } from '@/components/cert-selector'

export function waitForCert(d: string, maxRetries = 60): Promise<'success' | 'failed' | 'timeout'> {
  return new Promise(resolve => {
    let attempts = 0
    const iv = setInterval(async () => {
      attempts++
      if (attempts > maxRetries) {
        clearInterval(iv)
        resolve('timeout')
        return
      }
      const res = await getCertStatus(d)
      if (res.status === 'success') { clearInterval(iv); resolve('success') }
      else if (res.status === 'failed') { clearInterval(iv); resolve('failed') }
    }, 2000)
  })
}

/**
 * 签发证书并等待结果，成功后启用 SSL，失败则回滚（删除路由）。
 * 仅处理 issue 和 dns-01 两种自动签发模式。
 * @returns true 表示签发成功并已启用 SSL，false 表示签发失败（已回滚）
 */
export async function issueAndWait(
  domain: string,
  sslMode: SslMode,
  dnsProviderId: number,
  messages: { issuing: string; success: string },
  onStatusChange: (msg: string) => void,
): Promise<boolean> {
  if (sslMode === 'issue') {
    onStatusChange(messages.issuing)
    await issueCert(domain)
  } else if (sslMode === 'dns-01') {
    onStatusChange(messages.issuing)
    await issueCertDns(domain, dnsProviderId)
  } else {
    return false
  }

  const result = await waitForCert(domain)
  if (result === 'success') {
    await updateRoute(domain, { ssl_enabled: true })
    onStatusChange(messages.success)
    return true
  } else {
    await deleteRoute(domain)
    return false
  }
}
