import { useState, useEffect, useCallback } from 'react'
import { getCerts, getDnsProviders } from '@/lib/api'
import type { CertEntry, DnsProvider } from '@/lib/api'

export function useCertData() {
  const [certs, setCerts] = useState<CertEntry[]>([])
  const [dnsProviders, setDnsProviders] = useState<DnsProvider[]>([])

  const refreshCerts = useCallback(async () => {
    try {
      const data = await getCerts()
      setCerts(data.items || [])
    } catch { /* ignore */ }
  }, [])

  const refreshDnsProviders = useCallback(async () => {
    try {
      const data = await getDnsProviders()
      setDnsProviders(data.items || [])
    } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    refreshCerts()
    refreshDnsProviders()
  }, [refreshCerts, refreshDnsProviders])

  return { certs, dnsProviders, refreshCerts, refreshDnsProviders }
}
