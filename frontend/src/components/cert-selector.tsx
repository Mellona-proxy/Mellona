import type { CertEntry, DnsProvider } from '@/lib/api'
import { useI18n } from '@/i18n'
import { Link } from '@tanstack/react-router'

type SslMode = 'none' | 'issue' | 'dns-01' | 'existing'

interface CertSelectorProps {
  sslEnabled: boolean
  sslMode: SslMode
  onSslModeChange: (mode: SslMode) => void
  selectedCertDomain: string
  onSelectedCertDomainChange: (domain: string) => void
  selectedDnsProviderId: number
  onSelectedDnsProviderIdChange: (id: number) => void
  certs: CertEntry[]
  dnsProviders: DnsProvider[]
  disabled?: boolean
  alreadyHasCert?: boolean
}

export function CertSelector({
  sslEnabled,
  sslMode,
  onSslModeChange,
  selectedCertDomain,
  onSelectedCertDomainChange,
  selectedDnsProviderId,
  onSelectedDnsProviderIdChange,
  certs,
  dnsProviders,
  disabled = false,
  alreadyHasCert = false,
}: CertSelectorProps) {
  const { t } = useI18n()
  if (!sslEnabled) return null

  if (alreadyHasCert) {
    return (
      <div className="text-xs text-muted-foreground pl-4 border-l-2 border-green-500">
        {t('certSelector.httpsEnabled')}
      </div>
    )
  }

  if (sslMode === 'none') {
    return (
      <div className="space-y-2 pl-4 border-l-2 border-border">
        <p className="text-xs text-amber-600">{t('certSelector.selectCertMethod')}</p>
        <div className="flex gap-4">
          <label className="flex items-center gap-1.5 text-sm cursor-pointer">
            <input type="radio" checked={false} onChange={() => onSslModeChange('issue')} disabled={disabled} />
            {t('certSelector.autoIssue')}
          </label>
          <label className="flex items-center gap-1.5 text-sm cursor-pointer">
            <input type="radio" checked={false} onChange={() => onSslModeChange('existing')} disabled={disabled} />
            {t('certSelector.useExisting')}
          </label>
        </div>
      </div>
    )
  }

  const isAutoIssue = sslMode === 'issue' || sslMode === 'dns-01'

  return (
    <div className="space-y-3 pl-4 border-l-2 border-border">
      {/* 主选项：自动签发 / 选择证书 */}
      <div className="flex gap-4">
        <label className="flex items-center gap-1.5 text-sm cursor-pointer">
          <input type="radio" checked={isAutoIssue} onChange={() => onSslModeChange('issue')} disabled={disabled} />
          {t('certSelector.autoIssue')}
        </label>
        <label className="flex items-center gap-1.5 text-sm cursor-pointer">
          <input type="radio" checked={sslMode === 'existing'} onChange={() => onSslModeChange('existing')} disabled={disabled} />
          {t('certSelector.useExisting')}
        </label>
      </div>

      {/* 自动签发子选项 */}
      {isAutoIssue && (
        <div className="space-y-2">
          <div className="flex items-center gap-3">
            <label className="text-xs text-muted-foreground">{t('certSelector.verifyMethod')}</label>
            <div className="flex gap-2">
              <label className="flex items-center gap-1 text-xs cursor-pointer">
                <input type="radio" checked={sslMode === 'issue'} onChange={() => onSslModeChange('issue')} disabled={disabled} />
                HTTP-01
              </label>
              <label className="flex items-center gap-1 text-xs cursor-pointer">
                <input type="radio" checked={sslMode === 'dns-01'} onChange={() => onSslModeChange('dns-01')} disabled={disabled} />
                DNS-01
              </label>
            </div>
          </div>

          {sslMode === 'issue' && (
            <p className="text-xs text-muted-foreground">{t('certSelector.issueHint')}</p>
          )}

          {sslMode === 'dns-01' && (
            <div className="space-y-2">
              <div>
                <label className="text-xs text-muted-foreground">{t('certSelector.selectDnsProvider')}</label>
                <select value={selectedDnsProviderId} onChange={e => onSelectedDnsProviderIdChange(Number(e.target.value))} disabled={disabled}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                  <option value={0}>{t('certSelector.selectDnsProviderPlaceholder')}</option>
                  {dnsProviders.filter(p => p.enabled).map(p => (
                    <option key={p.id} value={p.id}>{p.name} ({p.provider})</option>
                  ))}
                </select>
              </div>
              <p className="text-xs text-muted-foreground">{t('certSelector.dns01Hint')}</p>
            </div>
          )}
        </div>
      )}

      {/* 选择已有证书 */}
      {sslMode === 'existing' && (
        <div>
          <label className="text-xs text-muted-foreground">{t('certSelector.selectCert')}</label>
          <select value={selectedCertDomain} onChange={e => onSelectedCertDomainChange(e.target.value)} disabled={disabled}
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
            <option value="">{t('certSelector.selectCertPlaceholder')}</option>
            {certs.filter(c => !c.revoked).map(c => (
              <option key={c.domain} value={c.domain}>{c.domain}</option>
            ))}
          </select>
          <p className="text-xs text-muted-foreground mt-1">
            {t('certSelector.uploadHintPrefix')}<Link to="/certificates" className="underline">{t('certSelector.uploadHintLink')}</Link>
          </p>
        </div>
      )}
    </div>
  )
}

export type { SslMode }
