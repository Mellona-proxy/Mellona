import type { CertEntry, DnsProvider } from '@/lib/api'
import { useI18n } from '@/i18n'
import { Link } from '@tanstack/react-router'

type StreamCertMode = 'none' | 'issue' | 'dns-01' | 'existing'

interface StreamCertSelectorProps {
  tlsEnabled: boolean
  tlsMode: string
  certMode: StreamCertMode
  onCertModeChange: (mode: StreamCertMode) => void
  certDomain: string
  onCertDomainChange: (domain: string) => void
  selectedCertDomain: string
  onSelectedCertDomainChange: (domain: string) => void
  selectedDnsProviderId: number
  onSelectedDnsProviderIdChange: (id: number) => void
  certs: CertEntry[]
  dnsProviders: DnsProvider[]
  disabled?: boolean
}

export function StreamCertSelector({
  tlsEnabled,
  tlsMode,
  certMode,
  onCertModeChange,
  certDomain,
  onCertDomainChange,
  selectedCertDomain,
  onSelectedCertDomainChange,
  selectedDnsProviderId,
  onSelectedDnsProviderIdChange,
  certs,
  dnsProviders,
  disabled = false,
}: StreamCertSelectorProps) {
  const { t } = useI18n()
  if (!tlsEnabled || tlsMode !== 'termination') return null

  if (certMode === 'none') {
    return (
      <div className="space-y-2 pl-4 border-l-2 border-border">
        <p className="text-xs text-amber-600">{t('certSelector.selectCertMethod')}</p>
        <div className="flex gap-4">
          <label className="flex items-center gap-1.5 text-sm cursor-pointer">
            <input type="radio" checked={false} onChange={() => onCertModeChange('issue')} disabled={disabled} />
            {t('streamCertSelector.autoIssue')}
          </label>
          <label className="flex items-center gap-1.5 text-sm cursor-pointer">
            <input type="radio" checked={false} onChange={() => onCertModeChange('existing')} disabled={disabled} />
            {t('streamCertSelector.useExisting')}
          </label>
        </div>
      </div>
    )
  }

  const isAutoIssue = certMode === 'issue' || certMode === 'dns-01'

  return (
    <div className="space-y-3 pl-4 border-l-2 border-border">
      {/* 主选项：自动签发 / 选择证书 */}
      <div className="flex gap-4">
        <label className="flex items-center gap-1.5 text-sm cursor-pointer">
          <input type="radio" checked={isAutoIssue} onChange={() => onCertModeChange('issue')} disabled={disabled} />
          {t('streamCertSelector.autoIssue')}
        </label>
        <label className="flex items-center gap-1.5 text-sm cursor-pointer">
          <input type="radio" checked={certMode === 'existing'} onChange={() => onCertModeChange('existing')} disabled={disabled} />
          {t('streamCertSelector.useExisting')}
        </label>
      </div>

      {/* 自动签发子选项 */}
      {isAutoIssue && (
        <div className="space-y-2">
          <div>
            <label className="text-xs text-muted-foreground">{t('streamCertSelector.issueDomain')}</label>
            <input value={certDomain} onChange={e => onCertDomainChange(e.target.value)}
              placeholder="example.com" disabled={disabled}
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
          </div>

          <div className="flex items-center gap-3">
            <label className="text-xs text-muted-foreground">{t('certSelector.verifyMethod')}</label>
            <div className="flex gap-2">
              <label className="flex items-center gap-1 text-xs cursor-pointer">
                <input type="radio" checked={certMode === 'issue'} onChange={() => onCertModeChange('issue')} disabled={disabled} />
                HTTP-01
              </label>
              <label className="flex items-center gap-1 text-xs cursor-pointer">
                <input type="radio" checked={certMode === 'dns-01'} onChange={() => onCertModeChange('dns-01')} disabled={disabled} />
                DNS-01
              </label>
            </div>
          </div>

          {certMode === 'issue' && (
            <p className="text-xs text-muted-foreground">{t('streamCertSelector.issueHint')}</p>
          )}

          {certMode === 'dns-01' && (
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
      {certMode === 'existing' && (
        <div>
          <label className="text-xs text-muted-foreground">{t('streamCertSelector.selectCert')}</label>
          <select value={selectedCertDomain} onChange={e => onSelectedCertDomainChange(e.target.value)} disabled={disabled}
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
            <option value="">{t('streamCertSelector.selectCertPlaceholder')}</option>
            {certs.filter(c => !c.revoked).map(c => (
              <option key={c.domain} value={c.domain}>{c.domain}</option>
            ))}
          </select>
          <p className="text-xs text-muted-foreground mt-1">
            {t('streamCertSelector.uploadHintPrefix')}<Link to="/certificates" className="underline">{t('streamCertSelector.uploadHintLink')}</Link>
          </p>
        </div>
      )}
    </div>
  )
}

export type { StreamCertMode }
