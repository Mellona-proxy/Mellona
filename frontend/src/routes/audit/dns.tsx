import { createFileRoute } from '@tanstack/react-router'
import { AuditLogPage } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/audit/dns')({
  component: DnsAudit,
})

function DnsAudit() {
  const { t } = useI18n()
  return <AuditLogPage category="dns" title={t('nav.dnsLog')} />
}
