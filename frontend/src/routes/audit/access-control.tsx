import { createFileRoute } from '@tanstack/react-router'
import { AuditLogPage } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/audit/access-control')({
  component: AccessControlAudit,
})

function AccessControlAudit() {
  const { t } = useI18n()
  return <AuditLogPage category="access_control" title={t('nav.accessControlLog')} />
}
