import { createFileRoute } from '@tanstack/react-router'
import { AuditLogPage } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/audit/route-log')({
  component: RouteAudit,
})

function RouteAudit() {
  const { t } = useI18n()
  return <AuditLogPage category="route" title={t('audit.routeLog')} />
}
