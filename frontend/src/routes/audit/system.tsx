import { createFileRoute } from '@tanstack/react-router'
import { AuditLogPage } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/audit/system')({
  component: SystemAudit,
})

function SystemAudit() {
  const { t } = useI18n()
  return <AuditLogPage category="system" title={t('audit.systemLog')} />
}
