import { createFileRoute } from '@tanstack/react-router'
import { AuditLogPage } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/audit/auth')({
  component: AuthAudit,
})

function AuthAudit() {
  const { t } = useI18n()
  return <AuditLogPage category="auth" title={t('audit.authLog')} />
}
