import { createFileRoute, Link } from '@tanstack/react-router'
import { GlobeIcon, RefreshCwIcon } from 'lucide-react'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/ddns/')({
  component: DdnsPage,
})

function DdnsPage() {
  const { t } = useI18n()

  const features = [
    {
      icon: GlobeIcon,
      title: t('ddns.dnsProvider.title'),
      desc: t('ddns.dnsProvider.desc'),
      url: '/ddns/dns-providers',
    },
    {
      icon: RefreshCwIcon,
      title: t('ddns.tasks.title'),
      desc: t('ddns.tasks.desc'),
      url: '/ddns/tasks',
    },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <h1 className="text-sm font-medium">{t('ddns.title')}</h1>
        <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700 font-medium">
          {t('ddns.online')}
        </span>
      </div>

      <p className="text-sm text-muted-foreground leading-relaxed">
        {t('ddns.description')}
      </p>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {features.map(f => (
          <Link
            key={f.url}
            to={f.url}
            className="flex items-start gap-3 p-4 rounded-lg border border-border bg-card hover:bg-accent/50 transition-colors"
          >
            <div className="mt-0.5 flex-shrink-0 w-8 h-8 rounded-md bg-muted flex items-center justify-center">
              <f.icon className="size-4 text-muted-foreground" />
            </div>
            <div>
              <div className="text-sm font-medium">{f.title}</div>
              <div className="text-xs text-muted-foreground mt-0.5">{f.desc}</div>
            </div>
          </Link>
        ))}
      </div>
    </div>
  )
}
