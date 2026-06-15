import { createFileRoute } from '@tanstack/react-router'
import { RouteIcon, ArrowRightLeftIcon, ArrowRightIcon, NetworkIcon, FileCodeIcon, ShieldIcon, LockIcon, ZapIcon } from 'lucide-react'
import { useI18n } from '@/i18n'

export const Route = createFileRoute('/routing')({
  component: RoutingPage,
})

function usePlannedFeatures(t: (key: string) => string) {
  return [
    {
      icon: ArrowRightLeftIcon,
      title: t('routing.proxy'),
      desc: t('routing.proxyDesc'),
      url: '/hosts',
    },
    {
      icon: ArrowRightIcon,
      title: t('routing.redirect'),
      desc: t('routing.redirectDesc'),
      url: '/redirects',
    },
    {
      icon: NetworkIcon,
      title: t('routing.stream'),
      desc: t('routing.streamDesc'),
      url: '/streams',
    },
    {
      icon: FileCodeIcon,
      title: t('routing.customPage'),
      desc: t('routing.customPageDesc'),
      url: '/custom-pages',
    },
    {
      icon: ShieldIcon,
      title: t('routing.securityHeaders'),
      desc: t('routing.securityHeadersDesc'),
    },
    {
      icon: LockIcon,
      title: t('routing.tlsPolicy'),
      desc: t('routing.tlsPolicyDesc'),
    },
    {
      icon: ZapIcon,
      title: t('routing.conditionalRouting'),
      desc: t('routing.conditionalRoutingDesc'),
    },
    {
      icon: RouteIcon,
      title: t('routing.routeTemplate'),
      desc: t('routing.routeTemplateDesc'),
    },
  ]
}

function RoutingPage() {
  const { t } = useI18n()
  const plannedFeatures = usePlannedFeatures(t)
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <h1 className="text-sm font-medium">{t('routing.title')}</h1>
        <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-700 font-medium">
          {t('routing.inProgress')}
        </span>
      </div>

      <p className="text-sm text-muted-foreground leading-relaxed">
        {t('routing.overview')}
      </p>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {plannedFeatures.map(f => (
          <a
            key={f.title}
            href={f.url || '#'}
            className="flex items-start gap-3 p-4 rounded-lg border border-border bg-card hover:bg-accent/50 transition-colors"
          >
            <div className="mt-0.5 flex-shrink-0 w-8 h-8 rounded-md bg-muted flex items-center justify-center">
              <f.icon className="size-4 text-muted-foreground" />
            </div>
            <div>
              <div className="text-sm font-medium">{f.title}</div>
              <div className="text-xs text-muted-foreground mt-0.5">{f.desc}</div>
            </div>
          </a>
        ))}
      </div>

      <div className="rounded-lg border border-dashed border-border p-6 text-center">
        <p className="text-sm text-muted-foreground">
          {t('routing.feedbackHint')}
        </p>
      </div>
    </div>
  )
}
