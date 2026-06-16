import { createFileRoute } from '@tanstack/react-router'
import { ArrowRightLeftIcon, ArrowRightIcon, NetworkIcon, FileCodeIcon, ShieldIcon, LockIcon, ZapIcon, RouteIcon, CheckCircleIcon } from 'lucide-react'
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
      available: true,
    },
    {
      icon: ArrowRightIcon,
      title: t('routing.redirect'),
      desc: t('routing.redirectDesc'),
      url: '/redirects',
      available: true,
    },
    {
      icon: NetworkIcon,
      title: t('routing.stream'),
      desc: t('routing.streamDesc'),
      url: '/streams',
      available: true,
    },
    {
      icon: FileCodeIcon,
      title: t('routing.customPage'),
      desc: t('routing.customPageDesc'),
      url: '/custom-pages',
      available: true,
    },
    {
      icon: ZapIcon,
      title: t('routing.conditionalRouting'),
      desc: t('routing.conditionalRoutingDesc'),
      available: false,
    },
    {
      icon: RouteIcon,
      title: t('routing.routeTemplate'),
      desc: t('routing.routeTemplateDesc'),
      available: false,
    },
    {
      icon: ShieldIcon,
      title: t('routing.securityHeaders'),
      desc: t('routing.securityHeadersDesc'),
      available: false,
    },
    {
      icon: LockIcon,
      title: t('routing.tlsPolicy'),
      desc: t('routing.tlsPolicyDesc'),
      available: false,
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
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">{f.title}</span>
                {f.available && (
                  <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-green-100 text-green-700 font-medium">
                    <CheckCircleIcon className="size-3" />
                    {t('routing.available')}
                  </span>
                )}
              </div>
              <div className="text-xs text-muted-foreground mt-0.5">{f.desc}</div>
            </div>
          </a>
        ))}
      </div>
    </div>
  )
}
