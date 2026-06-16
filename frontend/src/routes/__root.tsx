import { createRootRoute, Outlet, useNavigate, useRouterState, Link } from '@tanstack/react-router'
import React, { useEffect } from 'react'
import { AppSidebar } from '@/components/app-sidebar'
import { useContentWidth } from '@/components/content-width'
import { useI18n } from '@/i18n'
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
  BreadcrumbLink,
} from '@/components/ui/breadcrumb'
import { Separator } from '@/components/ui/separator'
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from '@/components/ui/sidebar'

const pageTitleKeys: Record<string, string> = {
  '/':             'nav.dashboard',
  '/routing':      'nav.routing',
  '/hosts':        'nav.proxy',
  '/redirects':    'nav.redirect',
  '/streams':      'nav.stream',
  '/custom-pages': 'nav.customPage',
  '/default-site': 'nav.defaultSite',
  '/audit':        'nav.audit',
  '/audit/auth':    'nav.authLog',
  '/audit/route-log': 'nav.routeLog',
  '/audit/cert':    'nav.certLog',
  '/audit/dns':     'nav.dnsLog',
  '/audit/access-control': 'nav.accessControlLog',
  '/audit/system':  'nav.systemLog',
  '/certificates': 'nav.certificates',
  '/ddns': 'nav.ddns',
  '/ddns/dns-providers': 'nav.dnsProvider',
  '/ddns/tasks': 'nav.ddnsTasks',
  '/settings':     'nav.settings',
  '/access-lists': 'nav.accessControl',
  '/access-lists/ip-access': 'nav.ipAccess',
  '/access-lists/geo-filter': 'nav.geoFilter',
  '/access-lists/rate-limit': 'nav.rateLimit',
  '/access-lists/basic-auth': 'nav.basicAuth',
  '/access-lists/rule-groups': 'nav.ruleGroups',
}

const parentMap: Record<string, string> = {
  '/hosts':        '/routing',
  '/redirects':    '/routing',
  '/streams':      '/routing',
  '/custom-pages': '/routing',
  '/audit/auth':    '/audit',
  '/audit/route-log': '/audit',
  '/audit/cert':    '/audit',
  '/audit/dns':     '/audit',
  '/audit/access-control': '/audit',
  '/audit/system':  '/audit',
  '/access-lists/ip-access': '/access-lists',
  '/access-lists/geo-filter': '/access-lists',
  '/access-lists/rate-limit': '/access-lists',
  '/access-lists/basic-auth': '/access-lists',
  '/access-lists/rule-groups': '/access-lists',
  '/ddns/dns-providers': '/ddns',
  '/ddns/tasks': '/ddns',
}

function BreadcrumbNav({ pathname }: { pathname: string }) {
  const { t } = useI18n()
  const crumbs: { label: string; href?: string }[] = []

  const parent = parentMap[pathname]
  if (parent && pageTitleKeys[parent]) {
    crumbs.push({ label: t(pageTitleKeys[parent]), href: parent })
  }

  const currentKey = pageTitleKeys[pathname]
  if (currentKey) {
    crumbs.push({ label: t(currentKey) })
  }

  if (crumbs.length === 0) {
    crumbs.push({ label: 'Mellona' })
  }

  return (
    <Breadcrumb>
      <BreadcrumbList>
        {crumbs.map((crumb, i) => (
          <React.Fragment key={i}>
            {i > 0 && <BreadcrumbSeparator />}
            <BreadcrumbItem>
              {crumb.href ? (
                <BreadcrumbLink asChild>
                  <Link to={crumb.href}>{crumb.label}</Link>
                </BreadcrumbLink>
              ) : (
                <BreadcrumbPage>{crumb.label}</BreadcrumbPage>
              )}
            </BreadcrumbItem>
          </React.Fragment>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  )
}

function Root() {
  const navigate = useNavigate()
  const router = useRouterState()
  const pathname = router.location.pathname
  const isLogin = pathname === '/login'
  const { contentWidth } = useContentWidth()

  useEffect(() => {
    const token = localStorage.getItem('mellona_token')
    if (!token && !isLogin) {
      navigate({ to: '/login' })
    }
  }, [navigate, isLogin])

  if (isLogin) {
    return <Outlet />
  }

  return (
    <SidebarProvider>
      <AppSidebar />
      <SidebarInset className="min-w-0">
        <header className="sticky top-0 z-10 flex h-16 shrink-0 items-center gap-2 bg-background md:rounded-t-xl">
          <div className="flex items-center gap-2 px-4">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mr-2 h-4"
            />
            <BreadcrumbNav pathname={pathname} />
          </div>
        </header>
        <div className="flex flex-1 flex-col gap-4 p-4 pt-0 min-w-0">
          <div className="flex flex-1 flex-col min-w-0" style={contentWidth > 0 ? { maxWidth: contentWidth } : undefined}>
            <Outlet />
          </div>
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}

export const Route = createRootRoute({
  component: Root,
})

