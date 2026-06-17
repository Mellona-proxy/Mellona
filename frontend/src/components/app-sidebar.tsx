"use client"

import * as React from "react"
import { useState, useEffect, useRef } from "react"
import { Link } from "@tanstack/react-router"
import { NavMain } from "@/components/nav-main"
import { NavUser } from "@/components/nav-user"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar"
import {
  LayoutDashboardIcon,
  ArrowRightLeftIcon,
  ShieldCheckIcon,
  SettingsIcon,
  ShieldIcon,
  ArrowRightIcon,
  NetworkIcon,
  FileCodeIcon,
  RouteIcon,
  GlobeIcon,
  ScrollTextIcon,
  KeyRoundIcon,
  ShuffleIcon,
  BadgeCheckIcon,
  GaugeIcon,
  GroupIcon,
  UserRoundKeyIcon,
  FileSlidersIcon,
  CogIcon,
  ArrowUpIcon,
  ArrowDownIcon,
  GlobeLockIcon,
  RefreshCwIcon,
  CloudIcon,
  BellIcon,
  ServerIcon,
  EarthLockIcon,
} from "lucide-react"
import { getRealtimeStats } from '@/lib/api'
import { useI18n } from '@/i18n'

function useNavItems(t: (key: string) => string) {
  return [
    { title: t('nav.dashboard'),   url: "/",             icon: LayoutDashboardIcon },
    {
      title: t('nav.routing'),
      url: "/routing",
      icon: RouteIcon,
      defaultOpen: true,
      children: [
        { title: t('nav.proxy'), url: "/hosts",         icon: ArrowRightLeftIcon },
        { title: t('nav.redirect'),   url: "/redirects",     icon: ArrowRightIcon },
        { title: t('nav.stream'), url: "/streams",        icon: NetworkIcon },
        { title: t('nav.customPage'), url: "/custom-pages", icon: FileCodeIcon },
      ],
    },
    { title: t('nav.certificates'), url: "/certificates",  icon: ShieldCheckIcon },
    {
      title: t('nav.ddns'),
      url: "/ddns",
      icon: GlobeLockIcon,
      children: [
        { title: t('nav.dnsProvider'), url: "/ddns/dns-providers", icon: GlobeIcon },
        { title: t('nav.ddnsTasks'), url: "/ddns/tasks", icon: RefreshCwIcon },
      ],
    },
    {
      title: t('nav.accessControl'),
      url: "/access-lists",
      icon: ShieldIcon,
      children: [
        { title: t('nav.ipAccess'), url: "/access-lists/ip-access", icon: FileSlidersIcon },
        { title: t('nav.geoFilter'), url: "/access-lists/geo-filter", icon: EarthLockIcon },
        { title: t('nav.rateLimit'), url: "/access-lists/rate-limit", icon: GaugeIcon },
        { title: t('nav.basicAuth'), url: "/access-lists/basic-auth", icon: UserRoundKeyIcon },
        { title: t('nav.ruleGroups'), url: "/access-lists/rule-groups", icon: GroupIcon },
      ],
    },
    {
      title: t('nav.audit'),
      url: "/audit",
      icon: ScrollTextIcon,
      children: [
        { title: t('nav.authLog'), url: "/audit/auth",    icon: KeyRoundIcon },
        { title: t('nav.routeLog'), url: "/audit/route-log", icon: ShuffleIcon },
        { title: t('nav.certLog'), url: "/audit/cert",    icon: BadgeCheckIcon },
        { title: t('nav.dnsLog'), url: "/audit/dns",  icon: CloudIcon },
        { title: t('nav.accessControlLog'), url: "/audit/access-control", icon: ShieldCheckIcon },
        { title: t('nav.systemLog'), url: "/audit/system",  icon: CogIcon },
      ],
    },
    { title: t('nav.defaultSite'), url: "/default-site",  icon: GlobeIcon },
    { title: t('nav.notifications'), url: "/notifications", icon: BellIcon },
    { title: t('nav.settings'),     url: "/settings",      icon: SettingsIcon },
  ]
}

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1024) return `${bytesPerSec.toFixed(0)} B/s`
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`
  return `${(bytesPerSec / 1024 / 1024).toFixed(2)} MB/s`
}

function BandwidthMonitor() {
  const { t } = useI18n()
  const [sentRate, setSentRate] = useState<number | null>(null)
  const [recvRate, setRecvRate] = useState<number | null>(null)
  const prevRef = useRef<{ bytes_sent: number; bytes_received: number; ts: number } | null>(null)
  const pollingRef = useRef(false)

  useEffect(() => {
    let mounted = true
    let failCount = 0
    let id: ReturnType<typeof setInterval> | null = null

    const poll = async () => {
      // 防止并发轮询：上一次还没完成就跳过
      if (pollingRef.current) return
      pollingRef.current = true
      try {
        const data = await getRealtimeStats()
        if (!mounted) return
        failCount = 0
        const now = performance.now()
        const prev = prevRef.current
        if (prev) {
          const dtSec = (now - prev.ts) / 1000
          if (dtSec > 0) {
            const ds = data.bytes_sent - prev.bytes_sent
            const dr = data.bytes_received - prev.bytes_received
            // 差值为负说明后端计数器被重置，跳过本次
            if (ds >= 0) setSentRate(ds / dtSec)
            if (dr >= 0) setRecvRate(dr / dtSec)
          }
        }
        prevRef.current = { bytes_sent: data.bytes_sent, bytes_received: data.bytes_received, ts: now }
      } catch {
        if (!mounted) return
        failCount++
        // 任何失败都清空 prev，避免下次成功时计算跨周期的巨大差值
        prevRef.current = null
        if (failCount >= 3) {
          setSentRate(null)
          setRecvRate(null)
        }
      } finally {
        pollingRef.current = false
      }
    }

    const startPolling = () => {
      poll()
      if (id) clearInterval(id)
      id = setInterval(poll, 2000)
    }

    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        // 切回前台时清空 prev，避免计算离开期间的累积差值
        prevRef.current = null
        startPolling()
      }
    }

    startPolling()
    document.addEventListener('visibilitychange', onVisibilityChange)

    return () => {
      mounted = false
      if (id) clearInterval(id)
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [])

  return (
    <div className="px-4 py-2 border-t border-sidebar-border space-y-1">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <ArrowUpIcon className="size-3 text-emerald-500" />
        <span className="flex-1">{t('sidebar.send')}</span>
        <span className="font-mono tabular-nums">{sentRate !== null ? formatRate(sentRate) : '-'}</span>
      </div>
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <ArrowDownIcon className="size-3 text-blue-500" />
        <span className="flex-1">{t('sidebar.receive')}</span>
        <span className="font-mono tabular-nums">{recvRate !== null ? formatRate(recvRate) : '-'}</span>
      </div>
    </div>
  )
}

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const { t } = useI18n()
  const navItems = useNavItems(t)
  return (
    <Sidebar variant="inset" {...props}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton size="lg" asChild>
              <Link to="/">
                <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground dark:bg-orange-800 dark:text-white">
                  <ServerIcon className="size-4" />
                </div>
                <div className="grid flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-semibold">Mellona</span>
                  <span className="truncate text-xs text-muted-foreground">A Pingora Proxy Manager</span>
                </div>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={navItems} />
      </SidebarContent>
      <SidebarFooter>
        <BandwidthMonitor />
        <NavUser />
      </SidebarFooter>
    </Sidebar>
  )
}
