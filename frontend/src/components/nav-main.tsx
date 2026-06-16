"use client"

import { type LucideIcon } from "lucide-react"
import { useState } from "react"
import { Link, useRouterState } from "@tanstack/react-router"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuAction,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { ChevronRight } from "lucide-react"
import { useI18n } from "@/i18n"

interface NavItem {
  title: string
  url: string
  icon: LucideIcon
  children?: NavItem[]
  defaultOpen?: boolean
}

function urlMatches(itemUrl: string, pathname: string, search: string): boolean {
  if (itemUrl.includes('?')) {
    return `${pathname}${search}` === itemUrl
  }
  return pathname === itemUrl
}

function urlMatchesPrefix(itemUrl: string, pathname: string): boolean {
  if (itemUrl === '/') return pathname === '/'
  return pathname === itemUrl || pathname.startsWith(itemUrl + '/')
}

export function NavMain({
  items,
}: {
  items: NavItem[]
}) {
  const router = useRouterState()
  const pathname = router.location.pathname
  const searchStr = router.location.search
    ? `?${new URLSearchParams(router.location.search as Record<string, string>).toString()}`
    : ''
  const { setOpenMobile, isMobile } = useSidebar()
  const { t } = useI18n()

  const closeMobile = () => { if (isMobile) setOpenMobile(false) }

  return (
    <SidebarGroup>
      <SidebarGroupLabel>{t('nav.manage')}</SidebarGroupLabel>
      <SidebarMenu>
        {items.map((item) =>
          item.children ? (
            <NavCollapsible key={item.title} item={item} pathname={pathname} search={searchStr} closeMobile={closeMobile} />
          ) : (
            <SidebarMenuItem key={item.title}>
              <SidebarMenuButton asChild tooltip={item.title} isActive={urlMatches(item.url, pathname, searchStr)}>
                <Link to={item.url} onClick={closeMobile}>
                  <item.icon />
                  <span>{item.title}</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )
        )}
      </SidebarMenu>
    </SidebarGroup>
  )
}

function NavCollapsible({ item, pathname, search, closeMobile }: { item: NavItem; pathname: string; search: string; closeMobile: () => void }) {
  const hasActiveChild = item.children?.some((c) => urlMatches(c.url, pathname, search)) ?? false
  const isParentActive = urlMatchesPrefix(item.url, pathname)
  const defaultOpen = item.defaultOpen || hasActiveChild || isParentActive
  const [open, setOpen] = useState(defaultOpen)

  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <SidebarMenuItem>
        <SidebarMenuButton asChild tooltip={item.title} isActive={hasActiveChild || isParentActive}>
            <Link to={item.url} onClick={() => { setOpen(prev => !prev); closeMobile() }}>
              <item.icon />
              <span>{item.title}</span>
            </Link>
          </SidebarMenuButton>
        {item.children && item.children.length > 0 && (
          <>
            <CollapsibleTrigger asChild>
              <SidebarMenuAction className="data-[state=open]:rotate-90">
                <ChevronRight />
                <span className="sr-only">Toggle</span>
              </SidebarMenuAction>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <SidebarMenuSub>
                {item.children.map((child) => (
                  <SidebarMenuSubItem key={child.title}>
                    <SidebarMenuSubButton asChild isActive={urlMatches(child.url, pathname, search)}>
                      <Link to={child.url} onClick={closeMobile}>
                        <child.icon />
                        <span>{child.title}</span>
                      </Link>
                    </SidebarMenuSubButton>
                  </SidebarMenuSubItem>
                ))}
              </SidebarMenuSub>
            </CollapsibleContent>
          </>
        )}
      </SidebarMenuItem>
    </Collapsible>
  )
}
