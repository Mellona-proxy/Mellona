import { createFileRoute, Outlet } from '@tanstack/react-router'

export const Route = createFileRoute('/audit')({
  component: AuditLayout,
})

function AuditLayout() {
  return <Outlet />
}
