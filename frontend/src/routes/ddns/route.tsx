import { createFileRoute, Outlet } from '@tanstack/react-router'

export const Route = createFileRoute('/ddns')({
  component: DdnsLayout,
})

function DdnsLayout() {
  return <Outlet />
}
