import { createFileRoute, Outlet } from '@tanstack/react-router'

export const Route = createFileRoute('/access-lists')({
  component: AccessListsLayout,
})

function AccessListsLayout() {
  return <Outlet />
}
