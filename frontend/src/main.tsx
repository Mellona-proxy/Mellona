import { StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { createRouter, RouterProvider } from '@tanstack/react-router'
import { routeTree } from './routeTree.gen'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ThemeProvider } from '@/components/theme-provider'
import { ContentWidthProvider } from '@/components/content-width'
import { Toaster } from '@/components/ui/sonner'
import '@/i18n'
import './index.css'

const router = createRouter({ routeTree })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider>
      <ContentWidthProvider>
        <TooltipProvider>
          <Suspense>
            <RouterProvider router={router} />
          </Suspense>
          <Toaster position="top-center" duration={3000} />
        </TooltipProvider>
      </ContentWidthProvider>
    </ThemeProvider>
  </StrictMode>
)
