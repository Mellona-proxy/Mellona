import { createContext, useContext, useEffect, useState } from 'react'

type Theme = 'light' | 'dark' | 'system'

interface ThemeCtx {
  theme: Theme
  setTheme: (t: Theme) => void
  resolved: 'light' | 'dark'
}

const Ctx = createContext<ThemeCtx>({ theme: 'system', setTheme: () => {}, resolved: 'light' })

export function useTheme() {
  return useContext(Ctx)
}

function getSystemTheme(): 'light' | 'dark' {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem('mellona_theme')
    return (saved === 'light' || saved === 'dark' || saved === 'system') ? saved : 'system'
  })
  const [resolved, setResolved] = useState<'light' | 'dark'>(() => {
    if (theme === 'system') return getSystemTheme()
    return theme
  })

  useEffect(() => {
    const r = theme === 'system' ? getSystemTheme() : theme
    setResolved(r)
    document.documentElement.classList.toggle('dark', r === 'dark')
    localStorage.setItem('mellona_theme', theme)
  }, [theme])

  useEffect(() => {
    if (theme !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const handler = () => {
      const r = getSystemTheme()
      setResolved(r)
      document.documentElement.classList.toggle('dark', r === 'dark')
    }
    mq.addEventListener('change', handler)
    return () => mq.removeEventListener('change', handler)
  }, [theme])

  return (
    <Ctx.Provider value={{ theme, setTheme, resolved }}>
      {children}
    </Ctx.Provider>
  )
}
