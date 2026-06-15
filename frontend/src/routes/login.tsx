import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { login } from '@/lib/api'
import { useI18n, availableLangs, langLabels } from '@/i18n'
import { useTheme } from '@/components/theme-provider'
import { Sun, Moon, Globe } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

export const Route = createFileRoute('/login')({
  component: Login,
})

function Login() {
  const navigate = useNavigate()
  const { t, lang, setLang } = useI18n()
// 改成
  const { setTheme, resolved } = useTheme()
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (localStorage.getItem('mellona_token')) {
      navigate({ to: '/' })
    }
  }, [navigate])

  async function handleLogin() {
    setLoading(true)
    setError('')
    try {
      const res = await login(password)
      if (res.token) {
        localStorage.setItem('mellona_token', res.token)
        // 整页刷新跳转，确保浏览器在同域请求中自动携带 Basic Auth 凭据
        window.location.href = '/'
      } else {
        setError(t('login.wrongPassword'))
      }
    } catch (err: any) {
      setError(err.message || t('login.failed'))
    }
    setLoading(false)
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-background relative">
      <div className="absolute top-5 right-6 flex items-center gap-1">
        <button
          onClick={() => setTheme(resolved === 'dark' ? 'light' : 'dark')}
          className="p-2 rounded-md text-muted-foreground hover:text-foreground hover:bg-accent transition-colors"
          title={resolved === 'dark' ? t('navUser.lightMode') : t('navUser.darkMode')}
        >
          {resolved === 'dark' ? <Sun className="size-4" /> : <Moon className="size-4" />}
        </button>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              className="p-2 rounded-md text-muted-foreground hover:text-foreground hover:bg-accent transition-colors"
              title={t('settings.language')}
            >
              <Globe className="size-4" />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {availableLangs.map(l => (
              <DropdownMenuItem
                key={l}
                onClick={() => setLang(l)}
                className={lang === l ? 'bg-accent' : ''}
              >
                {langLabels[l]}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      <div className="w-full max-w-sm space-y-8">
        <div className="text-center">
          <h1 className="text-2xl font-semibold tracking-wide">Mellona</h1>
        </div>
        <div className="space-y-3">
          <input
            type="password"
            placeholder={t('login.enterPassword')}
            value={password}
            onChange={e => setPassword(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleLogin()}
            className="w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring"
          />
          {error && <p className="text-sm text-destructive">{error}</p>}
          <button
            onClick={handleLogin}
            disabled={loading}
            className="w-full py-2 text-sm font-medium rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {loading ? t('login.loggingIn') : t('login.login')}
          </button>
        </div>
      </div>
    </div>
  )
}
