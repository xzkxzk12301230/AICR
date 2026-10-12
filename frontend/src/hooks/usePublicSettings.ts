import { useEffect, useState } from 'react'
import { systemAPI } from '@/lib/api'
import { useLanguageStore } from '@/store/language'

export function usePublicSettings() {
  const { language, setLanguage } = useLanguageStore()
  const [settings, setSettings] = useState({
    appName: 'AICR',
    appDescription: '',
    defaultLanguage: '',
    registrationEnabled: true,
    oauthEnabled: false,
    oauthGoogleEnabled: false,
    oauthMicrosoftEnabled: false,
  })

  useEffect(() => {
    let cancelled = false
    systemAPI.getPublicSettings()
      .then((res: any) => {
        if (cancelled) return
        const data = res?.settings || res || {}
        const appName = data.app_name || 'AICR'
        setSettings({
          appName,
          appDescription: data.app_description || '',
          defaultLanguage: data.default_language || '',
          registrationEnabled: data.registration_enabled !== false,
          oauthEnabled: !!data.oauth_enabled,
          oauthGoogleEnabled: !!data.oauth_google_enabled,
          oauthMicrosoftEnabled: !!data.oauth_microsoft_enabled,
        })
        document.title = appName
        if (!localStorage.getItem('aicr-language') && data.default_language && data.default_language !== language) {
          setLanguage(data.default_language)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [language, setLanguage])

  return settings
}
