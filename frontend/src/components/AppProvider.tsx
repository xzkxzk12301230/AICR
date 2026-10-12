import React from 'react'
import { ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import enUS from 'antd/locale/en_US'
import { useLanguageStore } from '@/store/language'

export default function AppProvider({ children }: { children: React.ReactNode }) {
  const language = useLanguageStore((s) => s.language)

  const theme = {
    token: {
      colorPrimary: '#2b5cff',
      colorInfo: '#2b5cff',
      colorSuccess: '#16a34a',
      colorWarning: '#d97706',
      colorError: '#dc2626',
      colorLink: '#2b5cff',
      colorTextBase: '#0f172a',
      colorBgLayout: '#f4f6fa',
      borderRadius: 10,
      borderRadiusLG: 14,
      controlHeight: 36,
      fontSize: 14,
      fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', sans-serif",
      boxShadow: '0 1px 2px rgba(16, 24, 40, 0.04)',
      boxShadowSecondary: '0 8px 24px rgba(16, 24, 40, 0.12)',
    },
    components: {
      Layout: {
        headerBg: 'rgba(255, 255, 255, 0.88)',
        headerHeight: 64,
        headerPadding: '0 24px',
        siderBg: 'transparent',
        bodyBg: '#f4f6fa',
      },
      Menu: {
        darkItemBg: 'transparent',
        darkSubMenuItemBg: 'transparent',
        darkItemSelectedBg: 'linear-gradient(90deg, #2b5cff, #3f7bff)',
        darkItemHoverBg: 'rgba(255, 255, 255, 0.06)',
        darkItemSelectedColor: '#ffffff',
        darkItemColor: 'rgba(255, 255, 255, 0.62)',
        darkItemDisabledColor: 'rgba(255, 255, 255, 0.25)',
        itemMarginInline: 10,
        itemBorderRadius: 8,
        iconSize: 15,
        itemHeight: 40,
      },
      Card: {
        borderRadiusLG: 14,
        paddingLG: 22,
      },
      Table: {
        headerBg: '#f8fafc',
        headerColor: '#64748b',
        headerSplitColor: 'transparent',
        rowHoverBg: '#f8faff',
        cellPaddingBlock: 14,
      },
      Button: {
        fontWeight: 500,
        primaryShadow: '0 2px 6px rgba(43, 92, 255, 0.35)',
      },
      Input: {
        activeShadow: '0 0 0 3px rgba(43, 92, 255, 0.1)',
      },
      Tabs: {
        titleFontSize: 15,
      },
      Tag: {
        borderRadiusSM: 6,
      },
      Modal: {
        titleFontSize: 16,
      },
      Descriptions: {
        titleMarginBottom: 18,
      },
    },
  }

  return (
    <ConfigProvider locale={language === 'en-US' ? enUS : zhCN} theme={theme}>
      {children}
    </ConfigProvider>
  )
}
