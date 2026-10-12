import { useEffect, useState, type ReactNode } from 'react'

export interface SettingsGroup {
  key: string
  label: string
  desc?: string
  children: ReactNode
}

/**
 * 设置中心布局：左侧锚点导航 + 右侧分区卡片流
 * 滚动时自动高亮当前分区，点击导航平滑滚动定位。
 */
export default function SettingsShell({ groups }: { groups: SettingsGroup[] }) {
  const [active, setActive] = useState(groups[0]?.key || '')

  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        // 取视野内最靠上的分区
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)
        if (visible[0]) setActive(visible[0].target.id.replace('settings-anchor-', ''))
      },
      { rootMargin: '-96px 0px -55% 0px' },
    )
    groups.forEach((g) => {
      const el = document.getElementById(`settings-anchor-${g.key}`)
      if (el) observer.observe(el)
    })
    return () => observer.disconnect()
  }, [groups])

  const scrollTo = (key: string) => {
    setActive(key)
    document
      .getElementById(`settings-anchor-${key}`)
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="flex items-start gap-6">
      <nav className="settings-nav">
        {groups.map((g) => (
          <button
            key={g.key}
            type="button"
            className={`settings-nav-item${active === g.key ? ' settings-nav-item--active' : ''}`}
            onClick={() => scrollTo(g.key)}
          >
            <i className="settings-nav-dot" />
            <span className="truncate">{g.label}</span>
          </button>
        ))}
      </nav>
      <div className="flex-1 min-w-0 space-y-5">
        {groups.map((g) => (
          <section key={g.key} id={`settings-anchor-${g.key}`} className="scroll-mt-24">
            {g.children}
          </section>
        ))}
      </div>
    </div>
  )
}
