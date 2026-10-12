import React from 'react'

/**
 * 商业级统一页头组件
 * 用于所有内容页，提供标题、描述、图标与操作区的统一视觉。
 */
interface PageHeaderProps {
  icon?: React.ReactNode
  title: string
  description?: string
  extra?: React.ReactNode
}

export default function PageHeader({ icon, title, description, extra }: PageHeaderProps) {
  return (
    <div className="page-header">
      <div className="flex items-center gap-4 min-w-0">
        {icon && <div className="page-header-icon">{icon}</div>}
        <div className="min-w-0">
          <h1 className="page-header-title">{title}</h1>
          {description && <p className="page-header-desc">{description}</p>}
        </div>
      </div>
      {extra && <div className="page-header-extra">{extra}</div>}
    </div>
  )
}
