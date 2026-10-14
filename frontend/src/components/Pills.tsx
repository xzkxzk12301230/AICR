import React from 'react'

/**
 * 状态徽章：彩色圆点 + 文字，用于替代普通 Tag，视觉更精致
 */
const STATUS_PRESETS: Record<string, { dot: string; bg: string; text: string }> = {
  pending:   { dot: '#94a3b8', bg: 'rgba(148,163,184,0.14)', text: '#64748b' },
  running:   { dot: '#2b5cff', bg: 'rgba(43,92,255,0.1)',   text: '#2b5cff' },
  processing:{ dot: '#2b5cff', bg: 'rgba(43,92,255,0.1)',   text: '#2b5cff' },
  completed: { dot: '#16a34a', bg: 'rgba(22,163,74,0.1)',    text: '#16a34a' },
  success:   { dot: '#16a34a', bg: 'rgba(22,163,74,0.1)',    text: '#16a34a' },
  warning:   { dot: '#d97706', bg: 'rgba(217,119,6,0.1)',    text: '#b45309' },
  failed:    { dot: '#dc2626', bg: 'rgba(220,38,38,0.09)',   text: '#dc2626' },
  error:     { dot: '#dc2626', bg: 'rgba(220,38,38,0.09)',   text: '#dc2626' },
  cancelled: { dot: '#94a3b8', bg: 'rgba(148,163,184,0.14)', text: '#64748b' },
  paused:    { dot: '#d97706', bg: 'rgba(217,119,6,0.1)',    text: '#b45309' },
  default:   { dot: '#94a3b8', bg: 'rgba(148,163,184,0.14)', text: '#64748b' },
}

export function StatusPill({ status, label, pulse }: { status: string; label: string; pulse?: boolean }) {
  const preset = STATUS_PRESETS[status] || STATUS_PRESETS.default
  const isRunning = status === 'running' || status === 'processing'
  return (
    <span className="status-pill" style={{ background: preset.bg, color: preset.text }}>
      <i
        className={`status-pill-dot${isRunning || pulse ? ' status-pill-dot--pulse' : ''}`}
        style={{ background: preset.dot }}
      />
      {label}
    </span>
  )
}

/**
 * 严重程度徽章：分级配色
 */
const SEVERITY_PRESETS: Record<string, { bg: string; text: string }> = {
  critical: { bg: 'rgba(225,29,72,0.1)',    text: '#e11d48' },
  high:    { bg: 'rgba(234,88,12,0.1)',    text: '#ea580c' },
  medium:  { bg: 'rgba(217,119,6,0.1)',    text: '#b45309' },
  low:     { bg: 'rgba(43,92,255,0.1)',     text: '#2b5cff' },
  info:    { bg: 'rgba(100,116,139,0.12)', text: '#64748b' },
}

export function SeverityPill({ severity, label }: { severity: string; label?: string }) {
  const preset = SEVERITY_PRESETS[severity] || SEVERITY_PRESETS.info
  return (
    <span className="severity-pill" style={{ background: preset.bg, color: preset.text }}>
      {label || severity}
    </span>
  )
}

/**
 * 页面统计条：列表页顶部的关键指标
 */
export function PageStats({ items }: { items: { label: string; value: React.ReactNode; tone?: 'blue' | 'cyan' | 'red' | 'amber' | 'green' | 'slate' }[] }) {
  return (
    <div className="page-stats">
      {items.map((item) => (
        <div key={item.label} className={`page-stat-item page-stat-item--${item.tone || 'slate'}`}>
          <span className="page-stat-value">{item.value}</span>
          <span className="page-stat-label">{item.label}</span>
        </div>
      ))}
    </div>
  )
}

/**
 * 表格工具栏：统一搜索/筛选区的容器
 */
export function TableToolbar({ left, right }: { left?: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="table-toolbar">
      <div className="table-toolbar-left">{left}</div>
      {right && <div className="table-toolbar-right">{right}</div>}
    </div>
  )
}
