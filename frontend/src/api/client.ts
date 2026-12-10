import type {
  NetBoxAuditReport,
  NodePosition,
  SiteSummary,
  TopologySnapshot,
} from '../types/topology'

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  })
  if (!resp.ok) {
    const detail = await resp.text()
    throw new Error(`API ${resp.status}: ${detail || resp.statusText}`)
  }
  return (await resp.json()) as T
}

export const api = {
  listSites(): Promise<SiteSummary[]> {
    return request<SiteSummary[]>('/api/sites')
  },
  getTopology(siteId: string): Promise<TopologySnapshot> {
    return request<TopologySnapshot>(`/api/sites/${encodeURIComponent(siteId)}/topology`)
  },
  discoverSite(siteId: string): Promise<TopologySnapshot> {
    return request<TopologySnapshot>(`/api/sites/${encodeURIComponent(siteId)}/discover`, {
      method: 'POST',
    })
  },
  saveLayout(siteId: string, positions: Record<string, NodePosition>): Promise<void> {
    return request<void>(`/api/sites/${encodeURIComponent(siteId)}/layout`, {
      method: 'PUT',
      body: JSON.stringify(positions),
    })
  },
  saveHiddenNodes(siteId: string, hiddenNodeIds: string[]): Promise<void> {
    return request<void>(`/api/sites/${encodeURIComponent(siteId)}/hidden-nodes`, {
      method: 'PUT',
      body: JSON.stringify(hiddenNodeIds),
    })
  },
  auditNetbox(siteId: string): Promise<NetBoxAuditReport> {
    return request<NetBoxAuditReport>(`/api/sites/${encodeURIComponent(siteId)}/netbox/audit`)
  },
}
