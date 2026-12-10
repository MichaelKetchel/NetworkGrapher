import type {
  ConfigBackupDetail,
  ConfigBackupRunResult,
  ConfigBackupSummary,
  ConfigDiffReport,
  NetBoxAuditReport,
  NodePosition,
  SiteSummary,
  SnapshotSummary,
  TopologyDriftReport,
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
  listSnapshots(siteId: string): Promise<SnapshotSummary[]> {
    return request<SnapshotSummary[]>(`/api/sites/${encodeURIComponent(siteId)}/snapshots`)
  },
  getDrift(siteId: string, fromId?: number, toId?: number): Promise<TopologyDriftReport> {
    const params = new URLSearchParams()
    if (fromId !== undefined) params.set('from_id', String(fromId))
    if (toId !== undefined) params.set('to_id', String(toId))
    const qs = params.toString()
    return request<TopologyDriftReport>(
      `/api/sites/${encodeURIComponent(siteId)}/drift${qs ? `?${qs}` : ''}`
    )
  },
  runConfigBackups(siteId: string): Promise<ConfigBackupRunResult> {
    return request<ConfigBackupRunResult>(`/api/sites/${encodeURIComponent(siteId)}/backups/run`, {
      method: 'POST',
    })
  },
  listConfigBackups(siteId: string, deviceId?: string): Promise<ConfigBackupSummary[]> {
    const qs = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ''
    return request<ConfigBackupSummary[]>(
      `/api/sites/${encodeURIComponent(siteId)}/backups${qs}`
    )
  },
  getConfigBackup(siteId: string, backupId: number): Promise<ConfigBackupDetail> {
    return request<ConfigBackupDetail>(
      `/api/sites/${encodeURIComponent(siteId)}/backups/${backupId}`
    )
  },
  diffConfigBackups(siteId: string, fromId: number, toId: number): Promise<ConfigDiffReport> {
    return request<ConfigDiffReport>(
      `/api/sites/${encodeURIComponent(siteId)}/backups/diff?from_id=${fromId}&to_id=${toId}`
    )
  },
  diffBackupUnsaved(siteId: string, backupId: number): Promise<ConfigDiffReport> {
    return request<ConfigDiffReport>(
      `/api/sites/${encodeURIComponent(siteId)}/backups/${backupId}/unsaved-diff`
    )
  },
  diffDeviceUnsaved(siteId: string, deviceId: string, refresh = false): Promise<ConfigDiffReport> {
    const qs = refresh ? '?refresh=true' : ''
    return request<ConfigDiffReport>(
      `/api/sites/${encodeURIComponent(siteId)}/devices/${encodeURIComponent(deviceId)}/unsaved-diff${qs}`
    )
  },
}
