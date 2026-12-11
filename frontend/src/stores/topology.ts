import { computed, ref, watch } from 'vue'
import { defineStore } from 'pinia'
import { api } from '../api/client'
import {
  loadUserViewPreferences,
  saveUserViewPreferences,
  type EdgeRoutingMode,
  type LayoutDirection,
} from '../services/userPreferences'
import type {
  ConfigBackupDetail,
  ConfigBackupSummary,
  ConfigDiffReport,
  DeviceFactSheet,
  NetBoxAuditReport,
  NodePosition,
  SiteSummary,
  SnapshotSummary,
  TopologyDriftReport,
  TopologyLink,
  TopologySnapshot,
} from '../types/topology'

export type { EdgeRoutingMode, LayoutDirection }
export type ToolPanel = 'overview' | 'history' | 'netbox' | null

export function isUnsavedConfigWarning(warning: string): boolean {
  return /unsaved\s+(?:running\s+)?config/i.test(warning)
}

export function extractBackupIdFromWarning(warning: string): number | null {
  const m = warning.match(/\(backup\s+#(\d+)\)/i)
  return m ? Number(m[1]) : null
}

const ACTIVE_SITE_STORAGE_KEY = 'networkgrapher:activeSiteId'

function readSavedSiteId(): string | null {
  try {
    const fromUrl = new URLSearchParams(window.location.search).get('site')
    if (fromUrl) return fromUrl
    return window.localStorage.getItem(ACTIVE_SITE_STORAGE_KEY)
  } catch {
    return null
  }
}

function writeSavedSiteId(siteId: string): void {
  try {
    window.localStorage.setItem(ACTIVE_SITE_STORAGE_KEY, siteId)
  } catch {
    // Ignore storage errors (e.g., private browsing restrictions)
  }
}

export const useTopologyStore = defineStore('topology', () => {
  const sites = ref<SiteSummary[]>([])
  const activeSiteId = ref<string>('')
  const snapshot = ref<TopologySnapshot | null>(null)
  const loading = ref(false)
  const discovering = ref(false)
  const error = ref<string | null>(null)

  // Overlay filters (mutually exclusive)
  const selectedVlanId = ref<number | null>(null)
  const selectedSubnetCidr = ref<string | null>(null)

  // Canvas clutter, edge layer & edge routing toggles (persisted per browser/user profile)
  const initialPrefs = loadUserViewPreferences()
  const hideUnnamedEndpoints = ref<boolean>(initialPrefs.hideUnnamedEndpoints)
  const showInferredLinks = ref<boolean>(initialPrefs.showInferredLinks)
  const showHypervisors = ref<boolean>(initialPrefs.showHypervisors)
  const showGuests = ref<boolean>(initialPrefs.showGuests)
  const showClients = ref<boolean>(initialPrefs.showClients)
  const edgeRoutingMode = ref<EdgeRoutingMode>(initialPrefs.edgeRoutingMode)
  const layoutDirection = ref<LayoutDirection>(initialPrefs.layoutDirection)
  const hiddenNodeIds = ref<string[]>([])

  // Left workspace drawer state & contextual right inspector selection
  const activeToolPanel = ref<ToolPanel>(initialPrefs.leftDrawerOpen ? 'overview' : null)
  const selectedDeviceId = ref<string | null>(null)
  const selectedLinkId = ref<string | null>(null)
  const netboxAudit = ref<NetBoxAuditReport | null>(null)
  const netboxLoading = ref(false)
  const showNetboxAudit = computed(() => activeToolPanel.value === 'netbox')

  const showHistoryPanel = computed(() => activeToolPanel.value === 'history')
  const snapshots = ref<SnapshotSummary[]>([])
  const driftReport = ref<TopologyDriftReport | null>(null)
  const driftLoading = ref(false)
  const configBackups = ref<ConfigBackupSummary[]>([])
  const backupsLoading = ref(false)
  const backingUp = ref(false)
  const unsavedDiffLoadingDeviceId = ref<string | null>(null)
  const activeConfigViewer = ref<ConfigBackupDetail | null>(null)
  const activeConfigDiff = ref<ConfigDiffReport | null>(null)

  watch(
    [
      hideUnnamedEndpoints,
      showInferredLinks,
      showHypervisors,
      showGuests,
      showClients,
      edgeRoutingMode,
      layoutDirection,
      activeToolPanel,
    ],
    () => {
      saveUserViewPreferences({
        hideUnnamedEndpoints: hideUnnamedEndpoints.value,
        showInferredLinks: showInferredLinks.value,
        showHypervisors: showHypervisors.value,
        showGuests: showGuests.value,
        showClients: showClients.value,
        edgeRoutingMode: edgeRoutingMode.value,
        layoutDirection: layoutDirection.value,
        leftDrawerOpen: activeToolPanel.value !== null,
      })
    }
  )

  function setLayoutDirection(dir: LayoutDirection) {
    layoutDirection.value = dir
  }

  const MAC_ONLY_RE = /^([0-9a-f]{2}[:.-]){5}[0-9a-f]{2}$|^([0-9a-f]{4}\.){2}[0-9a-f]{4}$/i

  const isUnnamedEndpoint = (d: DeviceFactSheet) =>
    d.status === 'discovered_neighbor' && MAC_ONLY_RE.test(d.hostname.trim())

  const isGuestDevice = (d: DeviceFactSheet) => d.role === 'vm' || d.role === 'container'
  const isClientDevice = (d: DeviceFactSheet) => d.role === 'client'

  const unnamedEndpointCount = computed(() =>
    (snapshot.value?.devices ?? []).filter(isUnnamedEndpoint).length
  )

  const hypervisorCount = computed(() =>
    (snapshot.value?.devices ?? []).filter((d) => d.role === 'hypervisor').length
  )

  const guestCount = computed(() =>
    (snapshot.value?.devices ?? []).filter(isGuestDevice).length
  )

  const clientCount = computed(() =>
    (snapshot.value?.devices ?? []).filter(isClientDevice).length
  )

  const hostedGuestsByDevice = computed<Record<string, DeviceFactSheet[]>>(() => {
    const map: Record<string, DeviceFactSheet[]> = {}
    for (const d of snapshot.value?.devices ?? []) {
      if (!d.parent_device_id || isClientDevice(d)) continue
      if (!map[d.parent_device_id]) map[d.parent_device_id] = []
      map[d.parent_device_id].push(d)
    }
    return map
  })

  const attachedClientsByDevice = computed<Record<string, DeviceFactSheet[]>>(() => {
    const map: Record<string, DeviceFactSheet[]> = {}
    for (const d of snapshot.value?.devices ?? []) {
      if (!d.parent_device_id || !isClientDevice(d)) continue
      if (!map[d.parent_device_id]) map[d.parent_device_id] = []
      map[d.parent_device_id].push(d)
    }
    for (const list of Object.values(map)) {
      list.sort((a, b) => {
        const portA = a.interfaces[0]?.parent_bridge ?? ''
        const portB = b.interfaces[0]?.parent_bridge ?? ''
        const pCmp = portA.localeCompare(portB, undefined, { numeric: true, sensitivity: 'base' })
        if (pCmp !== 0) return pCmp
        return a.hostname.localeCompare(b.hostname)
      })
    }
    return map
  })

  const inferredLinkCount = computed(() =>
    (snapshot.value?.links ?? []).filter((l) => l.link_type === 'inferred_mac').length
  )

  const hiddenNodeSet = computed(() => new Set(hiddenNodeIds.value))

  const hiddenDevices = computed<DeviceFactSheet[]>(() => {
    const devs = snapshot.value?.devices ?? []
    return devs.filter((d) => hiddenNodeSet.value.has(d.id))
  })

  const visibleDevices = computed<DeviceFactSheet[]>(() => {
    const devs = snapshot.value?.devices ?? []
    return devs.filter((d) => {
      if (hiddenNodeSet.value.has(d.id)) return false
      if (hideUnnamedEndpoints.value && isUnnamedEndpoint(d)) return false
      if (!showHypervisors.value && (d.role === 'hypervisor' || isGuestDevice(d))) return false
      if (!showGuests.value && isGuestDevice(d)) return false
      if (isClientDevice(d)) {
        if (!showClients.value) return false
        if (d.parent_device_id && hiddenNodeSet.value.has(d.parent_device_id)) return false
      }
      return true
    })
  })

  const visibleLinks = computed<TopologyLink[]>(() => {
    const allowedIds = new Set(visibleDevices.value.map((d) => d.id))
    return (snapshot.value?.links ?? []).filter((l) => {
      if (!allowedIds.has(l.source_id) || !allowedIds.has(l.target_id)) return false
      if (!showInferredLinks.value && l.link_type === 'inferred_mac') return false
      return true
    })
  })

  const activeSite = computed(
    () => sites.value.find((s) => s.id === activeSiteId.value) ?? null
  )

  const selectedDevice = computed<DeviceFactSheet | null>(() => {
    if (!snapshot.value || !selectedDeviceId.value) return null
    return snapshot.value.devices.find((d) => d.id === selectedDeviceId.value) ?? null
  })

  const selectedLink = computed<TopologyLink | null>(() => {
    if (!snapshot.value || !selectedLinkId.value) return null
    return snapshot.value.links.find((l) => l.id === selectedLinkId.value) ?? null
  })

  const highlightedDeviceIds = computed<Set<string> | null>(() => {
    if (!snapshot.value) return null
    if (selectedVlanId.value !== null) {
      const vlan = snapshot.value.vlans.find((v) => v.vlan_id === selectedVlanId.value)
      return new Set(vlan?.device_ids ?? [])
    }
    if (selectedSubnetCidr.value !== null) {
      const sub = snapshot.value.subnets.find((s) => s.cidr === selectedSubnetCidr.value)
      const ids = new Set(sub?.device_ids ?? [])
      if (sub?.vlan_id !== null && sub?.vlan_id !== undefined) {
        const vlan = snapshot.value.vlans.find((v) => v.vlan_id === sub.vlan_id)
        vlan?.device_ids.forEach((id) => ids.add(id))
      }
      return ids
    }
    return null
  })

  const highlightedLinkIds = computed<Set<string> | null>(() => {
    if (!snapshot.value) return null
    if (selectedVlanId.value !== null) {
      const vlan = snapshot.value.vlans.find((v) => v.vlan_id === selectedVlanId.value)
      return new Set(vlan?.link_ids ?? [])
    }
    if (selectedSubnetCidr.value !== null) {
      const sub = snapshot.value.subnets.find((s) => s.cidr === selectedSubnetCidr.value)
      if (sub?.vlan_id !== null && sub?.vlan_id !== undefined) {
        const vlan = snapshot.value.vlans.find((v) => v.vlan_id === sub.vlan_id)
        return new Set(vlan?.link_ids ?? [])
      }
      return new Set()
    }
    return null
  })

  async function loadSites() {
    loading.value = true
    error.value = null
    try {
      sites.value = await api.listSites()
      if (sites.value.length > 0 && !activeSiteId.value) {
        const savedId = readSavedSiteId()
        const preferred =
          (savedId ? sites.value.find((s) => s.id === savedId) : undefined) ?? sites.value[0]
        await selectSite(preferred.id)
      }
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      loading.value = false
    }
  }

  async function selectSite(siteId: string) {
    activeSiteId.value = siteId
    writeSavedSiteId(siteId)
    selectedDeviceId.value = null
    selectedLinkId.value = null
    selectedVlanId.value = null
    selectedSubnetCidr.value = null
    netboxAudit.value = null
    activeToolPanel.value = activeToolPanel.value !== null ? 'overview' : null
    snapshots.value = []
    driftReport.value = null
    configBackups.value = []
    activeConfigViewer.value = null
    activeConfigDiff.value = null
    loading.value = true
    error.value = null
    try {
      const snap = await api.getTopology(siteId)
      snapshot.value = snap
      hiddenNodeIds.value = [...(snap.hidden_node_ids ?? [])]
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      loading.value = false
    }
  }

  async function runDiscovery() {
    if (!activeSiteId.value) return
    discovering.value = true
    error.value = null
    try {
      const snap = await api.discoverSite(activeSiteId.value)
      snapshot.value = snap
      hiddenNodeIds.value = [...(snap.hidden_node_ids ?? [])]
      sites.value = await api.listSites()
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      discovering.value = false
    }
  }

  async function persistHiddenNodes(ids: string[]) {
    hiddenNodeIds.value = Array.from(new Set(ids))
    if (snapshot.value) {
      snapshot.value.hidden_node_ids = [...hiddenNodeIds.value]
    }
    if (!activeSiteId.value) return
    try {
      await api.saveHiddenNodes(activeSiteId.value, hiddenNodeIds.value)
    } catch {
      // Non-fatal UI preference save
    }
  }

  async function hideNode(id: string) {
    if (selectedDeviceId.value === id) {
      selectedDeviceId.value = null
    }
    await persistHiddenNodes([...hiddenNodeIds.value, id])
  }

  async function unhideNode(id: string) {
    await persistHiddenNodes(hiddenNodeIds.value.filter((x) => x !== id))
  }

  async function unhideAllNodes() {
    await persistHiddenNodes([])
  }

  async function persistPositions(positions: Record<string, NodePosition>) {
    if (!activeSiteId.value) return
    if (snapshot.value) {
      snapshot.value.positions = { ...snapshot.value.positions, ...positions }
    }
    try {
      await api.saveLayout(activeSiteId.value, snapshot.value?.positions ?? positions)
    } catch {
      // Non-fatal UI preference save
    }
  }

  function toggleVlanFilter(vlanId: number) {
    selectedSubnetCidr.value = null
    selectedVlanId.value = selectedVlanId.value === vlanId ? null : vlanId
  }

  function toggleSubnetFilter(cidr: string) {
    selectedVlanId.value = null
    selectedSubnetCidr.value = selectedSubnetCidr.value === cidr ? null : cidr
  }

  function clearFilters() {
    selectedVlanId.value = null
    selectedSubnetCidr.value = null
  }

  async function runNetboxAudit(forceRefresh = true) {
    if (!activeSiteId.value) return
    activeToolPanel.value = 'netbox'
    if (!forceRefresh && netboxAudit.value?.site_id === activeSiteId.value) {
      return
    }
    netboxLoading.value = true
    error.value = null
    try {
      netboxAudit.value = await api.auditNetbox(activeSiteId.value)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      netboxLoading.value = false
    }
  }

  function closeNetboxAudit() {
    closeToolPanel()
  }

  async function openHistoryPanel(forceRefresh = false) {
    if (!activeSiteId.value) return
    activeToolPanel.value = 'history'
    if (!forceRefresh && snapshots.value.length > 0 && driftReport.value?.site_id === activeSiteId.value) {
      return
    }
    await Promise.all([loadHistoryAndDrift(), loadConfigBackups()])
  }

  function closeHistoryPanel() {
    closeToolPanel()
  }

  function openToolPanel(panel: Exclude<ToolPanel, null>) {
    if (panel === 'overview') {
      activeToolPanel.value = 'overview'
    } else if (panel === 'history') {
      void openHistoryPanel(false)
    } else if (panel === 'netbox') {
      void runNetboxAudit(false)
    }
  }

  function toggleToolPanel(panel: Exclude<ToolPanel, null>) {
    if (activeToolPanel.value === panel) {
      closeToolPanel()
    } else {
      openToolPanel(panel)
    }
  }

  function closeToolPanel() {
    activeToolPanel.value = null
  }

  async function loadHistoryAndDrift(fromId?: number, toId?: number) {
    if (!activeSiteId.value) return
    driftLoading.value = true
    error.value = null
    try {
      const [snaps, drift] = await Promise.all([
        api.listSnapshots(activeSiteId.value),
        api.getDrift(activeSiteId.value, fromId, toId),
      ])
      snapshots.value = snaps
      driftReport.value = drift
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      driftLoading.value = false
    }
  }

  async function loadConfigBackups() {
    if (!activeSiteId.value) return
    backupsLoading.value = true
    try {
      configBackups.value = await api.listConfigBackups(activeSiteId.value)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      backupsLoading.value = false
    }
  }

  async function runConfigBackups() {
    if (!activeSiteId.value) return
    backingUp.value = true
    error.value = null
    try {
      await api.runConfigBackups(activeSiteId.value)
      await loadConfigBackups()
      // Refresh snapshot so active/resolved unsaved-config warnings update on the canvas
      snapshot.value = await api.getTopology(activeSiteId.value)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      backingUp.value = false
    }
  }

  async function openBackupDetail(backupId: number) {
    if (!activeSiteId.value) return
    error.value = null
    try {
      activeConfigDiff.value = null
      activeConfigViewer.value = await api.getConfigBackup(activeSiteId.value, backupId)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    }
  }

  async function openBackupDiff(fromId: number, toId: number) {
    if (!activeSiteId.value) return
    error.value = null
    try {
      activeConfigViewer.value = null
      activeConfigDiff.value = await api.diffConfigBackups(activeSiteId.value, fromId, toId)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    }
  }

  async function openUnsavedDiff(backupId: number) {
    if (!activeSiteId.value) return
    error.value = null
    try {
      activeConfigViewer.value = null
      activeConfigDiff.value = await api.diffBackupUnsaved(activeSiteId.value, backupId)
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    }
  }

  async function openDeviceUnsavedDiff(
    deviceId: string,
    options?: { backupId?: number | null; refresh?: boolean }
  ) {
    if (!activeSiteId.value) return
    unsavedDiffLoadingDeviceId.value = deviceId
    error.value = null
    try {
      activeConfigViewer.value = null
      const diff =
        options?.backupId && !options?.refresh
          ? await api.diffBackupUnsaved(activeSiteId.value, options.backupId)
          : await api.diffDeviceUnsaved(activeSiteId.value, deviceId, Boolean(options?.refresh))
      activeConfigDiff.value = diff
      // If a live capture ran (no explicit backupId or refresh), refresh snapshot/backups so warnings stay in sync
      if (!options?.backupId || options?.refresh) {
        snapshot.value = await api.getTopology(activeSiteId.value)
        if (configBackups.value.length > 0) {
          await loadConfigBackups()
        }
      }
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      unsavedDiffLoadingDeviceId.value = null
    }
  }

  function closeConfigModal() {
    activeConfigViewer.value = null
    activeConfigDiff.value = null
  }

  function selectDevice(id: string | null) {
    selectedLinkId.value = null
    selectedDeviceId.value = id
  }

  function selectLink(id: string | null) {
    selectedDeviceId.value = null
    selectedLinkId.value = id
  }

  function clearSelection() {
    selectedDeviceId.value = null
    selectedLinkId.value = null
  }

  return {
    sites,
    activeSiteId,
    activeSite,
    snapshot,
    loading,
    discovering,
    error,
    selectedVlanId,
    selectedSubnetCidr,
    hideUnnamedEndpoints,
    showInferredLinks,
    showHypervisors,
    showGuests,
    showClients,
    edgeRoutingMode,
    layoutDirection,
    setLayoutDirection,
    hiddenNodeIds,
    hiddenDevices,
    unnamedEndpointCount,
    hypervisorCount,
    guestCount,
    clientCount,
    hostedGuestsByDevice,
    attachedClientsByDevice,
    inferredLinkCount,
    visibleDevices,
    visibleLinks,
    selectedDeviceId,
    selectedLinkId,
    selectedDevice,
    selectedLink,
    activeToolPanel,
    openToolPanel,
    toggleToolPanel,
    closeToolPanel,
    netboxAudit,
    netboxLoading,
    showNetboxAudit,
    runNetboxAudit,
    closeNetboxAudit,
    showHistoryPanel,
    snapshots,
    driftReport,
    driftLoading,
    configBackups,
    backupsLoading,
    backingUp,
    unsavedDiffLoadingDeviceId,
    activeConfigViewer,
    activeConfigDiff,
    openHistoryPanel,
    closeHistoryPanel,
    loadHistoryAndDrift,
    loadConfigBackups,
    runConfigBackups,
    openBackupDetail,
    openBackupDiff,
    openUnsavedDiff,
    openDeviceUnsavedDiff,
    closeConfigModal,
    highlightedDeviceIds,
    highlightedLinkIds,
    loadSites,
    selectSite,
    runDiscovery,
    persistPositions,
    hideNode,
    unhideNode,
    unhideAllNodes,
    toggleVlanFilter,
    toggleSubnetFilter,
    clearFilters,
    selectDevice,
    selectLink,
    clearSelection,
  }
})

if (import.meta.hot) {
  import.meta.hot.accept(() => {
    import.meta.hot?.invalidate()
  })
}
