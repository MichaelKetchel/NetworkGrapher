<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Clock, Database, Eye, EyeOff, LayoutGrid, Lock, Network, RefreshCw, X } from 'lucide-vue-next'
import ConfigModal from './components/ConfigModal.vue'
import InspectorPanel from './components/InspectorPanel.vue'
import TopologyCanvas from './components/TopologyCanvas.vue'
import { useTopologyStore } from './stores/topology'

const store = useTopologyStore()
const canvasRef = ref<InstanceType<typeof TopologyCanvas> | null>(null)
const showHiddenMenu = ref(false)

onMounted(() => {
  void store.loadSites()
})

function onSiteChange(event: Event) {
  const value = (event.target as HTMLSelectElement).value
  showHiddenMenu.value = false
  if (value) {
    void store.selectSite(value)
  }
}

function onToggleGuests(event: Event) {
  const checked = (event.target as HTMLInputElement).checked
  store.showGuests = checked
  if (checked && !store.showHypervisors) {
    store.showHypervisors = true
  }
}

function handleAutoLayout() {
  void canvasRef.value?.runAutoLayout()
}

function toggleLayoutDirection() {
  const next = store.layoutDirection === 'LR' ? 'TB' : 'LR'
  store.setLayoutDirection(next)
}
</script>

<template>
  <div class="app-shell">
    <header class="topbar">
      <div class="brand">
        <Network :size="20" class="brand-icon" />
        <span class="brand-name">NetworkGrapher</span>
        <span class="ro-badge" title="Write operations are disabled in Phase 1">
          <Lock :size="11" /> READ-ONLY
        </span>
      </div>

      <div class="toolbar-center">
        <label class="site-picker">
          <span>Site / Project</span>
          <select :value="store.activeSiteId" :disabled="store.loading" @change="onSiteChange">
            <option v-for="site in store.sites" :key="site.id" :value="site.id">
              {{ site.name }} ({{ site.device_count }})
            </option>
          </select>
        </label>

        <div v-if="store.selectedVlanId !== null || store.selectedSubnetCidr !== null" class="active-filter">
          <span v-if="store.selectedVlanId !== null">Tracing VLAN {{ store.selectedVlanId }}</span>
          <span v-else>Tracing Subnet {{ store.selectedSubnetCidr }}</span>
          <button class="clear-btn" @click="store.clearFilters()">
            <X :size="12" />
          </button>
        </div>
      </div>

      <div class="toolbar-actions">
        <div v-if="store.hiddenDevices.length > 0" class="hidden-menu-wrap">
          <button class="btn btn-warn" @click="showHiddenMenu = !showHiddenMenu">
            <EyeOff :size="13" /> Hidden ({{ store.hiddenDevices.length }})
          </button>
          <div v-if="showHiddenMenu" class="hidden-popover">
            <div class="popover-head">
              <span>Hidden Nodes</span>
              <button class="link-btn" @click="store.unhideAllNodes(); showHiddenMenu = false">
                Show All
              </button>
            </div>
            <div v-for="dev in store.hiddenDevices" :key="dev.id" class="hidden-row">
              <span class="hidden-name">{{ dev.hostname }}</span>
              <button class="restore-btn" @click="store.unhideNode(dev.id)">
                <Eye :size="12" /> Show
              </button>
            </div>
          </div>
        </div>

        <label
          v-if="store.hypervisorCount > 0"
          class="toggle-pill"
          title="Show or hide virtualization hypervisors (e.g., Proxmox VE hosts)"
        >
          <input v-model="store.showHypervisors" type="checkbox" />
          <span>Hypervisors ({{ store.hypervisorCount }})</span>
        </label>
        <label
          v-if="store.guestCount > 0"
          class="toggle-pill"
          title="Show or hide VMs and LXC containers on the topology canvas"
        >
          <input :checked="store.showGuests" type="checkbox" @change="onToggleGuests" />
          <span>VMs &amp; LXCs ({{ store.guestCount }})</span>
        </label>
        <label
          v-if="store.clientCount > 0"
          class="toggle-pill"
          title="Show or hide discovered end-user and IoT clients on switch access ports"
        >
          <input v-model="store.showClients" type="checkbox" />
          <span>Clients ({{ store.clientCount }})</span>
        </label>
        <label
          v-if="store.unnamedEndpointCount > 0"
          class="toggle-pill"
          title="Hide unnamed MAC-only LLDP endpoints (e.g., server NICs)"
        >
          <input v-model="store.hideUnnamedEndpoints" type="checkbox" />
          <span>Hide MAC Endpoints ({{ store.unnamedEndpointCount }})</span>
        </label>
        <label
          v-if="store.inferredLinkCount > 0"
          class="toggle-pill"
          title="Show or hide links inferred from switch MAC tables"
        >
          <input v-model="store.showInferredLinks" type="checkbox" />
          <span>MAC Links ({{ store.inferredLinkCount }})</span>
        </label>
        <button
          class="btn btn-secondary"
          title="Switch between Top-Down and Left-to-Right hierarchical layout"
          @click="toggleLayoutDirection"
        >
          {{ store.layoutDirection === 'LR' ? 'Layout: Left-Right' : 'Layout: Top-Down' }}
        </button>
        <button
          class="btn btn-secondary"
          title="Switch between curved Bezier cables and staggered orthogonal lines"
          @click="store.edgeRoutingMode = store.edgeRoutingMode === 'curved' ? 'orthogonal' : 'curved'"
        >
          {{ store.edgeRoutingMode === 'curved' ? 'Lines: Curved' : 'Lines: Orthogonal' }}
        </button>
        <button class="btn btn-secondary" :disabled="!store.snapshot?.devices.length" @click="handleAutoLayout">
          <LayoutGrid :size="14" /> Auto-Layout
        </button>
        <button
          class="btn"
          :class="store.showHistoryPanel ? 'btn-active' : 'btn-secondary'"
          :disabled="!store.activeSiteId"
          title="View topology drift history and read-only config backups"
          @click="store.showHistoryPanel && !store.selectedDevice && !store.selectedLink ? store.closeHistoryPanel() : store.openHistoryPanel(false)"
        >
          <Clock :size="14" /> History
        </button>
        <button
          v-if="store.activeSite?.has_netbox"
          class="btn"
          :class="store.showNetboxAudit ? 'btn-active' : 'btn-secondary'"
          :disabled="store.netboxLoading || !store.snapshot?.devices.length"
          title="Compare live discovered topology against NetBox (read-only)"
          @click="store.showNetboxAudit && !store.selectedDevice && !store.selectedLink ? store.closeNetboxAudit() : store.runNetboxAudit(false)"
        >
          <Database :size="14" />
          {{ store.netboxLoading ? 'Auditing…' : 'NetBox Audit' }}
        </button>
        <button class="btn btn-primary" :disabled="store.discovering || !store.activeSiteId" @click="store.runDiscovery()">
          <RefreshCw :size="14" :class="{ spin: store.discovering }" />
          {{ store.discovering ? 'Discovering…' : 'Discover (Read-Only)' }}
        </button>
      </div>
    </header>

    <div v-if="store.error" class="error-banner">
      {{ store.error }}
    </div>

    <main class="workspace">
      <TopologyCanvas ref="canvasRef" />
      <InspectorPanel />
    </main>

    <ConfigModal />
  </div>
</template>

<style scoped>
.app-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  width: 100vw;
  overflow: hidden;
  background: #0b1120;
  color: #e2e8f0;
}

.topbar {
  min-height: 56px;
  flex-shrink: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
  padding: 8px 16px;
  background: #0f172a;
  border-bottom: 1px solid #1e293b;
}

.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}

.brand-icon {
  color: #38bdf8;
}

.brand-name {
  font-weight: 700;
  font-size: 15px;
  color: #f8fafc;
}

.ro-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.05em;
  padding: 3px 8px;
  border-radius: 999px;
  background: rgba(16, 185, 129, 0.14);
  border: 1px solid rgba(16, 185, 129, 0.4);
  color: #6ee7b7;
}

.toolbar-center {
  display: flex;
  align-items: center;
  gap: 12px;
}

.site-picker {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  color: #94a3b8;
  white-space: nowrap;
}

.site-picker select {
  background: #111827;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 7px;
  padding: 6px 10px;
  font-size: 13px;
  cursor: pointer;
  white-space: nowrap;
}

.active-filter {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(56, 189, 248, 0.15);
  border: 1px solid rgba(56, 189, 248, 0.45);
  color: #bae6fd;
  font-size: 12px;
  padding: 4px 8px;
  border-radius: 999px;
}

.clear-btn {
  background: transparent;
  border: none;
  color: #bae6fd;
  cursor: pointer;
  display: inline-flex;
  padding: 2px;
}

.toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.toggle-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: #cbd5e1;
  background: #111827;
  border: 1px solid #334155;
  border-radius: 7px;
  padding: 5px 8px;
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}

.toggle-pill input {
  accent-color: #38bdf8;
  cursor: pointer;
}

.btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  border-radius: 7px;
  font-size: 12px;
  font-weight: 600;
  padding: 6px 10px;
  cursor: pointer;
  border: 1px solid transparent;
  transition: background 0.15s ease, opacity 0.15s ease;
  white-space: nowrap;
}

.btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.btn-primary {
  background: #2563eb;
  color: #ffffff;
}
.btn-primary:hover:not(:disabled) {
  background: #1d4ed8;
}

.btn-secondary {
  background: #1e293b;
  border-color: #334155;
  color: #e2e8f0;
}
.btn-secondary:hover:not(:disabled) {
  background: #273549;
}

.btn-active {
  background: rgba(56, 189, 248, 0.18);
  border-color: rgba(56, 189, 248, 0.55);
  color: #e0f2fe;
}

.btn-warn {
  background: rgba(245, 158, 11, 0.14);
  border-color: rgba(245, 158, 11, 0.4);
  color: #fde68a;
}
.btn-warn:hover {
  background: rgba(245, 158, 11, 0.22);
}

.hidden-menu-wrap {
  position: relative;
}

.hidden-popover {
  position: absolute;
  right: 0;
  top: calc(100% + 6px);
  width: 240px;
  background: #0f172a;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 10px;
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.55);
  z-index: 50;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.popover-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #94a3b8;
  border-bottom: 1px solid #1e293b;
  padding-bottom: 6px;
}

.link-btn {
  background: transparent;
  border: none;
  color: #38bdf8;
  font-size: 11px;
  cursor: pointer;
  padding: 0;
}

.hidden-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
}

.hidden-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: #e2e8f0;
}

.restore-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: #1e293b;
  border: 1px solid #334155;
  color: #cbd5e1;
  border-radius: 5px;
  padding: 3px 7px;
  font-size: 11px;
  cursor: pointer;
}
.restore-btn:hover {
  border-color: #38bdf8;
  color: #e0f2fe;
}

.error-banner {
  background: rgba(239, 68, 68, 0.16);
  border-bottom: 1px solid rgba(239, 68, 68, 0.4);
  color: #fecaca;
  padding: 8px 16px;
  font-size: 12px;
}

.workspace {
  flex: 1;
  display: flex;
  min-height: 0;
}

.spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
</style>
