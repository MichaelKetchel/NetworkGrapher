<script setup lang="ts">
import { computed } from 'vue'
import {
  AlertTriangle,
  GitCompare,
  Laptop,
  Layers,
  Link2,
  Network,
  RefreshCw,
  X,
} from 'lucide-vue-next'
import {
  extractBackupIdFromWarning,
  isUnsavedConfigWarning,
  useTopologyStore,
} from '../stores/topology'

const store = useTopologyStore()

const deviceNameById = computed(() => {
  const map: Record<string, string> = {}
  for (const d of store.snapshot?.devices ?? []) {
    map[d.id] = d.hostname
  }
  return map
})

function resolveSiteWarningUnsavedDevice(
  warning: string
): { deviceId: string; hostname: string; backupId: number | null } | null {
  if (!isUnsavedConfigWarning(warning) || !store.snapshot) return null
  const m = warning.match(/^Unsaved config on (.+?)\s+[—-]/i)
  const hostHint = m?.[1]?.trim()
  const devices = store.snapshot.devices
  let dev = hostHint
    ? devices.find((d) => d.hostname === hostHint) ??
      devices.find((d) => d.hostname.toLowerCase() === hostHint.toLowerCase())
    : undefined
  if (!dev) {
    dev = devices.find(
      (d) => d.has_unsaved_config === true && warning.toLowerCase().includes(d.hostname.toLowerCase())
    )
  }
  if (!dev) return null
  return {
    deviceId: dev.id,
    hostname: dev.hostname,
    backupId: extractBackupIdFromWarning(warning),
  }
}

function openUnsavedDiffForDevice(deviceId: string, warningText: string) {
  const backupId = extractBackupIdFromWarning(warningText)
  void store.openDeviceUnsavedDiff(deviceId, { backupId })
}
</script>

<template>
  <div v-if="store.snapshot" class="overview-panel">
    <div class="overview-header">
      <div>
        <div class="eyebrow"><Network :size="12" /> Site Overview</div>
        <h2>{{ store.snapshot.site_name }}</h2>
      </div>
      <div class="header-actions">
        <button class="icon-btn" title="Collapse drawer" @click="store.closeToolPanel()">
          <X :size="16" />
        </button>
      </div>
    </div>

    <div v-if="store.snapshot.warnings.length" class="section">
      <h3><AlertTriangle :size="13" /> Warnings ({{ store.snapshot.warnings.length }})</h3>
      <div class="list-stack">
        <div v-for="(w, i) in store.snapshot.warnings" :key="i" class="alert alert-warn">
          <AlertTriangle :size="14" class="alert-icon" />
          <div class="alert-body">
            <span>{{ w }}</span>
            <div v-if="resolveSiteWarningUnsavedDevice(w)" class="alert-actions">
              <button
                type="button"
                class="alert-action-btn"
                :disabled="store.unsavedDiffLoadingDeviceId === resolveSiteWarningUnsavedDevice(w)!.deviceId"
                title="Compare saved startup/flash config against live running config"
                @click="openUnsavedDiffForDevice(resolveSiteWarningUnsavedDevice(w)!.deviceId, w)"
              >
                <RefreshCw
                  v-if="store.unsavedDiffLoadingDeviceId === resolveSiteWarningUnsavedDevice(w)!.deviceId"
                  :size="11"
                  class="spin"
                />
                <GitCompare v-else :size="11" />
                {{
                  store.unsavedDiffLoadingDeviceId === resolveSiteWarningUnsavedDevice(w)!.deviceId
                    ? 'Loading diff…'
                    : 'Diff Running vs Flash'
                }}
              </button>
              <button
                type="button"
                class="alert-action-btn alert-action-subtle"
                title="Inspect this device"
                @click="store.selectDevice(resolveSiteWarningUnsavedDevice(w)!.deviceId)"
              >
                Inspect
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div v-if="store.snapshot.ha_groups?.length" class="section">
      <h3><Link2 :size="13" /> Clusters &amp; HA / MLAG ({{ store.snapshot.ha_groups.length }})</h3>
      <div class="list-stack">
        <div v-for="grp in store.snapshot.ha_groups" :key="grp.id" class="ha-card">
          <div class="list-title">
            <span class="mono">{{ grp.protocol.toUpperCase() }} · {{ grp.name }}</span>
            <span
              class="tag"
              :class="grp.state === 'active' || grp.state === 'configured' ? 'tag-ok' : 'tag-warn'"
            >
              {{ grp.state }}
            </span>
          </div>
          <div class="chip-list" style="margin-top: 6px">
            <button
              v-for="did in grp.device_ids"
              :key="did"
              class="chip"
              @click="store.selectDevice(did)"
            >
              {{ deviceNameById[did] || did }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <div v-if="store.clientCount > 0" class="section">
      <div class="section-head">
        <h3><Laptop :size="13" /> End-Device Clients ({{ store.clientCount }})</h3>
        <button class="chip" @click="store.showClients = !store.showClients">
          {{ store.showClients ? 'Hide on Canvas' : 'Show on Canvas' }}
        </button>
      </div>
      <div class="subtext">
        Correlated from switch FDB tables, ARP/DHCP leases, DNS PTR, and OUI vendors.
      </div>
    </div>

    <div class="section">
      <div class="section-head">
        <h3><Layers :size="13" /> VLANs ({{ store.snapshot.vlans.length }})</h3>
        <span class="hint">Click to trace</span>
      </div>
      <div class="list-stack">
        <button
          v-for="v in store.snapshot.vlans"
          :key="v.vlan_id"
          class="list-item"
          :class="{ active: store.selectedVlanId === v.vlan_id }"
          @click="store.toggleVlanFilter(v.vlan_id)"
        >
          <div class="list-title">
            <span class="mono">VLAN {{ v.vlan_id }}</span>
            <span class="name-muted">{{ v.name }}</span>
          </div>
          <div class="subtext">
            {{ v.device_ids.length }} devices · {{ v.link_ids.length }} links
            <span v-if="v.subnets.length"> · {{ v.subnets.join(', ') }}</span>
          </div>
        </button>
        <div v-if="store.snapshot.vlans.length === 0" class="subtext">No VLANs discovered yet.</div>
      </div>
    </div>

    <div class="section">
      <div class="section-head">
        <h3><Network :size="13" /> L3 Subnets ({{ store.snapshot.subnets.length }})</h3>
        <span class="hint">Click to trace</span>
      </div>
      <div class="list-stack">
        <button
          v-for="sub in store.snapshot.subnets"
          :key="sub.cidr"
          class="list-item"
          :class="{ active: store.selectedSubnetCidr === sub.cidr }"
          @click="store.toggleSubnetFilter(sub.cidr)"
        >
          <div class="list-title">
            <span class="mono">{{ sub.cidr }}</span>
            <span v-if="sub.vlan_id" class="tag">VLAN {{ sub.vlan_id }}</span>
          </div>
          <div class="subtext">
            {{ sub.device_ids.length }} L3 nodes · {{ sub.arp_host_count }} ARP hosts
            <span v-if="sub.gateway_device_ids.length">
              · GW: {{ sub.gateway_device_ids.map((g) => deviceNameById[g] || g).join(', ') }}
            </span>
          </div>
        </button>
        <div v-if="store.snapshot.subnets.length === 0" class="subtext">No subnets discovered yet.</div>
      </div>
    </div>
  </div>
  <div v-else class="empty-overview">
    Select or discover a site to inspect its overview.
  </div>
</template>

<style scoped>
.overview-panel {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.overview-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
  border-bottom: 1px solid #1e293b;
  padding-bottom: 12px;
}

.eyebrow {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #64748b;
  margin-bottom: 4px;
}

h2 {
  margin: 0;
  font-size: 16px;
  color: #f8fafc;
}

h3 {
  margin: 0 0 8px;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #94a3b8;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.header-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.icon-btn {
  background: transparent;
  border: 1px solid #1e293b;
  color: #94a3b8;
  border-radius: 6px;
  padding: 4px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
}
.icon-btn:hover {
  color: #f8fafc;
  border-color: #334155;
}

.section-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
}

.hint {
  font-size: 11px;
  color: #64748b;
}

.list-stack {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.list-item {
  width: 100%;
  text-align: left;
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 8px 10px;
  color: #e2e8f0;
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.list-item:hover {
  border-color: #334155;
  background: #151f32;
}

.list-item.active {
  border-color: #38bdf8;
  background: rgba(56, 189, 248, 0.1);
}

.list-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
}

.name-muted {
  color: #94a3b8;
  font-weight: 500;
}

.subtext {
  font-size: 11px;
  color: #94a3b8;
  margin-top: 2px;
}

.alert {
  display: flex;
  gap: 8px;
  align-items: flex-start;
  font-size: 12px;
  padding: 9px 10px;
  border-radius: 8px;
  line-height: 1.4;
}
.alert-warn {
  background: rgba(245, 158, 11, 0.12);
  border: 1px solid rgba(245, 158, 11, 0.35);
  color: #fde68a;
}

.alert-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.alert-body {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1;
}

.alert-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.alert-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: rgba(245, 158, 11, 0.16);
  border: 1px solid rgba(245, 158, 11, 0.48);
  color: #fef3c7;
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}

.alert-action-btn:hover:not(:disabled) {
  background: rgba(245, 158, 11, 0.28);
  border-color: rgba(251, 191, 36, 0.75);
}

.alert-action-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.alert-action-subtle {
  background: rgba(15, 23, 42, 0.55);
  border-color: rgba(148, 163, 184, 0.35);
  color: #cbd5e1;
}

.alert-action-subtle:hover:not(:disabled) {
  background: rgba(30, 41, 59, 0.85);
  border-color: rgba(148, 163, 184, 0.6);
  color: #f8fafc;
}

.ha-card {
  background: #111827;
  border: 1px dashed rgba(99, 102, 241, 0.4);
  border-radius: 8px;
  padding: 8px 10px;
}

.tag {
  font-size: 10px;
  background: rgba(59, 130, 246, 0.18);
  color: #93c5fd;
  padding: 1px 6px;
  border-radius: 999px;
  white-space: nowrap;
  flex-shrink: 0;
}

.tag-ok {
  background: rgba(34, 197, 94, 0.16);
  color: #86efac;
}

.tag-warn {
  background: rgba(245, 158, 11, 0.16);
  color: #fde68a;
}

.chip-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.chip {
  background: #111827;
  border: 1px solid #334155;
  color: #cbd5e1;
  border-radius: 999px;
  padding: 4px 10px;
  font-size: 11px;
  cursor: pointer;
}
.chip:hover {
  border-color: #475569;
  color: #f8fafc;
}

.empty-overview {
  padding: 20px 10px;
  text-align: center;
  color: #64748b;
  font-size: 12px;
}

.spin {
  animation: ng-overview-spin 0.9s linear infinite;
}

@keyframes ng-overview-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
</style>
