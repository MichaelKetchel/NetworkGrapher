<script setup lang="ts">
import { computed, nextTick, watch } from 'vue'
import { Handle, Position, useVueFlow } from '@vue-flow/core'
import {
  Shield,
  Network,
  Server,
  Wifi,
  HelpCircle,
  Zap,
  AlertTriangle,
  Link2,
  Cpu,
  Monitor,
  Box,
  Laptop,
} from 'lucide-vue-next'
import type { DeviceFactSheet } from '../types/topology'

export interface HandleCounts {
  top: number
  bottom: number
  left: number
  right: number
}

const props = defineProps<{
  id: string
  data: {
    device: DeviceFactSheet
    selected: boolean
    dimmed: boolean
    highlighted: boolean
    handleCounts?: HandleCounts
    hostedGuestCount?: number
    attachedClientCount?: number
  }
}>()

const { updateNodeInternals } = useVueFlow()

const counts = computed<HandleCounts>(() => ({
  top: Math.max(1, props.data.handleCounts?.top ?? 1),
  bottom: Math.max(1, props.data.handleCounts?.bottom ?? 1),
  left: Math.max(1, props.data.handleCounts?.left ?? 1),
  right: Math.max(1, props.data.handleCounts?.right ?? 1),
}))

function slotRange(count: number): number[] {
  return Array.from({ length: count }, (_, i) => i)
}

function slotPercent(index: number, count: number): string {
  return `${(((index + 1) / (count + 1)) * 100).toFixed(2)}%`
}

watch(
  () => `${counts.value.top}-${counts.value.bottom}-${counts.value.left}-${counts.value.right}`,
  async () => {
    await nextTick()
    updateNodeInternals([props.id])
  }
)

const roleMeta = computed(() => {
  switch (props.data.device.role) {
    case 'firewall':
      return { icon: Shield, accent: '#f59e0b', label: 'Firewall' }
    case 'router':
      return { icon: Network, accent: '#a855f7', label: 'Router' }
    case 'core_switch':
      return { icon: Server, accent: '#3b82f6', label: 'Core Switch' }
    case 'access_switch':
      return { icon: Network, accent: '#10b981', label: 'Access Switch' }
    case 'ap':
      return { icon: Wifi, accent: '#06b6d4', label: 'Access Point' }
    case 'hypervisor':
      return { icon: Cpu, accent: '#f97316', label: 'Hypervisor' }
    case 'vm':
      return { icon: Monitor, accent: '#38bdf8', label: 'VM' }
    case 'container':
      return { icon: Box, accent: '#2dd4bf', label: 'Container' }
    case 'client':
      return { icon: Laptop, accent: '#f472b6', label: 'Client' }
    default:
      return { icon: HelpCircle, accent: '#64748b', label: 'Neighbor' }
  }
})

const upInterfaces = computed(
  () => props.data.device.interfaces.filter((i) => i.is_up).length
)

const totalPoeWatts = computed(() => {
  const sum = props.data.device.interfaces.reduce((acc, i) => acc + (i.poe_watts ?? 0), 0)
  return sum > 0 ? sum.toFixed(1) : null
})

const isClient = computed(() => props.data.device.role === 'client')

const clientWifi = computed(() => props.data.device.wireless ?? null)

const clientPort = computed(() => props.data.device.interfaces[0]?.parent_bridge ?? '')

const clientRssiClass = computed(() => {
  const sig = clientWifi.value?.signal_dbm
  if (sig === null || sig === undefined) return 'pill'
  if (sig >= -65) return 'pill pill-rssi-good'
  if (sig >= -75) return 'pill pill-rssi-mid'
  return 'pill pill-rssi-poor'
})

const apBandsSummary = computed(() => {
  const radios = props.data.device.wireless_radios ?? []
  if (!radios.length) return null
  const bands = Array.from(
    new Set(radios.map((r) => (r.band ?? '').replace('GHz', '')).filter(Boolean))
  )
  return bands.length ? `${bands.join('/')}G` : `${radios.length} radios`
})

const clientVlanLabel = computed(() => {
  const nic = props.data.device.interfaces[0]
  if (!nic) return null
  if (nic.access_vlan !== null) return `VLAN ${nic.access_vlan}`
  if (nic.tagged_vlans.length > 0) return `VLAN ${nic.tagged_vlans.join(',')}`
  return null
})

const clientSourceTag = computed(() => {
  const caps = props.data.device.capabilities ?? []
  if (caps.includes('dhcp')) return 'DHCP'
  if (caps.includes('ptr')) return 'DNS'
  if (caps.includes('static_ip') || caps.includes('arp')) return 'ARP'
  return 'L2'
})

const haBadge = computed(() => {
  const gid = props.data.device.ha_group_id
  if (!gid) return null
  const proto = gid.startsWith('mlag:') ? 'MLAG' : gid.startsWith('pve:') ? 'PVE' : 'HA'
  const state = (props.data.device.ha_state ?? 'active').toLowerCase()
  return { proto, state, active: state === 'active' || state === 'configured' }
})
</script>

<template>
  <div
    class="device-node"
    :class="{
      'is-selected': data.selected,
      'is-dimmed': data.dimmed,
      'is-highlighted': data.highlighted,
      'is-stub': data.device.status === 'discovered_neighbor',
      'is-client': isClient,
      'is-stopped': data.device.status === 'stopped',
      'is-error': data.device.status === 'unreachable',
    }"
    :style="{ '--accent': roleMeta.accent }"
  >
    <Handle
      v-for="i in slotRange(counts.top)"
      :id="`top-${i}`"
      :key="`top-${i}`"
      type="target"
      :position="Position.Top"
      class="node-handle"
      :class="{ 'is-compact': counts.top > 2 }"
      :style="{ left: slotPercent(i, counts.top) }"
    />
    <Handle
      v-for="i in slotRange(counts.left)"
      :id="`left-${i}`"
      :key="`left-${i}`"
      type="target"
      :position="Position.Left"
      class="node-handle handle-side"
      :class="{ 'is-compact': counts.left > 2 }"
      :style="{ top: slotPercent(i, counts.left) }"
    />

    <div class="node-header">
      <div class="node-title-row">
        <component :is="roleMeta.icon" :size="15" class="role-icon" />
        <span class="hostname" :title="data.device.hostname">{{ data.device.hostname }}</span>
      </div>
      <span
        class="status-dot"
        :class="`status-${data.device.status}`"
        :title="data.device.status"
      />
    </div>

    <div class="node-meta">
      <div class="vendor-model" :title="`${data.device.vendor} ${data.device.model}`">
        {{ data.device.vendor }} · {{ data.device.model }}
      </div>
      <div class="mgmt-ip">{{ data.device.management_ip }}</div>
    </div>

    <div v-if="isClient && clientWifi" class="node-footer">
      <span v-if="clientWifi.ssid" class="pill pill-wifi">
        <Wifi :size="10" /> {{ clientWifi.ssid }}
      </span>
      <span v-if="clientWifi.signal_dbm !== null" :class="clientRssiClass">
        {{ clientWifi.signal_dbm }} dBm
      </span>
      <span v-if="clientWifi.band" class="pill mono">{{ clientWifi.band }}</span>
      <span v-else-if="clientVlanLabel" class="pill pill-vlan">{{ clientVlanLabel }}</span>
    </div>
    <div v-else-if="isClient" class="node-footer">
      <span v-if="clientPort" class="pill mono">{{ clientPort }}</span>
      <span v-if="clientVlanLabel" class="pill pill-vlan">{{ clientVlanLabel }}</span>
      <span class="pill pill-client">{{ clientSourceTag }}</span>
    </div>
    <div v-else class="node-footer">
      <span class="pill">{{ upInterfaces }}/{{ data.device.interfaces.length }} up</span>
      <span v-if="apBandsSummary" class="pill pill-wifi" title="Active Wi-Fi radio bands">
        <Wifi :size="10" /> {{ apBandsSummary }}
      </span>
      <span v-if="data.device.vlans.length" class="pill pill-vlan">
        {{ data.device.vlans.length }} VLANs
      </span>
      <span
        v-if="data.hostedGuestCount && data.hostedGuestCount > 0"
        class="pill pill-guest"
        title="Hosted VMs and LXC containers"
      >
        {{ data.hostedGuestCount }} guests
      </span>
      <span
        v-if="data.attachedClientCount && data.attachedClientCount > 0"
        class="pill pill-client"
        title="Discovered end-user / IoT clients attached to access ports"
      >
        {{ data.attachedClientCount }} clients
      </span>
      <span
        v-if="haBadge"
        class="pill"
        :class="haBadge.active ? 'pill-ha' : 'pill-ha-muted'"
        :title="`${haBadge.proto} (${haBadge.state})`"
      >
        <Link2 :size="10" /> {{ haBadge.proto }}
      </span>
      <span v-if="totalPoeWatts" class="pill pill-poe">
        <Zap :size="10" /> {{ totalPoeWatts }}W
      </span>
      <span v-if="data.device.error || data.device.warnings.length" class="pill pill-warn">
        <AlertTriangle :size="10" />
      </span>
    </div>

    <Handle
      v-for="i in slotRange(counts.bottom)"
      :id="`bottom-${i}`"
      :key="`bottom-${i}`"
      type="source"
      :position="Position.Bottom"
      class="node-handle"
      :class="{ 'is-compact': counts.bottom > 2 }"
      :style="{ left: slotPercent(i, counts.bottom) }"
    />
    <Handle
      v-for="i in slotRange(counts.right)"
      :id="`right-${i}`"
      :key="`right-${i}`"
      type="source"
      :position="Position.Right"
      class="node-handle handle-side"
      :class="{ 'is-compact': counts.right > 2 }"
      :style="{ top: slotPercent(i, counts.right) }"
    />
  </div>
</template>

<style scoped>
.device-node {
  width: 240px;
  background: #111827;
  border: 1px solid #263244;
  border-top: 3px solid var(--accent);
  border-radius: 10px;
  padding: 10px 12px;
  color: #e5e7eb;
  box-shadow: 0 8px 20px rgba(0, 0, 0, 0.35);
  transition: transform 0.15s ease, opacity 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
  cursor: pointer;
}

.device-node:hover {
  border-color: #475569;
  box-shadow: 0 10px 24px rgba(0, 0, 0, 0.45);
}

.device-node.is-selected {
  border-color: #60a5fa;
  box-shadow: 0 0 0 2px rgba(96, 165, 250, 0.45), 0 10px 24px rgba(0, 0, 0, 0.5);
}

.device-node.is-highlighted {
  border-color: #38bdf8;
  box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.4), 0 0 22px rgba(56, 189, 248, 0.2);
}

.device-node.is-stub {
  border-style: dashed;
  background: #0f172a;
}

.device-node.is-client {
  background: #0f172a;
}

.device-node.is-stopped {
  opacity: 0.72;
  border-style: dashed;
}

.device-node.is-dimmed {
  opacity: 0.25;
}

.device-node.is-stopped.is-dimmed {
  opacity: 0.18;
}

.device-node.is-error {
  border-top-color: #ef4444;
}

.node-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}

.node-title-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.role-icon {
  color: var(--accent);
  flex-shrink: 0;
}

.hostname {
  font-weight: 600;
  font-size: 13px;
  color: #f8fafc;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  flex-shrink: 0;
}
.status-online {
  background: #22c55e;
  box-shadow: 0 0 8px rgba(34, 197, 94, 0.7);
}
.status-unreachable {
  background: #ef4444;
  box-shadow: 0 0 8px rgba(239, 68, 68, 0.7);
}
.status-degraded,
.status-discovered_neighbor {
  background: #f59e0b;
}
.status-stopped {
  background: #64748b;
}

.node-meta {
  font-size: 11px;
  color: #94a3b8;
  margin-bottom: 8px;
  line-height: 1.4;
}

.vendor-model {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mgmt-ip {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: #cbd5e1;
}

.node-footer {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
}

.pill {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  font-size: 10px;
  padding: 2px 6px;
  border-radius: 999px;
  background: #1e293b;
  color: #cbd5e1;
  border: 1px solid #334155;
}

.pill-vlan {
  background: rgba(59, 130, 246, 0.14);
  border-color: rgba(59, 130, 246, 0.35);
  color: #93c5fd;
}

.pill-guest {
  background: rgba(249, 115, 22, 0.14);
  border-color: rgba(249, 115, 22, 0.38);
  color: #fdba74;
}

.pill-client {
  background: rgba(244, 114, 182, 0.14);
  border-color: rgba(244, 114, 182, 0.38);
  color: #f9a8d4;
}

.pill-wifi {
  background: rgba(6, 182, 212, 0.14);
  border-color: rgba(6, 182, 212, 0.38);
  color: #67e8f9;
}

.pill-rssi-good {
  background: rgba(34, 197, 94, 0.14);
  border-color: rgba(34, 197, 94, 0.38);
  color: #86efac;
}

.pill-rssi-mid {
  background: rgba(245, 158, 11, 0.14);
  border-color: rgba(245, 158, 11, 0.38);
  color: #fde68a;
}

.pill-rssi-poor {
  background: rgba(239, 68, 68, 0.16);
  border-color: rgba(239, 68, 68, 0.42);
  color: #fca5a5;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.pill-ha {
  background: rgba(99, 102, 241, 0.16);
  border-color: rgba(99, 102, 241, 0.42);
  color: #c7d2fe;
}

.pill-ha-muted {
  background: rgba(100, 116, 139, 0.16);
  border-color: rgba(100, 116, 139, 0.38);
  color: #94a3b8;
}

.pill-poe {
  background: rgba(245, 158, 11, 0.14);
  border-color: rgba(245, 158, 11, 0.35);
  color: #fcd34d;
}

.pill-warn {
  background: rgba(239, 68, 68, 0.16);
  border-color: rgba(239, 68, 68, 0.45);
  color: #fca5a5;
}

.node-handle {
  width: 7px;
  height: 7px;
  background: #475569;
  border: 1px solid #0f172a;
}

.node-handle.is-compact {
  width: 6px;
  height: 6px;
}
</style>
