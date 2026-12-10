<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  AlertTriangle,
  Box,
  Cable,
  Cpu,
  EyeOff,
  GitCompare,
  Info,
  Laptop,
  Layers,
  Link2,
  Monitor,
  Network,
  RefreshCw,
  Server,
  Wifi,
  X,
  Zap,
} from 'lucide-vue-next'
import { useTopologyStore } from '../stores/topology'
import HistoryPanel from './HistoryPanel.vue'
import NetBoxAuditPanel from './NetBoxAuditPanel.vue'

const store = useTopologyStore()
const hideVirtualInterfaces = ref(false)
const clientSearch = ref('')
const expandedPortName = ref<string | null>(null)

watch(
  () => store.selectedDeviceId,
  () => {
    clientSearch.value = ''
    expandedPortName.value = null
  }
)

const isVirtualIface = (name: string) =>
  /^(vlan|loopback|lo\d|null|tunnel|vxlan)/i.test(name.trim())

const filteredInterfaces = computed(() => {
  const ifaces = store.selectedDevice?.interfaces ?? []
  if (!hideVirtualInterfaces.value) return ifaces
  return ifaces.filter((i) => !isVirtualIface(i.name))
})

const deviceNameById = computed(() => {
  const map: Record<string, string> = {}
  for (const d of store.snapshot?.devices ?? []) {
    map[d.id] = d.hostname
  }
  return map
})

const selectedDeviceHaPeers = computed(() => {
  const dev = store.selectedDevice
  if (!dev?.ha_group_id || !store.snapshot) return []
  return store.snapshot.devices.filter(
    (d) => d.id !== dev.id && d.ha_group_id === dev.ha_group_id
  )
})

const selectedDeviceGuests = computed(() => {
  const dev = store.selectedDevice
  if (!dev) return []
  return store.hostedGuestsByDevice[dev.id] ?? []
})

const selectedDeviceClients = computed(() => {
  const dev = store.selectedDevice
  if (!dev) return []
  return store.attachedClientsByDevice[dev.id] ?? []
})

const filteredDeviceClients = computed(() => {
  const list = selectedDeviceClients.value
  const q = clientSearch.value.trim().toLowerCase()
  if (!q) return list
  return list.filter((c) => {
    const nic = c.interfaces[0]
    const hay = [
      c.hostname,
      c.management_ip,
      c.vendor,
      c.model,
      nic?.parent_bridge ?? '',
      c.wireless?.ssid ?? '',
      c.wireless?.band ?? '',
      c.wireless?.wifi_standard ?? '',
      nic?.access_vlan !== null && nic?.access_vlan !== undefined ? `vlan ${nic.access_vlan}` : '',
    ]
      .join(' ')
      .toLowerCase()
    return hay.includes(q)
  })
})

const selectedDeviceHost = computed(() => {
  const parentId = store.selectedDevice?.parent_device_id
  if (!parentId || !store.snapshot) return null
  return store.snapshot.devices.find((d) => d.id === parentId) ?? null
})

const isSelectedClient = computed(() => store.selectedDevice?.role === 'client')

function clientMetaSummary(client: {
  vendor: string
  model: string
  interfaces: Array<{ parent_bridge?: string | null; access_vlan: number | null; tagged_vlans: number[] }>
}): string {
  const nic = client.interfaces[0]
  const parts: string[] = []
  if (nic?.access_vlan !== null && nic?.access_vlan !== undefined) {
    parts.push(`VLAN ${nic.access_vlan}`)
  } else if (nic?.tagged_vlans.length) {
    parts.push(`VLAN ${nic.tagged_vlans.join(', ')}`)
  }
  if (client.vendor && client.vendor !== 'Unknown Vendor') {
    parts.push(client.vendor)
  }
  if (client.model) {
    parts.push(client.model)
  }
  return parts.join(' · ')
}

function formatCapabilityLabel(cap: string): string {
  switch (cap) {
    case 'fdb':
      return 'Switch FDB'
    case 'wifi':
      return 'OpenWrt Wi-Fi'
    case 'mlo':
      return 'Wi-Fi 7 MLO'
    case 'arp':
      return 'ARP'
    case 'dhcp':
      return 'DHCP Lease'
    case 'static_ip':
      return 'Static / ARP'
    case 'ptr':
      return 'DNS PTR'
    default:
      return cap
  }
}

function rssiClass(sig: number | null | undefined): string {
  if (sig === null || sig === undefined) return ''
  if (sig >= -65) return 'text-ok'
  if (sig >= -75) return 'text-warn'
  return 'text-bad'
}

function formatDuration(sec: number | null | undefined): string {
  if (sec === null || sec === undefined) return '—'
  if (sec >= 86400) return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`
  if (sec >= 3600) return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`
  if (sec >= 60) return `${Math.floor(sec / 60)}m ${sec % 60}s`
  return `${sec}s`
}

function formatBitrate(mbps: number | null | undefined): string {
  if (!mbps) return '—'
  return mbps >= 1000 ? `${(mbps / 1000).toFixed(2)} Gbps` : `${Math.round(mbps)} Mbps`
}

function guestBadges(guest: { interfaces: Array<{ parent_bridge?: string | null; access_vlan: number | null; tagged_vlans: number[] }> }): string {
  const bridges = Array.from(
    new Set(guest.interfaces.map((i) => i.parent_bridge).filter((b): b is string => Boolean(b)))
  )
  const vlans = Array.from(
    new Set(
      guest.interfaces.flatMap((i) => [
        ...(i.access_vlan !== null ? [i.access_vlan] : []),
        ...i.tagged_vlans,
      ])
    )
  ).sort((a, b) => a - b)
  const parts: string[] = []
  if (bridges.length) parts.push(bridges.join(', '))
  if (vlans.length) parts.push(`VLAN ${vlans.join(', ')}`)
  return parts.join(' · ')
}

function formatHaLabel(groupId: string): string {
  return groupId.includes(':') ? groupId.split(':', 2)[1] : groupId
}

function formatSpeed(mbps: number | null): string {
  if (!mbps) return '—'
  return mbps >= 1000 ? `${mbps / 1000}G` : `${mbps}M`
}

function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return ''
  if (bytes >= 1e12) return `${(bytes / 1e12).toFixed(1)} TB`
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(1)} GB`
  if (bytes >= 1e6) return `${(bytes / 1e6).toFixed(1)} MB`
  if (bytes >= 1e3) return `${(bytes / 1e3).toFixed(1)} KB`
  return `${bytes} B`
}

function formatCount(n: number | null | undefined): string {
  if (n === null || n === undefined) return ''
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`
  return String(n)
}

function ifaceTotalErrors(iface: { rx_errors?: number | null; tx_errors?: number | null }): number {
  return (iface.rx_errors ?? 0) + (iface.tx_errors ?? 0)
}

function ifaceTotalDrops(iface: { rx_drops?: number | null; tx_drops?: number | null }): number {
  return (iface.rx_drops ?? 0) + (iface.tx_drops ?? 0)
}

function hasPortCounters(iface: {
  rx_bytes?: number | null
  tx_bytes?: number | null
  rx_packets?: number | null
  tx_packets?: number | null
  rx_errors?: number | null
  tx_errors?: number | null
  rx_drops?: number | null
  tx_drops?: number | null
}): boolean {
  return (
    (iface.rx_bytes ?? 0) > 0 ||
    (iface.tx_bytes ?? 0) > 0 ||
    (iface.rx_packets ?? 0) > 0 ||
    (iface.tx_packets ?? 0) > 0 ||
    ifaceTotalErrors(iface) > 0 ||
    ifaceTotalDrops(iface) > 0
  )
}

interface ObservedPortHost {
  mac: string
  vlanId: number | null
  ip: string | null
  hostname: string | null
  deviceId: string | null
}

const observedHostsByPort = computed<Record<string, ObservedPortHost[]>>(() => {
  const dev = store.selectedDevice
  const snap = store.snapshot
  if (!dev || !snap || !dev.mac_table.length) return {}

  const macInfo = new Map<string, { ip: string | null; hostname: string | null; deviceId: string | null }>()
  for (const d of snap.devices) {
    if (d.role === 'client' && d.model) {
      macInfo.set(d.model.toLowerCase(), {
        ip: d.management_ip !== 'unknown' ? d.management_ip : null,
        hostname: d.hostname,
        deviceId: d.id,
      })
    }
    for (const iface of d.interfaces) {
      if (iface.mac_address) {
        const m = iface.mac_address.toLowerCase()
        if (!macInfo.has(m)) {
          macInfo.set(m, {
            ip: d.management_ip !== 'unknown' ? d.management_ip : null,
            hostname: d.hostname,
            deviceId: d.id,
          })
        }
      }
    }
    for (const arp of d.arp_table) {
      const m = arp.mac.toLowerCase()
      if (!macInfo.has(m)) {
        macInfo.set(m, { ip: arp.ip, hostname: arp.hostname ?? null, deviceId: null })
      } else if (!macInfo.get(m)!.ip) {
        macInfo.get(m)!.ip = arp.ip
      }
    }
  }

  const byPort: Record<string, ObservedPortHost[]> = {}
  const seenPerPort = new Set<string>()
  for (const entry of dev.mac_table) {
    const port = entry.interface
    const mac = entry.mac.toLowerCase()
    const key = `${port}::${mac}::${entry.vlan_id ?? ''}`
    if (seenPerPort.has(key)) continue
    seenPerPort.add(key)
    const hit = macInfo.get(mac)
    if (!byPort[port]) byPort[port] = []
    byPort[port].push({
      mac,
      vlanId: entry.vlan_id,
      ip: hit?.ip ?? null,
      hostname: hit?.hostname ?? null,
      deviceId: hit?.deviceId ?? null,
    })
  }
  return byPort
})

function togglePortExpand(portName: string) {
  expandedPortName.value = expandedPortName.value === portName ? null : portName
}

function isUnsavedConfigWarning(warning: string): boolean {
  return /unsaved\s+(?:running\s+)?config/i.test(warning)
}

function extractBackupIdFromWarning(warning: string): number | null {
  const m = warning.match(/\(backup\s+#(\d+)\)/i)
  return m ? Number(m[1]) : null
}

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
  <aside class="inspector">
    <!-- DEVICE INSPECTOR -->
    <template v-if="store.selectedDevice">
      <div class="inspector-header">
        <div>
          <div class="eyebrow">
            <Laptop v-if="isSelectedClient" :size="12" />
            <Server v-else :size="12" />
            {{ isSelectedClient ? 'Client / End Device' : 'Device' }}
          </div>
          <h2>{{ store.selectedDevice.hostname }}</h2>
        </div>
        <div class="header-actions">
          <button
            class="hide-btn"
            title="Hide this node and its links from the topology view and layout"
            @click="store.hideNode(store.selectedDevice.id)"
          >
            <EyeOff :size="13" /> Hide
          </button>
          <button class="icon-btn" title="Close" @click="store.selectDevice(null)">
            <X :size="16" />
          </button>
        </div>
      </div>

      <div v-if="isSelectedClient" class="section kv-grid">
        <div><span>IP Address</span><strong class="mono">{{ store.selectedDevice.management_ip }}</strong></div>
        <div><span>MAC Address</span><strong class="mono">{{ store.selectedDevice.model || '—' }}</strong></div>
        <div><span>Vendor (OUI)</span><strong>{{ store.selectedDevice.vendor }}</strong></div>
        <div>
          <span>{{ store.selectedDevice.wireless ? 'SSID' : 'Switch Port' }}</span>
          <strong class="mono">{{ store.selectedDevice.wireless?.ssid || store.selectedDevice.interfaces[0]?.parent_bridge || '—' }}</strong>
        </div>
        <div>
          <span>VLAN</span>
          <strong class="mono">
            {{
              store.selectedDevice.interfaces[0]?.access_vlan !== null &&
              store.selectedDevice.interfaces[0]?.access_vlan !== undefined
                ? `VLAN ${store.selectedDevice.interfaces[0].access_vlan}`
                : store.selectedDevice.interfaces[0]?.tagged_vlans.length
                  ? `VLAN ${store.selectedDevice.interfaces[0].tagged_vlans.join(', ')}`
                  : '—'
            }}
          </strong>
        </div>
        <div>
          <span>Link Speed</span>
          <strong class="mono">{{ formatSpeed(store.selectedDevice.interfaces[0]?.speed_mbps ?? null) }}</strong>
        </div>
      </div>

      <div v-if="isSelectedClient && store.selectedDevice.wireless" class="section">
        <h3><Wifi :size="13" /> Wireless Connection</h3>
        <div class="kv-grid">
          <div><span>SSID</span><strong>{{ store.selectedDevice.wireless.ssid || '—' }}</strong></div>
          <div>
            <span>Band / Channel</span>
            <strong class="mono">
              {{ store.selectedDevice.wireless.band || '—' }}
              <template v-if="store.selectedDevice.wireless.channel"> · ch{{ store.selectedDevice.wireless.channel }}</template>
            </strong>
          </div>
          <div>
            <span>Signal / Noise</span>
            <strong class="mono" :class="rssiClass(store.selectedDevice.wireless.signal_dbm)">
              {{ store.selectedDevice.wireless.signal_dbm !== null ? `${store.selectedDevice.wireless.signal_dbm} dBm` : '—' }}
              <template v-if="store.selectedDevice.wireless.noise_dbm !== null"> / {{ store.selectedDevice.wireless.noise_dbm }} dBm</template>
            </strong>
          </div>
          <div>
            <span>SNR / Standard</span>
            <strong class="mono">
              {{ store.selectedDevice.wireless.snr_db !== null ? `${store.selectedDevice.wireless.snr_db} dB` : '—' }}
              <template v-if="store.selectedDevice.wireless.wifi_standard"> · {{ store.selectedDevice.wireless.wifi_standard }}</template>
            </strong>
          </div>
          <div>
            <span>TX / RX Rate</span>
            <strong class="mono">
              ↑{{ formatBitrate(store.selectedDevice.wireless.tx_bitrate_mbps) }} · ↓{{ formatBitrate(store.selectedDevice.wireless.rx_bitrate_mbps) }}
            </strong>
          </div>
          <div>
            <span>Connected / Idle</span>
            <strong class="mono">
              {{ formatDuration(store.selectedDevice.wireless.connected_seconds) }}
              <template v-if="store.selectedDevice.wireless.inactive_ms !== null"> · {{ store.selectedDevice.wireless.inactive_ms }}ms</template>
            </strong>
          </div>
        </div>
      </div>

      <div v-if="!isSelectedClient" class="section kv-grid">
        <div><span>Management IP</span><strong class="mono">{{ store.selectedDevice.management_ip }}</strong></div>
        <div><span>Driver</span><strong class="mono">{{ store.selectedDevice.driver_used }}</strong></div>
        <div><span>Vendor</span><strong>{{ store.selectedDevice.vendor }}</strong></div>
        <div><span>Model</span><strong>{{ store.selectedDevice.model }}</strong></div>
        <div><span>OS Version</span><strong>{{ store.selectedDevice.os_version || '—' }}</strong></div>
        <div><span>Serial</span><strong class="mono">{{ store.selectedDevice.serial_number || '—' }}</strong></div>
      </div>

      <div v-if="isSelectedClient && store.selectedDevice.capabilities.length" class="section">
        <h3>Discovery Signals</h3>
        <div class="chip-list">
          <span v-for="cap in store.selectedDevice.capabilities" :key="cap" class="tag">
            {{ formatCapabilityLabel(cap) }}
          </span>
        </div>
      </div>

      <div v-if="store.selectedDevice.ha_group_id" class="section">
        <h3>
          <Link2 :size="13" />
          {{ store.selectedDevice.ha_group_id.startsWith('pve:') ? 'Proxmox Cluster' : 'HA / MLAG' }}
        </h3>
        <div class="kv-grid">
          <div>
            <span>Domain / Group</span>
            <strong class="mono">{{ formatHaLabel(store.selectedDevice.ha_group_id) }}</strong>
          </div>
          <div>
            <span>State</span>
            <strong
              :class="
                store.selectedDevice.ha_state === 'active' || store.selectedDevice.ha_state === 'configured'
                  ? 'text-ok'
                  : 'text-warn'
              "
            >
              {{ store.selectedDevice.ha_state || 'active' }}
            </strong>
          </div>
          <div v-if="store.selectedDevice.ha_peer_link">
            <span>Peer-Link</span>
            <strong class="mono">{{ store.selectedDevice.ha_peer_link }}</strong>
          </div>
          <div v-if="store.selectedDevice.ha_system_id">
            <span>System ID</span>
            <strong class="mono">{{ store.selectedDevice.ha_system_id }}</strong>
          </div>
        </div>
        <div v-if="selectedDeviceHaPeers.length" class="peer-row">
          <span class="hint">Paired with:</span>
          <button
            v-for="peer in selectedDeviceHaPeers"
            :key="peer.id"
            class="chip"
            @click="store.selectDevice(peer.id)"
          >
            {{ peer.hostname }}
          </button>
        </div>
      </div>

      <div v-if="selectedDeviceHost && isSelectedClient" class="section">
        <h3>
          <Wifi v-if="selectedDeviceHost.role === 'ap'" :size="13" />
          <Network v-else :size="13" />
          {{ selectedDeviceHost.role === 'ap' ? 'Connected Access Point' : 'Connected Switch' }}
        </h3>
        <div class="peer-row">
          <span class="hint">Attached to:</span>
          <button class="chip" @click="store.selectDevice(selectedDeviceHost.id)">
            {{ selectedDeviceHost.hostname }}
          </button>
          <span v-if="store.selectedDevice.interfaces[0]?.parent_bridge" class="tag mono">
            {{ store.selectedDevice.interfaces[0].parent_bridge }}
          </span>
        </div>
      </div>

      <div v-else-if="selectedDeviceHost" class="section">
        <h3><Cpu :size="13" /> Virtualization Host</h3>
        <div class="peer-row">
          <span class="hint">Hosted on:</span>
          <button class="chip" @click="store.selectDevice(selectedDeviceHost.id)">
            {{ selectedDeviceHost.hostname }}
          </button>
          <span v-if="store.selectedDevice.vmid" class="tag mono">
            {{ store.selectedDevice.guest_type === 'lxc' ? 'LXC' : 'VM' }} #{{ store.selectedDevice.vmid }}
          </span>
        </div>
      </div>

      <div v-if="selectedDeviceGuests.length" class="section">
        <h3>
          <Monitor :size="13" /> Hosted VMs &amp; LXCs ({{ selectedDeviceGuests.length }})
        </h3>
        <div class="list-stack">
          <button
            v-for="guest in selectedDeviceGuests"
            :key="guest.id"
            class="list-item"
            @click="store.selectDevice(guest.id)"
          >
            <div class="list-title">
              <span class="port-cell">
                <span class="dot" :class="guest.status === 'online' ? 'dot-up' : 'dot-down'" />
                <component :is="guest.guest_type === 'lxc' ? Box : Monitor" :size="12" />
                <span>{{ guest.hostname }}</span>
              </span>
              <span class="tag mono">
                {{ guest.guest_type === 'lxc' ? 'LXC' : 'VM' }}{{ guest.vmid ? ` #${guest.vmid}` : '' }}
              </span>
            </div>
            <div class="subtext">
              <span v-if="guest.management_ip && guest.management_ip !== 'unknown'" class="mono">
                {{ guest.management_ip }}
              </span>
              <span v-if="guest.management_ip && guest.management_ip !== 'unknown' && guestBadges(guest)"> · </span>
              <span>{{ guestBadges(guest) || guest.status }}</span>
            </div>
          </button>
        </div>
      </div>

      <div v-if="store.selectedDevice.wireless_radios?.length" class="section">
        <h3><Wifi :size="13" /> Radios &amp; SSIDs ({{ store.selectedDevice.wireless_radios.length }})</h3>
        <div class="list-stack">
          <div v-for="radio in store.selectedDevice.wireless_radios" :key="radio.name" class="radio-card">
            <div class="list-title">
              <span class="port-cell">
                <span class="dot" :class="radio.up ? 'dot-up' : 'dot-down'" />
                <span>{{ radio.band || radio.name }}</span>
                <span v-if="radio.channel" class="mono subtext">ch{{ radio.channel }}</span>
                <span v-if="radio.htmode" class="mono subtext">{{ radio.htmode }}</span>
              </span>
              <span class="tag mono">{{ radio.client_count }} clients</span>
            </div>
            <div class="subtext mono">
              <span v-if="radio.tx_power_dbm !== null">{{ radio.tx_power_dbm }} dBm</span>
              <span v-if="radio.noise_dbm !== null"> · noise {{ radio.noise_dbm }} dBm</span>
              <span v-if="radio.channel_utilization_pct !== null"> · airtime {{ radio.channel_utilization_pct }}%</span>
            </div>
            <div v-if="radio.ssids.length" class="subtext">
              SSIDs: {{ radio.ssids.join(', ') }}
            </div>
          </div>
        </div>
      </div>

      <div v-if="selectedDeviceClients.length" class="section">
        <div class="section-head">
          <h3><Laptop :size="13" /> Attached Clients ({{ selectedDeviceClients.length }})</h3>
          <span class="hint">{{ store.showClients ? 'Visible on map' : 'Toggle Clients to show' }}</span>
        </div>
        <input
          v-if="selectedDeviceClients.length > 5"
          v-model="clientSearch"
          type="search"
          class="client-search"
          placeholder="Filter by name, IP, port, MAC, vendor…"
        />
        <div class="list-stack client-list-scroll">
          <button
            v-for="client in filteredDeviceClients"
            :key="client.id"
            class="list-item"
            @click="store.selectDevice(client.id)"
          >
            <div class="list-title">
              <span class="port-cell">
                <span class="dot dot-up" />
                <Wifi v-if="client.wireless" :size="12" />
                <Laptop v-else :size="12" />
                <span>{{ client.hostname }}</span>
              </span>
              <span v-if="client.wireless?.signal_dbm !== null && client.wireless?.signal_dbm !== undefined" class="tag mono" :class="rssiClass(client.wireless.signal_dbm)">
                {{ client.wireless.signal_dbm }} dBm
              </span>
              <span v-else-if="client.interfaces[0]?.parent_bridge" class="tag mono">
                {{ client.interfaces[0].parent_bridge }}
              </span>
            </div>
            <div class="subtext">
              <span v-if="client.wireless?.ssid" class="mono">
                {{ client.wireless.ssid }}<template v-if="client.wireless.band"> ({{ client.wireless.band }})</template> ·
              </span>
              <span v-if="client.management_ip && client.management_ip !== 'unknown' && client.management_ip !== client.hostname" class="mono">
                {{ client.management_ip }} ·
              </span>
              <span>{{ clientMetaSummary(client) }}</span>
            </div>
          </button>
          <div v-if="filteredDeviceClients.length === 0" class="subtext">No clients match filter.</div>
        </div>
      </div>

      <div v-if="store.selectedDevice.error" class="alert alert-error">
        <AlertTriangle :size="14" />
        <span>{{ store.selectedDevice.error }}</span>
      </div>

      <div v-for="(w, i) in store.selectedDevice.warnings" :key="i" class="alert alert-warn">
        <AlertTriangle :size="14" class="alert-icon" />
        <div class="alert-body">
          <span>{{ w }}</span>
          <div v-if="isUnsavedConfigWarning(w)" class="alert-actions">
            <button
              type="button"
              class="alert-action-btn"
              :disabled="store.unsavedDiffLoadingDeviceId === store.selectedDevice.id"
              title="Compare saved startup/flash config against live running config"
              @click="openUnsavedDiffForDevice(store.selectedDevice.id, w)"
            >
              <RefreshCw
                v-if="store.unsavedDiffLoadingDeviceId === store.selectedDevice.id"
                :size="11"
                class="spin"
              />
              <GitCompare v-else :size="11" />
              {{
                store.unsavedDiffLoadingDeviceId === store.selectedDevice.id
                  ? 'Loading diff…'
                  : 'Diff Running vs Flash'
              }}
            </button>
          </div>
        </div>
      </div>

      <div v-if="!isSelectedClient" class="section">
        <div class="section-head">
          <h3>Interfaces ({{ filteredInterfaces.length }}/{{ store.selectedDevice.interfaces.length }})</h3>
          <label class="inline-toggle">
            <input v-model="hideVirtualInterfaces" type="checkbox" />
            <span>Hide Vlan/SVIs</span>
          </label>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Port</th>
                <th>Speed</th>
                <th>VLANs / IPs</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="iface in filteredInterfaces" :key="iface.name">
                <tr>
                  <td>
                    <div class="port-cell">
                      <span class="dot" :class="iface.is_up ? 'dot-up' : 'dot-down'" />
                      <span class="mono">{{ iface.name }}</span>
                      <button
                        v-if="(observedHostsByPort[iface.name]?.length ?? 0) > 0"
                        type="button"
                        class="port-mac-pill"
                        :class="{ 'is-open': expandedPortName === iface.name }"
                        :title="`Show ${observedHostsByPort[iface.name].length} observed MAC(s) on ${iface.name}`"
                        @click="togglePortExpand(iface.name)"
                      >
                        {{ observedHostsByPort[iface.name].length }} MAC{{ observedHostsByPort[iface.name].length === 1 ? '' : 's' }}
                        <span class="caret">{{ expandedPortName === iface.name ? '▾' : '▸' }}</span>
                      </button>
                    </div>
                    <div v-if="iface.description" class="subtext">{{ iface.description }}</div>
                    <div v-if="iface.bridge_ports?.length" class="subtext mono">
                      ports: {{ iface.bridge_ports.join(', ') }}
                    </div>
                    <div v-if="hasPortCounters(iface)" class="telemetry-row mono">
                      <span
                        v-if="(iface.rx_bytes ?? 0) > 0 || (iface.tx_bytes ?? 0) > 0"
                        :title="`RX: ${(iface.rx_bytes ?? 0).toLocaleString()} B · TX: ${(iface.tx_bytes ?? 0).toLocaleString()} B`"
                      >
                        ↓{{ formatBytes(iface.rx_bytes ?? 0) }} ↑{{ formatBytes(iface.tx_bytes ?? 0) }}
                      </span>
                      <span
                        v-else-if="(iface.rx_packets ?? 0) > 0 || (iface.tx_packets ?? 0) > 0"
                        :title="`RX: ${(iface.rx_packets ?? 0).toLocaleString()} pkts · TX: ${(iface.tx_packets ?? 0).toLocaleString()} pkts`"
                      >
                        ↓{{ formatCount(iface.rx_packets ?? 0) }} ↑{{ formatCount(iface.tx_packets ?? 0) }}p
                      </span>
                      <span v-if="ifaceTotalErrors(iface) > 0" class="telemetry-err" title="RX + TX interface errors">
                        {{ ifaceTotalErrors(iface) }} err
                      </span>
                      <span v-if="ifaceTotalDrops(iface) > 0" class="telemetry-warn" title="RX + TX packet drops">
                        {{ ifaceTotalDrops(iface) }} drop
                      </span>
                    </div>
                  </td>
                  <td class="mono">
                    {{ formatSpeed(iface.speed_mbps) }}
                    <div v-if="iface.poe_watts" class="poe-tag">
                      <Zap :size="10" /> {{ iface.poe_watts }}W
                    </div>
                  </td>
                  <td>
                    <div v-for="ip in iface.ip_addresses" :key="ip" class="mono ip-line">{{ ip }}</div>
                    <div v-if="iface.tagged_vlans.length" class="vlan-line">
                      Trunk<span v-if="iface.trunk_allows_all"> (ALL)</span>: {{ iface.tagged_vlans.join(', ') }}
                    </div>
                    <div v-else-if="iface.access_vlan" class="vlan-line">
                      Access: VLAN {{ iface.access_vlan }}
                    </div>
                  </td>
                </tr>
                <tr v-if="expandedPortName === iface.name && observedHostsByPort[iface.name]?.length" class="port-detail-row">
                  <td colspan="3">
                    <div class="port-host-list">
                      <div
                        v-for="h in observedHostsByPort[iface.name].slice(0, 25)"
                        :key="`${h.mac}-${h.vlanId}`"
                        class="port-host-item"
                      >
                        <button
                          v-if="h.deviceId"
                          class="port-host-link"
                          @click="store.selectDevice(h.deviceId)"
                        >
                          {{ h.hostname || h.ip || h.mac }}
                        </button>
                        <span v-else>{{ h.hostname || h.ip || h.mac }}</span>
                        <span class="mono subtext">
                          <template v-if="h.ip && h.ip !== h.hostname">{{ h.ip }} · </template>
                          {{ h.mac }}
                          <template v-if="h.vlanId"> · V{{ h.vlanId }}</template>
                        </span>
                      </div>
                      <div v-if="observedHostsByPort[iface.name].length > 25" class="subtext">
                        + {{ observedHostsByPort[iface.name].length - 25 }} more MACs observed on {{ iface.name }}
                      </div>
                    </div>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="store.selectedDevice.routes.length" class="section">
        <h3>Routes ({{ store.selectedDevice.routes.length }})</h3>
        <div class="chip-list">
          <div v-for="(r, idx) in store.selectedDevice.routes" :key="idx" class="route-row mono">
            <span>{{ r.destination }}</span>
            <span class="subtext">via {{ r.next_hop || r.interface || r.protocol }}</span>
          </div>
        </div>
      </div>
    </template>

    <!-- LINK INSPECTOR -->
    <template v-else-if="store.selectedLink">
      <div class="inspector-header">
        <div>
          <div class="eyebrow"><Cable :size="12" /> Link ({{ store.selectedLink.link_type }})</div>
          <h2>
            {{ deviceNameById[store.selectedLink.source_id] || store.selectedLink.source_id }}
            ↔
            {{ deviceNameById[store.selectedLink.target_id] || store.selectedLink.target_id }}
          </h2>
        </div>
        <button class="icon-btn" title="Close" @click="store.selectLink(null)">
          <X :size="16" />
        </button>
      </div>

      <div v-if="store.selectedLink.vlan_mismatch.length" class="alert alert-warn">
        <AlertTriangle :size="15" class="alert-icon" />
        <div class="diff-block">
          <strong>VLAN Trunk Mismatch</strong>
          <div v-if="store.selectedLink.source_only_vlans?.length" class="diff-line">
            Only on
            <strong>{{ deviceNameById[store.selectedLink.source_id] || store.selectedLink.source_id }}</strong>:
            <span class="mono">{{ store.selectedLink.source_only_vlans.join(', ') }}</span>
          </div>
          <div v-if="store.selectedLink.target_only_vlans?.length" class="diff-line">
            Only on
            <strong>{{ deviceNameById[store.selectedLink.target_id] || store.selectedLink.target_id }}</strong>:
            <span class="mono">{{ store.selectedLink.target_only_vlans.join(', ') }}</span>
          </div>
          <div
            v-if="!store.selectedLink.source_only_vlans?.length && !store.selectedLink.target_only_vlans?.length"
            class="diff-line"
          >
            VLAN(s) <span class="mono">{{ store.selectedLink.vlan_mismatch.join(', ') }}</span> configured on only one side.
          </div>
        </div>
      </div>

      <div v-if="store.selectedLink.pruned_vlans?.length" class="alert alert-info">
        <Info :size="15" class="alert-icon" />
        <div class="diff-block">
          <strong>Trunk Pruning ({{ store.selectedLink.pruned_vlans.length }} VLANs)</strong>
          <div class="diff-line">
            Allowed via <code>trunk allowed vlan ALL</code> on one side but not defined on the neighbor switch (normal, not a mismatch):
            <span class="mono">{{ store.selectedLink.pruned_vlans.join(', ') }}</span>
          </div>
        </div>
      </div>

      <div class="section kv-grid">
        <div><span>Source Port</span><strong class="mono">{{ store.selectedLink.source_interface }}</strong></div>
        <div><span>Target Port</span><strong class="mono">{{ store.selectedLink.target_interface }}</strong></div>
        <div><span>Speed</span><strong class="mono">{{ formatSpeed(store.selectedLink.speed_mbps) }}</strong></div>
        <div><span>Discovery</span><strong class="mono">{{ store.selectedLink.discovery_source }}</strong></div>
        <div><span>Members</span><strong>{{ store.selectedLink.member_links }}</strong></div>
        <div><span>Mode</span><strong>{{ store.selectedLink.is_trunk ? 'Trunk' : 'Access / Routed' }}</strong></div>
      </div>

      <div v-if="store.selectedLink.vlans.length" class="section">
        <h3>Carried VLANs</h3>
        <div class="chip-list">
          <button
            v-for="vid in store.selectedLink.vlans"
            :key="vid"
            class="chip"
            :class="{
              active: store.selectedVlanId === vid,
              mismatch: store.selectedLink.vlan_mismatch.includes(vid),
              pruned: store.selectedLink.pruned_vlans?.includes(vid),
            }"
            :title="
              store.selectedLink.vlan_mismatch.includes(vid)
                ? 'Configured on only one side of this trunk'
                : store.selectedLink.pruned_vlans?.includes(vid)
                  ? 'Pruned (allowed via ALL on one side, not defined on neighbor)'
                  : 'Carried on both sides'
            "
            @click="store.toggleVlanFilter(vid)"
          >
            VLAN {{ vid }}
          </button>
        </div>
      </div>
    </template>

    <!-- NETBOX AUDIT -->
    <template v-else-if="store.showNetboxAudit">
      <NetBoxAuditPanel />
    </template>

    <!-- HISTORY, DRIFT & CONFIG BACKUPS -->
    <template v-else-if="store.showHistoryPanel">
      <HistoryPanel />
    </template>

    <!-- SITE OVERVIEW (HA Groups, VLANs, Subnets, Warnings) -->
    <template v-else-if="store.snapshot">
      <div class="inspector-header">
        <div>
          <div class="eyebrow"><Network :size="12" /> Site Overview</div>
          <h2>{{ store.snapshot.site_name }}</h2>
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
              <span class="tag" :class="grp.state === 'active' || grp.state === 'configured' ? 'tag-ok' : 'tag-warn'">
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
    </template>
  </aside>
</template>

<style scoped>
.inspector {
  width: 360px;
  flex-shrink: 0;
  background: #0f172a;
  border-left: 1px solid #1e293b;
  overflow-y: auto;
  padding: 16px;
  color: #e2e8f0;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.inspector-header {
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

.section-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
}

.hint {
  font-size: 11px;
  color: #64748b;
}

.inline-toggle {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: #94a3b8;
  cursor: pointer;
  user-select: none;
}

.inline-toggle input {
  accent-color: #38bdf8;
  cursor: pointer;
}

.header-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.hide-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: #1e293b;
  border: 1px solid #334155;
  color: #cbd5e1;
  border-radius: 6px;
  padding: 4px 8px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}
.hide-btn:hover {
  border-color: #f59e0b;
  color: #fde68a;
}

.icon-btn {
  background: transparent;
  border: 1px solid #334155;
  color: #94a3b8;
  border-radius: 6px;
  padding: 4px;
  cursor: pointer;
  display: inline-flex;
}
.icon-btn:hover {
  color: #f8fafc;
  border-color: #475569;
}

.kv-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 10px;
  font-size: 12px;
}

.kv-grid span {
  display: block;
  font-size: 10px;
  color: #64748b;
  margin-bottom: 2px;
}

.kv-grid strong {
  color: #e2e8f0;
  word-break: break-word;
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
.alert-error {
  background: rgba(239, 68, 68, 0.14);
  border: 1px solid rgba(239, 68, 68, 0.4);
  color: #fca5a5;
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

.spin {
  animation: ng-spin 0.9s linear infinite;
}

@keyframes ng-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}

.table-wrap {
  border: 1px solid #1e293b;
  border-radius: 8px;
  overflow: hidden;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}

th {
  text-align: left;
  padding: 6px 8px;
  background: #111827;
  color: #94a3b8;
  border-bottom: 1px solid #1e293b;
}

td {
  padding: 6px 8px;
  border-bottom: 1px solid #1e293b;
  vertical-align: top;
}

tr:last-child td {
  border-bottom: none;
}

.port-cell {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.port-cell > span:not(.dot) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  flex-shrink: 0;
}
.dot-up {
  background: #22c55e;
}
.dot-down {
  background: #64748b;
}

.subtext {
  font-size: 11px;
  color: #94a3b8;
  margin-top: 2px;
}

.ip-line {
  color: #93c5fd;
}

.vlan-line {
  color: #cbd5e1;
  font-size: 10px;
}

.poe-tag {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  color: #fcd34d;
  font-size: 10px;
  margin-top: 2px;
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

.tag {
  font-size: 10px;
  background: rgba(59, 130, 246, 0.18);
  color: #93c5fd;
  padding: 1px 6px;
  border-radius: 999px;
  white-space: nowrap;
  flex-shrink: 0;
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
.chip.active {
  border-color: #38bdf8;
  background: rgba(56, 189, 248, 0.16);
  color: #e0f2fe;
}
.chip.mismatch {
  border-color: #f59e0b;
  color: #fde68a;
}
.chip.pruned {
  border-style: dashed;
  border-color: #334155;
  color: #64748b;
}

.alert-info {
  background: rgba(56, 189, 248, 0.08);
  border: 1px solid rgba(56, 189, 248, 0.25);
  color: #bae6fd;
}

.alert-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.diff-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.diff-line {
  font-size: 11px;
  line-height: 1.4;
}

.diff-line code {
  background: rgba(15, 23, 42, 0.65);
  padding: 1px 4px;
  border-radius: 4px;
  font-size: 10px;
}

.peer-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}

.ha-card {
  background: #111827;
  border: 1px dashed rgba(99, 102, 241, 0.4);
  border-radius: 8px;
  padding: 8px 10px;
}

.tag-ok {
  background: rgba(34, 197, 94, 0.16);
  color: #86efac;
}

.tag-warn {
  background: rgba(245, 158, 11, 0.16);
  color: #fde68a;
}

.text-ok {
  color: #86efac !important;
}

.text-warn {
  color: #fde68a !important;
}

.text-bad {
  color: #fca5a5 !important;
}

.radio-card {
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 8px 10px;
}

.route-row {
  width: 100%;
  display: flex;
  justify-content: space-between;
  font-size: 11px;
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 6px;
  padding: 5px 8px;
}

.client-search {
  width: 100%;
  box-sizing: border-box;
  margin-bottom: 8px;
  background: #111827;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 6px 8px;
  color: #e2e8f0;
  font-size: 12px;
}

.client-search:focus {
  outline: none;
  border-color: #38bdf8;
}

.client-list-scroll {
  max-height: 280px;
  overflow-y: auto;
  overflow-x: hidden;
  padding-right: 2px;
  scrollbar-width: thin;
  scrollbar-color: #334155 #0f172a;
}

.telemetry-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
  margin-top: 3px;
  font-size: 10px;
  color: #94a3b8;
}

.telemetry-err {
  background: rgba(239, 68, 68, 0.16);
  color: #fca5a5;
  padding: 0 4px;
  border-radius: 4px;
}

.telemetry-warn {
  background: rgba(245, 158, 11, 0.16);
  color: #fde68a;
  padding: 0 4px;
  border-radius: 4px;
}

.port-mac-pill {
  appearance: none;
  -webkit-appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 3px;
  margin-left: auto;
  background: #1e293b;
  border: 1px solid #334155;
  color: #94a3b8;
  border-radius: 999px;
  padding: 1px 6px;
  font-size: 10px;
  font-weight: 500;
  line-height: 1.3;
  white-space: nowrap;
  cursor: pointer;
  transition: border-color 0.15s ease, color 0.15s ease, background 0.15s ease;
}

.port-mac-pill:hover {
  border-color: #475569;
  color: #e2e8f0;
  background: #273549;
}

.port-mac-pill.is-open {
  border-color: rgba(56, 189, 248, 0.5);
  background: rgba(56, 189, 248, 0.14);
  color: #bae6fd;
}

.port-mac-pill .caret {
  font-size: 9px;
  opacity: 0.8;
}

.port-detail-row td {
  background: #0b1222;
  border-left: 2px solid rgba(56, 189, 248, 0.45);
  padding: 7px 10px;
}

.port-host-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.port-host-item {
  display: flex;
  flex-direction: column;
  gap: 1px;
  font-size: 11px;
  border-bottom: 1px solid rgba(30, 41, 59, 0.7);
  padding-bottom: 3px;
}

.port-host-item:last-child {
  border-bottom: none;
  padding-bottom: 0;
}

.port-host-link {
  background: transparent;
  border: none;
  color: #93c5fd;
  padding: 0;
  font-size: 11px;
  text-align: left;
  cursor: pointer;
}

.port-host-link:hover {
  text-decoration: underline;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
</style>
