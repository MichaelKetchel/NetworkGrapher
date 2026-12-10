<script setup lang="ts">
import { computed, ref } from 'vue'
import { AlertTriangle, Database, ExternalLink, RefreshCw, X } from 'lucide-vue-next'
import { useTopologyStore } from '../stores/topology'
import type { NetBoxAuditStatus, NetBoxCategoryCounts } from '../types/topology'

type TabKey = 'devices' | 'vms' | 'cables' | 'vlans' | 'prefixes'

const store = useTopologyStore()
const activeTab = ref<TabKey>('devices')
const onlyChanges = ref(false)

const STATUS_ORDER: Record<NetBoxAuditStatus, number> = {
  drifted: 0,
  live_only: 1,
  netbox_only: 2,
  matched: 3,
}

const STATUS_LABEL: Record<NetBoxAuditStatus, string> = {
  matched: 'Matched',
  drifted: 'Drifted',
  live_only: 'Live Only',
  netbox_only: 'NetBox Only',
}

function issueCount(c?: NetBoxCategoryCounts): number {
  if (!c) return 0
  return c.drifted + c.live_only + c.netbox_only
}

const tabs = computed<Array<{ key: TabKey; label: string; issues: number; total: number }>>(() => {
  const s = store.netboxAudit?.summary
  if (!s) return []
  const total = (c: NetBoxCategoryCounts) => c.matched + c.drifted + c.live_only + c.netbox_only
  return [
    { key: 'devices', label: 'Devices', issues: issueCount(s.devices), total: total(s.devices) },
    { key: 'vms', label: 'VMs', issues: issueCount(s.vms), total: total(s.vms) },
    { key: 'cables', label: 'Cables', issues: issueCount(s.cables), total: total(s.cables) },
    { key: 'vlans', label: 'VLANs', issues: issueCount(s.vlans), total: total(s.vlans) },
    { key: 'prefixes', label: 'Prefixes', issues: issueCount(s.prefixes), total: total(s.prefixes) },
  ]
})

function filterAndSort<T extends { status: NetBoxAuditStatus }>(items: T[]): T[] {
  const list = onlyChanges.value ? items.filter((i) => i.status !== 'matched') : [...items]
  return list.sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status])
}

const visibleDevices = computed(() => filterAndSort(store.netboxAudit?.devices ?? []))
const visibleVms = computed(() => filterAndSort(store.netboxAudit?.vms ?? []))
const visibleCables = computed(() => filterAndSort(store.netboxAudit?.cables ?? []))
const visibleVlans = computed(() => filterAndSort(store.netboxAudit?.vlans ?? []))
const visiblePrefixes = computed(() => filterAndSort(store.netboxAudit?.prefixes ?? []))
</script>

<template>
  <div class="nb-panel">
    <div class="nb-header">
      <div>
        <div class="eyebrow">
          <Database :size="12" /> NetBox Audit
          <span v-if="store.netboxAudit?.netbox_version" class="mono">
            v{{ store.netboxAudit.netbox_version }}
          </span>
        </div>
        <h2>{{ store.activeSite?.name || 'Reconciliation' }}</h2>
      </div>
      <div class="header-actions">
        <button
          class="icon-btn"
          title="Re-run read-only NetBox audit"
          :disabled="store.netboxLoading"
          @click="store.runNetboxAudit(true)"
        >
          <RefreshCw :size="14" :class="{ spin: store.netboxLoading }" />
        </button>
        <button class="icon-btn" title="Close NetBox Audit" @click="store.closeNetboxAudit()">
          <X :size="16" />
        </button>
      </div>
    </div>

    <div v-if="store.netboxLoading && !store.netboxAudit" class="loading-box">
      Querying NetBox (read-only)…
    </div>

    <template v-else-if="store.netboxAudit">
      <div v-for="(w, idx) in store.netboxAudit.warnings" :key="idx" class="alert alert-warn">
        <AlertTriangle :size="13" />
        <span>{{ w }}</span>
      </div>

      <div class="tab-bar">
        <button
          v-for="t in tabs"
          :key="t.key"
          class="tab-btn"
          :class="{ active: activeTab === t.key }"
          @click="activeTab = t.key"
        >
          <span>{{ t.label }}</span>
          <span class="tab-count" :class="{ 'has-issues': t.issues > 0 }">
            {{ t.issues > 0 ? t.issues : t.total }}
          </span>
        </button>
      </div>

      <label class="filter-toggle">
        <input v-model="onlyChanges" type="checkbox" />
        <span>Show only drift &amp; missing items</span>
      </label>

      <!-- DEVICES / VMS -->
      <div v-if="activeTab === 'devices' || activeTab === 'vms'" class="audit-list">
        <div
          v-for="(item, idx) in activeTab === 'devices' ? visibleDevices : visibleVms"
          :key="`${item.live_id || ''}-${item.netbox_id || ''}-${idx}`"
          class="audit-card"
        >
          <div class="card-top">
            <button
              v-if="item.live_id"
              class="title-link"
              title="Inspect on topology canvas"
              @click="store.selectDevice(item.live_id)"
            >
              {{ item.live_hostname || item.netbox_name }}
            </button>
            <span v-else class="card-title">{{ item.netbox_name }}</span>

            <div class="badges">
              <span class="badge" :class="`st-${item.status}`">{{ STATUS_LABEL[item.status] }}</span>
              <a
                v-if="item.netbox_url"
                :href="item.netbox_url"
                target="_blank"
                rel="noreferrer"
                class="ext-link"
                title="Open in NetBox"
              >
                <ExternalLink :size="12" />
              </a>
            </div>
          </div>

          <div class="card-sub">
            <span v-if="item.netbox_name && item.live_hostname && item.netbox_name !== item.live_hostname">
              NB: <strong>{{ item.netbox_name }}</strong> ·
            </span>
            <span v-if="item.live_ip && item.live_ip !== 'unknown'" class="mono">{{ item.live_ip }}</span>
            <span v-if="item.netbox_site"> · {{ item.netbox_site }}</span>
            <span v-if="item.netbox_rack"> · {{ item.netbox_rack }}</span>
          </div>

          <div v-for="(d, dIdx) in item.diffs" :key="dIdx" class="diff-row">
            <span class="diff-field">{{ d.field }}:</span>
            <span class="mono diff-live">{{ d.live_value }}</span>
            <span class="diff-arrow">vs</span>
            <span class="mono diff-nb">{{ d.netbox_value }}</span>
          </div>

          <div v-if="item.missing_interfaces_in_netbox.length" class="port-diff">
            Missing in NB ({{ item.missing_interfaces_in_netbox.length }}):
            <span class="mono">
              {{ item.missing_interfaces_in_netbox.slice(0, 6).join(', ') }}
              <template v-if="item.missing_interfaces_in_netbox.length > 6">
                +{{ item.missing_interfaces_in_netbox.length - 6 }} more
              </template>
            </span>
          </div>
        </div>
        <div
          v-if="(activeTab === 'devices' ? visibleDevices : visibleVms).length === 0"
          class="empty-msg"
        >
          Everything in this category matches NetBox.
        </div>
      </div>

      <!-- CABLES -->
      <div v-else-if="activeTab === 'cables'" class="audit-list">
        <div v-for="(c, idx) in visibleCables" :key="idx" class="audit-card">
          <div class="card-top">
            <button
              v-if="c.live_link_id"
              class="title-link"
              @click="store.selectLink(c.live_link_id)"
            >
              {{ c.source_device }} ↔ {{ c.target_device }}
            </button>
            <span v-else class="card-title">{{ c.source_device }} ↔ {{ c.target_device }}</span>
            <span class="badge" :class="`st-${c.status}`">{{ STATUS_LABEL[c.status] }}</span>
          </div>
          <div class="card-sub mono">
            {{ c.source_interface }} ↔ {{ c.target_interface }}
            <span v-if="c.speed_mbps"> · {{ c.speed_mbps >= 1000 ? `${c.speed_mbps / 1000}G` : `${c.speed_mbps}M` }}</span>
            <span v-if="c.discovery_source"> ({{ c.discovery_source }})</span>
          </div>
        </div>
        <div v-if="visibleCables.length === 0" class="empty-msg">
          All discovered cables match NetBox.
        </div>
      </div>

      <!-- VLANS -->
      <div v-else-if="activeTab === 'vlans'" class="audit-list">
        <div v-for="v in visibleVlans" :key="v.vlan_id" class="audit-card">
          <div class="card-top">
            <button class="title-link mono" @click="store.toggleVlanFilter(v.vlan_id)">
              VLAN {{ v.vlan_id }}
            </button>
            <div class="badges">
              <span class="badge" :class="`st-${v.status}`">{{ STATUS_LABEL[v.status] }}</span>
              <a
                v-if="v.netbox_url"
                :href="v.netbox_url"
                target="_blank"
                rel="noreferrer"
                class="ext-link"
                title="Open in NetBox"
              >
                <ExternalLink :size="12" />
              </a>
            </div>
          </div>
          <div class="card-sub">
            <span v-if="v.live_name">Live: {{ v.live_name }}</span>
            <span v-if="v.live_name && v.netbox_name"> · </span>
            <span v-if="v.netbox_name">NB: {{ v.netbox_name }}</span>
            <span v-if="v.live_device_count"> · {{ v.live_device_count }} devices</span>
          </div>
        </div>
        <div v-if="visibleVlans.length === 0" class="empty-msg">
          All VLANs match NetBox.
        </div>
      </div>

      <!-- PREFIXES -->
      <div v-else-if="activeTab === 'prefixes'" class="audit-list">
        <div v-for="p in visiblePrefixes" :key="p.cidr" class="audit-card">
          <div class="card-top">
            <button class="title-link mono" @click="store.toggleSubnetFilter(p.cidr)">
              {{ p.cidr }}
            </button>
            <div class="badges">
              <span class="badge" :class="`st-${p.status}`">{{ STATUS_LABEL[p.status] }}</span>
              <a
                v-if="p.netbox_url"
                :href="p.netbox_url"
                target="_blank"
                rel="noreferrer"
                class="ext-link"
                title="Open in NetBox"
              >
                <ExternalLink :size="12" />
              </a>
            </div>
          </div>
          <div class="card-sub">
            <span v-if="p.live_vlan_id !== null">Live VLAN {{ p.live_vlan_id }}</span>
            <span v-if="p.netbox_vlan_id !== null"> · NB VLAN {{ p.netbox_vlan_id }}</span>
            <span v-if="p.description"> · {{ p.description }}</span>
          </div>
        </div>
        <div v-if="visiblePrefixes.length === 0" class="empty-msg">
          All prefixes match NetBox.
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.nb-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.nb-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
  border-bottom: 1px solid #1e293b;
  padding-bottom: 10px;
}

.eyebrow {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #38bdf8;
  margin-bottom: 4px;
}

h2 {
  margin: 0;
  font-size: 15px;
  color: #f8fafc;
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
  cursor: pointer;
  border-radius: 6px;
  padding: 4px 6px;
  display: inline-flex;
  align-items: center;
}
.icon-btn:hover:not(:disabled) {
  color: #f8fafc;
  border-color: #334155;
}

.loading-box {
  padding: 20px 12px;
  text-align: center;
  font-size: 12px;
  color: #94a3b8;
}

.tab-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: #111827;
  border: 1px solid #1e293b;
  color: #cbd5e1;
  border-radius: 7px;
  padding: 5px 8px;
  font-size: 11px;
  cursor: pointer;
}
.tab-btn.active {
  background: rgba(56, 189, 248, 0.16);
  border-color: rgba(56, 189, 248, 0.5);
  color: #e0f2fe;
}

.tab-count {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 999px;
  background: #1e293b;
  color: #94a3b8;
}
.tab-count.has-issues {
  background: rgba(245, 158, 11, 0.2);
  color: #fcd34d;
}

.filter-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: #94a3b8;
  cursor: pointer;
  user-select: none;
}
.filter-toggle input {
  accent-color: #38bdf8;
}

.audit-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.audit-card {
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.title-link {
  background: transparent;
  border: none;
  padding: 0;
  color: #f8fafc;
  font-size: 12px;
  font-weight: 600;
  text-align: left;
  cursor: pointer;
}
.title-link:hover {
  color: #38bdf8;
  text-decoration: underline;
}

.card-title {
  font-size: 12px;
  font-weight: 600;
  color: #cbd5e1;
}

.badges {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-shrink: 0;
}

.badge {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 999px;
  border: 1px solid transparent;
}
.st-matched {
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(16, 185, 129, 0.4);
  color: #6ee7b7;
}
.st-drifted {
  background: rgba(245, 158, 11, 0.16);
  border-color: rgba(245, 158, 11, 0.45);
  color: #fcd34d;
}
.st-live_only {
  background: rgba(56, 189, 248, 0.14);
  border-color: rgba(56, 189, 248, 0.42);
  color: #7dd3fc;
}
.st-netbox_only {
  background: rgba(100, 116, 139, 0.18);
  border-color: rgba(100, 116, 139, 0.45);
  color: #cbd5e1;
}

.ext-link {
  color: #64748b;
  display: inline-flex;
}
.ext-link:hover {
  color: #38bdf8;
}

.card-sub {
  font-size: 11px;
  color: #94a3b8;
  word-break: break-word;
}

.diff-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  font-size: 11px;
  background: rgba(245, 158, 11, 0.08);
  border-left: 2px solid #f59e0b;
  padding: 3px 6px;
  border-radius: 4px;
}

.diff-field {
  color: #fde68a;
  font-weight: 600;
}
.diff-live {
  color: #bae6fd;
}
.diff-arrow {
  color: #64748b;
}
.diff-nb {
  color: #cbd5e1;
}

.port-diff {
  font-size: 10px;
  color: #94a3b8;
  line-height: 1.4;
}

.empty-msg {
  font-size: 12px;
  color: #64748b;
  text-align: center;
  padding: 16px 8px;
}

.alert {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  padding: 7px 9px;
  border-radius: 7px;
  font-size: 11px;
}
.alert-warn {
  background: rgba(245, 158, 11, 0.14);
  border: 1px solid rgba(245, 158, 11, 0.4);
  color: #fde68a;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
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
