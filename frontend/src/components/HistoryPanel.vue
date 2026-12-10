<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  AlertTriangle,
  Archive,
  Clock,
  FileCode2,
  GitCompare,
  RefreshCw,
  X,
} from 'lucide-vue-next'
import { useTopologyStore } from '../stores/topology'
import type { ConfigBackupSummary, DriftEvent } from '../types/topology'

const store = useTopologyStore()
const activeTab = ref<'drift' | 'backups'>('drift')
const fromSnapId = ref<number | undefined>(undefined)
const toSnapId = ref<number | undefined>(undefined)
const expandedDevice = ref<string | null>(null)

watch(
  () => store.driftReport,
  (r) => {
    if (r) {
      fromSnapId.value = r.from_snapshot_id ?? undefined
      toSnapId.value = r.to_snapshot_id ?? undefined
    }
  },
  { immediate: true }
)

function formatTs(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function onCompareSnapshots() {
  void store.loadHistoryAndDrift(fromSnapId.value, toSnapId.value)
}

function focusDriftEntity(ev: DriftEvent) {
  if (!ev.entity_id) return
  if (ev.category === 'device') {
    store.selectDevice(ev.entity_id)
  } else if (ev.category === 'link') {
    store.selectLink(ev.entity_id)
  } else if (ev.category === 'vlan') {
    const vid = Number(ev.entity_id)
    if (!Number.isNaN(vid)) store.toggleVlanFilter(vid)
  } else if (ev.category === 'subnet') {
    store.toggleSubnetFilter(ev.entity_id)
  }
}

interface DeviceBackupGroup {
  device_id: string
  hostname: string
  revisions: ConfigBackupSummary[]
  latest: ConfigBackupSummary
  previousValid: ConfigBackupSummary | null
}

const backupsByDevice = computed<DeviceBackupGroup[]>(() => {
  const map = new Map<string, ConfigBackupSummary[]>()
  for (const b of store.configBackups) {
    const list = map.get(b.device_id) ?? []
    list.push(b)
    map.set(b.device_id, list)
  }
  const groups: DeviceBackupGroup[] = []
  for (const [device_id, revisions] of map.entries()) {
    const latest = revisions[0]
    const validRevs = revisions.filter((r) => !r.error)
    const previousValid = validRevs.length >= 2 ? validRevs[1] : null
    groups.push({
      device_id,
      hostname: latest.hostname,
      revisions,
      latest,
      previousValid,
    })
  }
  return groups.sort((a, b) => a.hostname.localeCompare(b.hostname))
})
</script>

<template>
  <div class="hist-panel">
    <div class="hist-header">
      <div>
        <div class="eyebrow"><Clock :size="12" /> History &amp; Backups</div>
        <h2>{{ store.activeSite?.name || 'Site History' }}</h2>
      </div>
      <div class="header-actions">
        <button
          class="icon-btn"
          title="Refresh history and backups"
          :disabled="store.driftLoading || store.backupsLoading"
          @click="store.openHistoryPanel(true)"
        >
          <RefreshCw :size="14" :class="{ spin: store.driftLoading || store.backupsLoading }" />
        </button>
        <button class="icon-btn" title="Close" @click="store.closeHistoryPanel()">
          <X :size="16" />
        </button>
      </div>
    </div>

    <div class="tab-bar">
      <button
        class="tab-btn"
        :class="{ active: activeTab === 'drift' }"
        @click="activeTab = 'drift'"
      >
        <GitCompare :size="12" />
        <span>Topology Drift</span>
        <span
          v-if="store.driftReport?.counts.total"
          class="tab-count"
          :class="{ 'has-warn': store.driftReport.counts.critical + store.driftReport.counts.warning > 0 }"
        >
          {{ store.driftReport.counts.total }}
        </span>
      </button>
      <button
        class="tab-btn"
        :class="{ active: activeTab === 'backups' }"
        @click="activeTab = 'backups'"
      >
        <Archive :size="12" />
        <span>Config Backups</span>
        <span class="tab-count">{{ backupsByDevice.length }}</span>
      </button>
    </div>

    <!-- TOPOLOGY DRIFT TAB -->
    <template v-if="activeTab === 'drift'">
      <div v-if="store.snapshots.length >= 2" class="snap-pickers">
        <label>
          <span>From</span>
          <select v-model.number="fromSnapId" @change="onCompareSnapshots">
            <option v-for="s in store.snapshots" :key="s.id" :value="s.id">
              #{{ s.id }} · {{ formatTs(s.collected_at) }} ({{ s.device_count }}d / {{ s.link_count }}l)
            </option>
          </select>
        </label>
        <label>
          <span>To</span>
          <select v-model.number="toSnapId" @change="onCompareSnapshots">
            <option v-for="s in store.snapshots" :key="s.id" :value="s.id">
              #{{ s.id }} · {{ formatTs(s.collected_at) }} ({{ s.device_count }}d / {{ s.link_count }}l)
            </option>
          </select>
        </label>
      </div>

      <div v-if="store.driftLoading && !store.driftReport" class="empty-msg">
        Comparing snapshots…
      </div>
      <div v-else-if="!store.driftReport?.has_baseline" class="empty-msg">
        Need at least two discovery snapshots to compare topology drift.
      </div>
      <template v-else>
        <div class="drift-summary">
          <span class="sev-pill sev-critical">{{ store.driftReport.counts.critical }} critical</span>
          <span class="sev-pill sev-warning">{{ store.driftReport.counts.warning }} warning</span>
          <span class="sev-pill sev-info">{{ store.driftReport.counts.info }} info</span>
        </div>

        <div v-if="store.driftReport.events.length === 0" class="ok-box">
          No topology drift between snapshot #{{ store.driftReport.from_snapshot_id }} and #{{ store.driftReport.to_snapshot_id }}.
        </div>

        <div v-else class="event-list">
          <div
            v-for="(ev, idx) in store.driftReport.events"
            :key="idx"
            class="event-card"
            :class="`border-${ev.severity}`"
          >
            <div class="event-top">
              <button
                v-if="ev.entity_id"
                class="title-link"
                @click="focusDriftEntity(ev)"
              >
                {{ ev.title }}
              </button>
              <span v-else class="card-title">{{ ev.title }}</span>
              <span class="sev-tag" :class="`sev-${ev.severity}`">{{ ev.severity }}</span>
            </div>
            <div class="event-detail">{{ ev.detail }}</div>
          </div>
        </div>
      </template>
    </template>

    <!-- CONFIG BACKUPS TAB -->
    <template v-else>
      <button
        class="backup-run-btn"
        :disabled="store.backingUp || !store.activeSiteId"
        @click="store.runConfigBackups()"
      >
        <RefreshCw :size="13" :class="{ spin: store.backingUp }" />
        {{ store.backingUp ? 'Backing up configs (Read-Only)…' : 'Backup Running Configs (Read-Only)' }}
      </button>

      <div v-if="store.backupsLoading && backupsByDevice.length === 0" class="empty-msg">
        Loading backup history…
      </div>
      <div v-else-if="backupsByDevice.length === 0" class="empty-msg">
        No config backups captured for this site yet. Click the button above to capture read-only running configs.
      </div>

      <div v-else class="backup-list">
        <div v-for="grp in backupsByDevice" :key="grp.device_id" class="backup-card">
          <div class="event-top">
            <button
              class="title-link"
              @click="expandedDevice = expandedDevice === grp.device_id ? null : grp.device_id"
            >
              {{ grp.hostname }}
            </button>
            <div class="tag-group">
              <span
                v-if="grp.latest.has_unsaved_changes === true"
                class="sev-tag sev-critical"
                title="Running config differs from saved startup/flash config!"
              >
                unsaved
              </span>
              <span v-if="grp.latest.error" class="sev-tag sev-critical">error</span>
              <span v-else-if="grp.latest.changed" class="sev-tag sev-warning">changed</span>
              <span v-else class="sev-tag sev-ok">unchanged</span>
            </div>
          </div>

          <div class="card-sub">
            <span>{{ grp.revisions.length }} rev{{ grp.revisions.length === 1 ? '' : 's' }}</span>
            <span> · {{ formatTs(grp.latest.collected_at) }}</span>
            <span v-if="!grp.latest.error" class="mono">
              · {{ grp.latest.line_count }}L · {{ grp.latest.sha256.slice(0, 8) }}
            </span>
          </div>

          <div v-if="grp.latest.error" class="err-line">
            <AlertTriangle :size="11" /> {{ grp.latest.error }}
          </div>

          <div v-else class="backup-actions">
            <button class="mini-btn" @click="store.openBackupDetail(grp.latest.id)">
              <FileCode2 :size="12" /> View Config
            </button>
            <button
              v-if="grp.latest.has_unsaved_changes === true"
              class="mini-btn mini-btn-warn"
              title="Compare saved startup/flash config vs live running config"
              @click="store.openUnsavedDiff(grp.latest.id)"
            >
              <AlertTriangle :size="12" /> Diff Running vs Flash
            </button>
            <button
              v-if="grp.previousValid"
              class="mini-btn"
              @click="store.openBackupDiff(grp.previousValid.id, grp.latest.id)"
            >
              <GitCompare :size="12" /> Diff vs #{{ grp.previousValid.id }}
            </button>
          </div>

          <div v-if="expandedDevice === grp.device_id && grp.revisions.length > 1" class="rev-history">
            <div v-for="(rev, rIdx) in grp.revisions.slice(0, 8)" :key="rev.id" class="rev-row">
              <span class="mono">#{{ rev.id }} · {{ formatTs(rev.collected_at) }}</span>
              <div class="rev-btns">
                <button v-if="!rev.error" class="link-btn" @click="store.openBackupDetail(rev.id)">
                  View
                </button>
                <button
                  v-if="!rev.error && rIdx > 0 && !grp.latest.error"
                  class="link-btn"
                  @click="store.openBackupDiff(rev.id, grp.latest.id)"
                >
                  Diff→Latest
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.hist-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.hist-header {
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

.tab-bar {
  display: flex;
  gap: 6px;
}

.tab-btn {
  flex: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  background: #111827;
  border: 1px solid #1e293b;
  color: #cbd5e1;
  border-radius: 7px;
  padding: 6px 8px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}
.tab-btn.active {
  background: rgba(56, 189, 248, 0.16);
  border-color: rgba(56, 189, 248, 0.5);
  color: #e0f2fe;
}

.tab-count {
  font-size: 10px;
  padding: 1px 5px;
  border-radius: 999px;
  background: #1e293b;
  color: #94a3b8;
}
.tab-count.has-warn {
  background: rgba(245, 158, 11, 0.22);
  color: #fcd34d;
}

.snap-pickers {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.snap-pickers label {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: #94a3b8;
}

.snap-pickers span {
  width: 32px;
  flex-shrink: 0;
}

.snap-pickers select {
  flex: 1;
  min-width: 0;
  background: #111827;
  color: #e2e8f0;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 4px 6px;
  font-size: 11px;
}

.drift-summary {
  display: flex;
  gap: 6px;
}

.sev-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 999px;
  border: 1px solid transparent;
}

.sev-tag {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  padding: 1px 6px;
  border-radius: 999px;
  flex-shrink: 0;
}

.sev-critical {
  background: rgba(239, 68, 68, 0.16);
  border-color: rgba(239, 68, 68, 0.45);
  color: #fca5a5;
}
.sev-warning {
  background: rgba(245, 158, 11, 0.16);
  border-color: rgba(245, 158, 11, 0.45);
  color: #fcd34d;
}
.sev-info {
  background: rgba(56, 189, 248, 0.14);
  border-color: rgba(56, 189, 248, 0.4);
  color: #7dd3fc;
}
.sev-ok {
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(16, 185, 129, 0.4);
  color: #6ee7b7;
}

.ok-box {
  font-size: 12px;
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.1);
  border: 1px solid rgba(16, 185, 129, 0.35);
  border-radius: 8px;
  padding: 10px;
}

.event-list,
.backup-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.event-card,
.backup-card {
  background: #111827;
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.border-critical {
  border-left: 3px solid #ef4444;
}
.border-warning {
  border-left: 3px solid #f59e0b;
}
.border-info {
  border-left: 3px solid #38bdf8;
}

.event-top {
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

.event-detail,
.card-sub {
  font-size: 11px;
  color: #94a3b8;
  word-break: break-word;
}

.backup-run-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  background: #1d4ed8;
  color: #ffffff;
  border: none;
  border-radius: 7px;
  padding: 8px 12px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.backup-run-btn:hover:not(:disabled) {
  background: #1e40af;
}
.backup-run-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.backup-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 2px;
}

.mini-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: #1e293b;
  border: 1px solid #334155;
  color: #e2e8f0;
  border-radius: 6px;
  padding: 4px 8px;
  font-size: 11px;
  cursor: pointer;
}
.mini-btn:hover {
  border-color: #38bdf8;
  color: #bae6fd;
}

.mini-btn-warn {
  background: rgba(239, 68, 68, 0.14);
  border-color: rgba(239, 68, 68, 0.45);
  color: #fca5a5;
}
.mini-btn-warn:hover {
  border-color: #f87171;
  color: #fecaca;
}

.tag-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.err-line {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 11px;
  color: #fca5a5;
}

.rev-history {
  border-top: 1px solid #1e293b;
  margin-top: 4px;
  padding-top: 6px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.rev-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 10px;
  color: #94a3b8;
}

.rev-btns {
  display: inline-flex;
  gap: 8px;
}

.link-btn {
  background: transparent;
  border: none;
  color: #38bdf8;
  font-size: 10px;
  cursor: pointer;
  padding: 0;
}

.empty-msg {
  font-size: 12px;
  color: #64748b;
  text-align: center;
  padding: 16px 8px;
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
