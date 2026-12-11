<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Download, FileCode2, GitCompare, RefreshCw, X } from 'lucide-vue-next'
import { useTopologyStore } from '../stores/topology'

const store = useTopologyStore()
const onlyChangedRows = ref(true)
const diffMode = ref<'split' | 'unified'>('split')

watch(
  () => store.activeConfigDiff,
  (val) => {
    if (val) onlyChangedRows.value = true
  }
)

const isOpen = computed(() => Boolean(store.activeConfigViewer || store.activeConfigDiff))

const viewerLines = computed(() =>
  (store.activeConfigViewer?.config_text ?? '').split('\n')
)

const filteredDiffRows = computed(() => {
  const rows = store.activeConfigDiff?.rows ?? []
  if (!onlyChangedRows.value) return rows
  return rows.filter((r) => r.tag !== 'equal')
})

function downloadConfig() {
  const doc = store.activeConfigViewer
  if (!doc) return
  const ext = doc.format === 'xml' ? 'xml' : doc.format === 'json' ? 'json' : 'cfg'
  const blob = new Blob([doc.config_text], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${doc.hostname}-rev${doc.id}.${ext}`
  a.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <div v-if="isOpen" class="modal-backdrop" @click.self="store.closeConfigModal()">
    <div class="modal-shell">
      <!-- SINGLE CONFIG VIEWER -->
      <template v-if="store.activeConfigViewer">
        <div class="modal-head">
          <div class="head-title">
            <FileCode2 :size="16" class="accent" />
            <div>
              <h3>{{ store.activeConfigViewer.hostname }} — Backup #{{ store.activeConfigViewer.id }}</h3>
              <div class="head-sub mono">
                {{ store.activeConfigViewer.driver_used }} · {{ store.activeConfigViewer.line_count }} lines ·
                sha256:{{ store.activeConfigViewer.sha256.slice(0, 12) }}
              </div>
            </div>
          </div>
          <div class="head-actions">
            <button class="btn-modal" @click="downloadConfig">
              <Download :size="13" /> Download
            </button>
            <button class="icon-close" @click="store.closeConfigModal()">
              <X :size="16" />
            </button>
          </div>
        </div>

        <div class="code-scroll">
          <table class="code-table mono">
            <tbody>
              <tr v-for="(line, idx) in viewerLines" :key="idx">
                <td class="ln">{{ idx + 1 }}</td>
                <td class="code">{{ line }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- SIDE-BY-SIDE / UNIFIED DIFF VIEWER -->
      <template v-else-if="store.activeConfigDiff">
        <div class="modal-head">
          <div class="head-title">
            <GitCompare :size="16" class="accent" />
            <div>
              <h3>
                <template v-if="store.activeConfigDiff.from_backup.id === store.activeConfigDiff.to_backup.id">
                  {{ store.activeConfigDiff.hostname }} — Startup/Flash vs. Running (#{{ store.activeConfigDiff.to_backup.id }})
                </template>
                <template v-else>
                  {{ store.activeConfigDiff.hostname }} — Diff #{{ store.activeConfigDiff.from_backup.id }} → #{{ store.activeConfigDiff.to_backup.id }}
                </template>
              </h3>
              <div class="head-sub">
                <span class="add-stat">+{{ store.activeConfigDiff.added_lines }} added</span>
                <span> · </span>
                <span class="del-stat">-{{ store.activeConfigDiff.removed_lines }} removed</span>
                <span v-if="store.activeConfigDiff.identical"> · Identical configs</span>
              </div>
            </div>
          </div>

          <div class="head-actions">
            <button
              v-if="store.activeConfigDiff.from_backup.id === store.activeConfigDiff.to_backup.id"
              class="btn-modal"
              :disabled="store.unsavedDiffLoadingDeviceId === store.activeConfigDiff.device_id"
              title="Re-fetch live running and startup/flash config from this device (read-only)"
              @click="store.openDeviceUnsavedDiff(store.activeConfigDiff.device_id, { refresh: true })"
            >
              <RefreshCw
                :size="12"
                :class="{ spin: store.unsavedDiffLoadingDeviceId === store.activeConfigDiff.device_id }"
              />
              {{ store.unsavedDiffLoadingDeviceId === store.activeConfigDiff.device_id ? 'Refreshing…' : 'Refresh Live' }}
            </button>
            <label class="inline-check">
              <input v-model="onlyChangedRows" type="checkbox" />
              <span>Only changes</span>
            </label>
            <button
              class="btn-modal"
              @click="diffMode = diffMode === 'split' ? 'unified' : 'split'"
            >
              {{ diffMode === 'split' ? 'Unified View' : 'Side-by-Side' }}
            </button>
            <button class="icon-close" @click="store.closeConfigModal()">
              <X :size="16" />
            </button>
          </div>
        </div>

        <div class="code-scroll">
          <div v-if="store.activeConfigDiff.identical" class="identical-msg">
            {{
              store.activeConfigDiff.from_backup.id === store.activeConfigDiff.to_backup.id
                ? 'Startup/flash and running configurations are identical (no unsaved changes).'
                : 'Both backup revisions have identical configuration content (SHA-256 match).'
            }}
          </div>
          <pre v-else-if="diffMode === 'unified'" class="unified-pre mono">{{ store.activeConfigDiff.unified_diff }}</pre>
          <table v-else class="diff-table mono">
            <thead>
              <tr>
                <th class="ln">#</th>
                <th>
                  {{
                    store.activeConfigDiff.from_backup.id === store.activeConfigDiff.to_backup.id
                      ? 'Startup / Flash Config'
                      : `Backup #${store.activeConfigDiff.from_backup.id}`
                  }}
                </th>
                <th class="ln">#</th>
                <th>
                  {{
                    store.activeConfigDiff.from_backup.id === store.activeConfigDiff.to_backup.id
                      ? 'Running Config (Unsaved)'
                      : `Backup #${store.activeConfigDiff.to_backup.id}`
                  }}
                </th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(row, idx) in filteredDiffRows" :key="idx" :class="`diff-${row.tag}`">
                <td class="ln">{{ row.left_line ?? '' }}</td>
                <td class="code left-cell">{{ row.left_text }}</td>
                <td class="ln">{{ row.right_line ?? '' }}</td>
                <td class="code right-cell">{{ row.right_text }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, 0.78);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  z-index: 100;
}

.modal-shell {
  width: min(1240px, 94vw);
  height: min(86vh, 920px);
  background: #0f172a;
  border: 1px solid #334155;
  border-radius: 12px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.7);
}

.modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  background: #111827;
  border-bottom: 1px solid #1e293b;
}

.head-title {
  display: flex;
  align-items: center;
  gap: 10px;
}

.accent {
  color: #38bdf8;
}

h3 {
  margin: 0;
  font-size: 14px;
  color: #f8fafc;
}

.head-sub {
  font-size: 11px;
  color: #94a3b8;
  margin-top: 2px;
}

.add-stat {
  color: #6ee7b7;
  font-weight: 600;
}
.del-stat {
  color: #fca5a5;
  font-weight: 600;
}

.head-actions {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.inline-check {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: #cbd5e1;
  cursor: pointer;
}

.btn-modal {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: #1e293b;
  border: 1px solid #334155;
  color: #e2e8f0;
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 12px;
  cursor: pointer;
}
.btn-modal:hover {
  border-color: #38bdf8;
}

.icon-close {
  background: transparent;
  border: none;
  color: #94a3b8;
  cursor: pointer;
  padding: 4px;
  display: inline-flex;
}
.icon-close:hover {
  color: #f8fafc;
}

.code-scroll {
  flex: 1;
  overflow: auto;
  background: #0b1120;
}

.code-table,
.diff-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  line-height: 1.45;
}

.diff-table th {
  position: sticky;
  top: 0;
  background: #0f172a;
  color: #94a3b8;
  text-align: left;
  padding: 6px 8px;
  border-bottom: 1px solid #1e293b;
  font-size: 11px;
}

.ln {
  width: 48px;
  text-align: right;
  padding: 0 8px;
  color: #475569;
  user-select: none;
  border-right: 1px solid #1e293b;
  vertical-align: top;
}

.code {
  padding: 0 10px;
  white-space: pre-wrap;
  word-break: break-all;
  color: #e2e8f0;
  vertical-align: top;
}

.diff-table .left-cell {
  width: 46%;
  border-right: 1px solid #1e293b;
}
.diff-table .right-cell {
  width: 46%;
}

.diff-insert .right-cell {
  background: rgba(16, 185, 129, 0.14);
  color: #a7f3d0;
}
.diff-delete .left-cell {
  background: rgba(239, 68, 68, 0.15);
  color: #fecaca;
}
.diff-replace .left-cell {
  background: rgba(239, 68, 68, 0.14);
  color: #fecaca;
}
.diff-replace .right-cell {
  background: rgba(16, 185, 129, 0.14);
  color: #a7f3d0;
}

.unified-pre {
  margin: 0;
  padding: 12px 16px;
  font-size: 12px;
  color: #e2e8f0;
  white-space: pre-wrap;
}

.identical-msg {
  padding: 36px;
  text-align: center;
  color: #6ee7b7;
  font-size: 13px;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.btn-modal:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.spin {
  animation: ng-modal-spin 0.9s linear infinite;
}

@keyframes ng-modal-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
</style>
