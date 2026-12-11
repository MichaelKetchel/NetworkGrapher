<script setup lang="ts">
import {
  Clock,
  Database,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-vue-next'
import { useTopologyStore } from '../stores/topology'
import HistoryPanel from './HistoryPanel.vue'
import NetBoxAuditPanel from './NetBoxAuditPanel.vue'
import SiteOverviewPanel from './SiteOverviewPanel.vue'

const store = useTopologyStore()

function toggleCollapse() {
  if (store.activeToolPanel) {
    store.closeToolPanel()
  } else {
    store.openToolPanel('overview')
  }
}
</script>

<template>
  <div class="workspace-sidebar">
    <nav class="activity-rail" aria-label="Workspace tools">
      <button
        type="button"
        class="rail-btn"
        :class="{ active: store.activeToolPanel === 'overview' }"
        :disabled="!store.activeSiteId"
        title="Site Overview (Warnings, HA/MLAG, VLANs & Subnets)"
        @click="store.toggleToolPanel('overview')"
      >
        <span class="rail-icon-wrap">
          <Network :size="18" />
          <span v-if="store.snapshot?.warnings.length" class="rail-badge">
            {{ store.snapshot.warnings.length }}
          </span>
        </span>
        <span class="rail-label">Overview</span>
      </button>

      <button
        type="button"
        class="rail-btn"
        :class="{ active: store.activeToolPanel === 'history' }"
        :disabled="!store.activeSiteId"
        title="View topology drift history and read-only config backups"
        @click="store.toggleToolPanel('history')"
      >
        <span class="rail-icon-wrap">
          <Clock :size="18" />
        </span>
        <span class="rail-label">History</span>
      </button>

      <button
        v-if="store.activeSite?.has_netbox"
        type="button"
        class="rail-btn"
        :class="{ active: store.activeToolPanel === 'netbox' }"
        :disabled="store.netboxLoading || !store.snapshot?.devices.length"
        title="Compare live discovered topology against NetBox (read-only)"
        @click="store.toggleToolPanel('netbox')"
      >
        <span class="rail-icon-wrap">
          <Database :size="18" />
        </span>
        <span class="rail-label">{{ store.netboxLoading ? 'Audit…' : 'NetBox' }}</span>
      </button>

      <div class="rail-spacer" />

      <button
        type="button"
        class="rail-btn rail-collapse"
        :title="store.activeToolPanel ? 'Collapse left drawer' : 'Expand left drawer'"
        @click="toggleCollapse"
      >
        <PanelLeftClose v-if="store.activeToolPanel" :size="17" />
        <PanelLeftOpen v-else :size="17" />
        <span class="rail-label">{{ store.activeToolPanel ? 'Hide' : 'Show' }}</span>
      </button>
    </nav>

    <aside v-if="store.activeToolPanel" class="tool-drawer">
      <SiteOverviewPanel v-if="store.activeToolPanel === 'overview'" />
      <HistoryPanel v-else-if="store.activeToolPanel === 'history'" />
      <NetBoxAuditPanel v-else-if="store.activeToolPanel === 'netbox'" />
    </aside>
  </div>
</template>

<style scoped>
.workspace-sidebar {
  display: flex;
  flex-shrink: 0;
  min-height: 0;
  z-index: 20;
}

.activity-rail {
  width: 62px;
  flex-shrink: 0;
  background: #0c1322;
  border-right: 1px solid #1e293b;
  display: flex;
  flex-direction: column;
  padding: 8px 4px;
  gap: 4px;
}

.rail-btn {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  width: 100%;
  padding: 9px 4px;
  background: transparent;
  border: 1px solid transparent;
  border-radius: 8px;
  color: #94a3b8;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}

.rail-btn:hover:not(:disabled) {
  background: rgba(30, 41, 59, 0.75);
  color: #e2e8f0;
}

.rail-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.rail-btn.active {
  background: rgba(56, 189, 248, 0.14);
  border-color: rgba(56, 189, 248, 0.35);
  color: #e0f2fe;
}

.rail-btn.active::before {
  content: '';
  position: absolute;
  left: -4px;
  top: 7px;
  bottom: 7px;
  width: 2px;
  border-radius: 0 2px 2px 0;
  background: #38bdf8;
}

.rail-icon-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.rail-badge {
  position: absolute;
  top: -5px;
  right: -8px;
  min-width: 15px;
  height: 15px;
  padding: 0 4px;
  border-radius: 999px;
  background: #f59e0b;
  color: #0b1120;
  font-size: 9px;
  font-weight: 700;
  line-height: 15px;
  text-align: center;
  box-shadow: 0 0 0 1.5px #0c1322;
}

.rail-label {
  font-size: 10px;
  font-weight: 600;
  line-height: 1.1;
  letter-spacing: 0.01em;
}

.rail-spacer {
  flex: 1;
}

.tool-drawer {
  width: min(350px, calc(100vw - 62px));
  flex-shrink: 0;
  background: #0f172a;
  border-right: 1px solid #1e293b;
  overflow-y: auto;
  padding: 16px;
  color: #e2e8f0;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
</style>
