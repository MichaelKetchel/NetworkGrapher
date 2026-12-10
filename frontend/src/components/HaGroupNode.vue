<script setup lang="ts">
import { computed } from 'vue'
import { Link2 } from 'lucide-vue-next'
import type { HaGroupInfo } from '../types/topology'

const props = defineProps<{
  data: {
    group: HaGroupInfo
    dimmed: boolean
  }
}>()

const protocolLabel = computed(() => props.data.group.protocol.toUpperCase())
const isDegraded = computed(
  () => props.data.group.state !== 'active' && props.data.group.state !== 'configured'
)
</script>

<template>
  <div class="ha-group-box" :class="{ 'is-dimmed': data.dimmed, 'is-degraded': isDegraded }">
    <div class="ha-group-header">
      <span class="ha-dot" :class="isDegraded ? 'dot-warn' : 'dot-ok'" />
      <Link2 :size="11" class="ha-icon" />
      <span class="ha-proto">{{ protocolLabel }}</span>
      <span class="ha-sep">·</span>
      <span class="ha-name">{{ data.group.name }}</span>
      <span class="ha-count">({{ data.group.device_ids.length }})</span>
    </div>
  </div>
</template>

<style scoped>
.ha-group-box {
  width: 100%;
  height: 100%;
  box-sizing: border-box;
  border-radius: 14px;
  border: 1.5px dashed rgba(99, 102, 241, 0.45);
  background: rgba(30, 41, 59, 0.28);
  box-shadow: inset 0 0 24px rgba(99, 102, 241, 0.06);
  position: relative;
  transition: opacity 0.2s ease, border-color 0.2s ease;
}

.ha-group-box:hover {
  border-color: rgba(129, 140, 248, 0.72);
}

.ha-group-box.is-degraded {
  border-color: rgba(245, 158, 11, 0.5);
  background: rgba(245, 158, 11, 0.05);
}

.ha-group-box.is-dimmed {
  opacity: 0.22;
}

.ha-group-header {
  position: absolute;
  top: 9px;
  left: 12px;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.88);
  border: 1px solid rgba(99, 102, 241, 0.4);
  font-size: 10px;
  font-weight: 600;
  color: #c7d2fe;
  letter-spacing: 0.03em;
  user-select: none;
}

.ha-icon {
  color: #818cf8;
}

.ha-proto {
  color: #a5b4fc;
}

.ha-sep {
  color: #475569;
}

.ha-name {
  color: #e2e8f0;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.ha-count {
  color: #64748b;
  font-weight: 500;
}

.ha-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
}

.dot-ok {
  background: #22c55e;
  box-shadow: 0 0 6px rgba(34, 197, 94, 0.7);
}

.dot-warn {
  background: #f59e0b;
  box-shadow: 0 0 6px rgba(245, 158, 11, 0.7);
}
</style>
