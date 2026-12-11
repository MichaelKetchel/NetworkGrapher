<script setup lang="ts">
import { computed } from 'vue'
import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  getSmoothStepPath,
  type EdgeProps,
} from '@vue-flow/core'
import type { TopologyLink } from '../types/topology'

const props = defineProps<
  EdgeProps<{
    link: TopologyLink
    selected: boolean
    dimmed: boolean
    highlighted: boolean
    focused: boolean
    edgeHovered?: boolean
    routingMode: 'curved' | 'orthogonal'
    staggerOffset: number
    sourcePortLabel: string
    targetPortLabel: string
  }>
>()

const path = computed(() => {
  if (props.data?.routingMode === 'orthogonal') {
    return getSmoothStepPath({
      sourceX: props.sourceX,
      sourceY: props.sourceY,
      targetX: props.targetX,
      targetY: props.targetY,
      sourcePosition: props.sourcePosition,
      targetPosition: props.targetPosition,
      borderRadius: 14,
      offset: props.data?.staggerOffset ?? 24,
    })
  }
  return getBezierPath({
    sourceX: props.sourceX,
    sourceY: props.sourceY,
    targetX: props.targetX,
    targetY: props.targetY,
    sourcePosition: props.sourcePosition,
    targetPosition: props.targetPosition,
    curvature: 0.28,
  })
})

const speedLabel = computed(() => {
  const link = props.data?.link
  if (!link) return ''
  const speed = link.speed_mbps
  const speedText = speed
    ? speed >= 1000
      ? `${speed / 1000}G`
      : `${speed}M`
    : ''
  if (link.link_type === 'lag') {
    return `${link.member_links}× LAG ${speedText}`.trim()
  }
  if (link.link_type === 'inferred_mac') {
    return `${speedText} (MAC)`.trim()
  }
  if (link.link_type === 'virtual') {
    const bridgeLabel = /^vmbr|^ovs/i.test(link.target_interface)
      ? link.target_interface
      : link.source_interface
    const vlanPart =
      link.vlans.length === 1
        ? ` · V${link.vlans[0]}`
        : link.vlans.length > 1
          ? ` · ${link.vlans.length}V`
          : ''
    return `${bridgeLabel}${vlanPart}`
  }
  if (link.link_type === 'client') {
    const portLabel = shortPort(link.source_interface)
    const vlanPart =
      link.vlans.length === 1
        ? ` · V${link.vlans[0]}`
        : link.vlans.length > 1
          ? ` · ${link.vlans.length}V`
          : ''
    return `${portLabel}${vlanPart}`
  }
  return speedText || link.source_interface
})

const SHORT_MEDIA_LABELS: Record<string, string> = {
  dac: 'DAC',
  fiber: 'Fiber',
  rj45: 'RJ45',
  sfp: 'SFP',
  wifi: 'Wi-Fi',
}

const mediaTag = computed(() => {
  const mt = props.data?.link.media_type
  return mt ? (SHORT_MEDIA_LABELS[mt] ?? null) : null
})

const hasMismatch = computed(() => (props.data?.link.vlan_mismatch.length ?? 0) > 0)

const speedColor = computed(() => {
  if (props.data?.link.link_type === 'virtual') return '#a78bfa'
  if (props.data?.link.link_type === 'client') return '#f472b6'
  const speed = props.data?.link.speed_mbps ?? 0
  if (speed >= 100000) return '#6366f1' // 100G+ core / MLAG (indigo)
  if (speed >= 10000) return '#14b8a6' // 10G–40G uplink/access (teal)
  return '#64748b' // 1G / management (slate)
})

const edgeStyle = computed(() => {
  const link = props.data?.link
  const dimmed = props.data?.dimmed
  const highlighted = props.data?.highlighted
  const selected = props.data?.selected
  const focused = props.data?.focused

  const speed = link?.speed_mbps ?? 0
  let stroke = speedColor.value
  let strokeWidth =
    link?.link_type === 'client'
      ? 1.4
      : speed >= 100000
        ? 3.2
        : speed >= 10000
          ? 2.2
          : 1.6

  if (hasMismatch.value) {
    stroke = '#f59e0b'
  }
  if (focused) {
    strokeWidth += 1
  }
  if (highlighted) {
    stroke = '#38bdf8'
    strokeWidth = 3.6
  }
  if (selected) {
    stroke = '#60a5fa'
    strokeWidth = 4
  }

  return {
    stroke,
    strokeWidth,
    strokeDasharray:
      link?.link_type === 'inferred_mac'
        ? '6 4'
        : link?.link_type === 'virtual'
          ? '3 4'
          : link?.link_type === 'client'
            ? '2 4'
            : undefined,
    opacity: dimmed ? 0.14 : 1,
    transition: 'opacity 0.15s ease, stroke-width 0.15s ease',
  }
})

const showPortDetail = computed(() => {
  if (props.data?.link.link_type === 'client') return false
  return Boolean(props.data?.selected || props.data?.focused)
})

const showBadge = computed(() => {
  const lt = props.data?.link.link_type
  if (lt === 'client') {
    // Only show a client link badge on direct edge hover or link selection so hovering an AP/switch
    // with 15+ clients never covers the packed client grid with overlapping labels.
    return Boolean(props.data?.selected || props.data?.edgeHovered)
  }
  if (lt === 'virtual') {
    return Boolean(props.data?.selected || props.data?.focused || props.data?.highlighted)
  }
  return true
})

function shortPort(name: string): string {
  return name.replace(/^Ethernet/i, 'Et').replace(/^Port-Channel/i, 'Po')
}
</script>

<template>
  <BaseEdge :id="id" :path="path[0]" :style="edgeStyle" />
  <EdgeLabelRenderer v-if="showBadge">
    <div
      class="edge-badge"
      :class="{
        'is-dimmed': data?.dimmed,
        'is-highlighted': data?.highlighted,
        'is-selected': data?.selected,
        'is-focused': data?.focused,
        'is-mismatch': hasMismatch,
      }"
      :style="{
        transform: `translate(-50%, -50%) translate(${path[1]}px, ${path[2]}px)`,
      }"
    >
      <span class="speed-dot" :style="{ background: speedColor }" />
      <span>{{ speedLabel }}</span>
      <span
        v-if="mediaTag"
        class="media-hint"
        :title="data?.link.media_detail || mediaTag"
      >
        · {{ mediaTag }}
      </span>
      <span v-if="showPortDetail && data?.sourcePortLabel" class="port-hint">
        {{ shortPort(data.sourcePortLabel) }} ↔ {{ shortPort(data.targetPortLabel) }}
      </span>
      <span v-if="hasMismatch" class="mismatch-flag" title="VLAN trunk mismatch">!</span>
    </div>
  </EdgeLabelRenderer>
</template>

<style scoped>
.edge-badge {
  position: absolute;
  pointer-events: all;
  background: rgba(15, 23, 42, 0.92);
  border: 1px solid #334155;
  color: #cbd5e1;
  font-size: 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  padding: 2px 6px;
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  cursor: pointer;
  transition: opacity 0.15s ease, border-color 0.15s ease, background 0.15s ease;
  white-space: nowrap;
}

.speed-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  flex-shrink: 0;
}

.port-hint {
  color: #93c5fd;
  border-left: 1px solid #334155;
  padding-left: 5px;
}

.media-hint {
  color: #7dd3fc;
  font-weight: 600;
}

.edge-badge.is-dimmed {
  opacity: 0.12;
  pointer-events: none;
}

.edge-badge.is-focused {
  border-color: #94a3b8;
  background: #1e293b;
  color: #f8fafc;
  z-index: 20;
}

.edge-badge.is-highlighted {
  border-color: #38bdf8;
  color: #e0f2fe;
}

.edge-badge.is-selected {
  border-color: #60a5fa;
  background: #1e293b;
  z-index: 25;
}

.edge-badge.is-mismatch {
  border-color: #f59e0b;
  color: #fde68a;
}

.mismatch-flag {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 14px;
  height: 14px;
  border-radius: 999px;
  background: #f59e0b;
  color: #0f172a;
  font-weight: 800;
  font-size: 10px;
}
</style>
