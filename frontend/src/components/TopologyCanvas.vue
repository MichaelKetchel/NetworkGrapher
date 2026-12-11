<script setup lang="ts">
import { nextTick, ref, shallowRef, watch } from 'vue'
import { ConnectionMode, VueFlow, useVueFlow, type Edge, type Node } from '@vue-flow/core'
import { Background } from '@vue-flow/background'
import { Controls } from '@vue-flow/controls'
import { MiniMap } from '@vue-flow/minimap'
import {
  HA_GROUP_PAD_BOTTOM,
  HA_GROUP_PAD_TOP,
  HA_GROUP_PAD_X,
  NODE_HEIGHT,
  NODE_WIDTH,
  computeAutoLayout,
  computeNodeRanks,
  identifyPackedLeafGroups,
} from '../composables/useAutoLayout'
import { useTopologyStore } from '../stores/topology'
import type { HaGroupInfo, NodePosition } from '../types/topology'
import DeviceNode, { type HandleCounts } from './DeviceNode.vue'
import HaGroupNode from './HaGroupNode.vue'
import LinkEdge from './LinkEdge.vue'

type HandleSide = 'top' | 'bottom' | 'left' | 'right'

const store = useTopologyStore()
const { fitView, findNode } = useVueFlow()

const nodes = shallowRef<Node[]>([])
const edges = shallowRef<Edge[]>([])
const hoveredNodeId = ref<string | null>(null)
const hoveredEdgeId = ref<string | null>(null)
const livePositions = ref<Record<string, NodePosition>>({})

watch(
  () => store.snapshot,
  () => {
    livePositions.value = {}
  }
)

async function rebuildGraph(forceAutoLayout = false, persistLayout = true) {
  const snap = store.snapshot
  const devices = store.visibleDevices
  const links = store.visibleLinks
  const haGroups = snap?.ha_groups ?? []
  const direction = store.layoutDirection === 'LR' ? 'LR' : 'TB'
  if (!snap || devices.length === 0) {
    nodes.value = []
    edges.value = []
    return
  }

  let positions: Record<string, NodePosition> = { ...snap.positions, ...livePositions.value }
  const missingPositions = devices.some((d) => !positions[d.id])

  if (forceAutoLayout || missingPositions) {
    positions = await computeAutoLayout(devices, links, haGroups, direction)
    livePositions.value = { ...positions }
    if (forceAutoLayout && persistLayout) {
      await store.persistPositions(positions)
    }
  }

  const visibleIdSet = new Set(devices.map((d) => d.id))
  const absPositions: Record<string, NodePosition> = {}
  devices.forEach((device, idx) => {
    absPositions[device.id] = positions[device.id] ?? {
      x: (idx % 3) * 280,
      y: Math.floor(idx / 3) * 180,
    }
  })

  const ranks = computeNodeRanks(devices, links, haGroups)
  const packedByParent = identifyPackedLeafGroups(devices, links, haGroups, ranks)
  const packedChildParent = new Map<string, { parentId: string; siblingCount: number }>()
  for (const [parentId, children] of packedByParent.entries()) {
    for (const child of children) {
      packedChildParent.set(child.id, { parentId, siblingCount: children.length })
    }
  }
  const hlDevices = store.highlightedDeviceIds
  const hlLinks = store.highlightedLinkIds

  // Hover-to-focus: compute directly connected neighbor/link sets when hovering a node or edge
  let focusDevices: Set<string> | null = null
  let focusLinks: Set<string> | null = null
  if (!hlDevices && hoveredNodeId.value) {
    focusDevices = new Set([hoveredNodeId.value])
    focusLinks = new Set()
    for (const l of links) {
      if (l.source_id === hoveredNodeId.value || l.target_id === hoveredNodeId.value) {
        focusLinks.add(l.id)
        focusDevices.add(l.source_id)
        focusDevices.add(l.target_id)
      }
    }
  } else if (!hlDevices && hoveredEdgeId.value) {
    const hovered = links.find((l) => l.id === hoveredEdgeId.value)
    if (hovered) {
      focusLinks = new Set([hovered.id])
      focusDevices = new Set([hovered.source_id, hovered.target_id])
    }
  }

  // 1. Pre-orient every edge and bucket attachments per (node, side) so we can spread port handles
  //    in left-to-right (top/bottom) or top-to-bottom (left/right) neighbor order to avoid crossings.
  interface OrientedLink {
    link: (typeof links)[number]
    visualSource: string
    visualTarget: string
    sourceSide: HandleSide
    targetSide: HandleSide
    sourcePortLabel: string
    targetPortLabel: string
  }

  const orientedLinks: OrientedLink[] = links.map((link) => {
    const srcRank = ranks.get(link.source_id) ?? 99
    const dstRank = ranks.get(link.target_id) ?? 99
    const srcPos = absPositions[link.source_id] ?? { x: 0, y: 0 }
    const dstPos = absPositions[link.target_id] ?? { x: 0, y: 0 }

    let visualSource = link.source_id
    let visualTarget = link.target_id
    let sourceSide: HandleSide = direction === 'LR' ? 'right' : 'bottom'
    let targetSide: HandleSide = direction === 'LR' ? 'left' : 'top'
    let sourcePortLabel = link.source_interface
    let targetPortLabel = link.target_interface

    if (srcRank === dstRank) {
      if (direction === 'LR') {
        if (srcPos.y <= dstPos.y) {
          sourceSide = 'bottom'
          targetSide = 'top'
        } else {
          visualSource = link.target_id
          visualTarget = link.source_id
          sourceSide = 'bottom'
          targetSide = 'top'
          sourcePortLabel = link.target_interface
          targetPortLabel = link.source_interface
        }
      } else if (srcPos.x <= dstPos.x) {
        sourceSide = 'right'
        targetSide = 'left'
      } else {
        visualSource = link.target_id
        visualTarget = link.source_id
        sourceSide = 'right'
        targetSide = 'left'
        sourcePortLabel = link.target_interface
        targetPortLabel = link.source_interface
      }
    } else if (srcRank > dstRank) {
      visualSource = link.target_id
      visualTarget = link.source_id
      sourcePortLabel = link.target_interface
      targetPortLabel = link.source_interface
    }

    // Orient packed leaf-child links cleanly into their vertical (TB) or horizontal (LR) spine
    const packedMeta = packedChildParent.get(visualTarget)
    if (packedMeta && packedMeta.parentId === visualSource) {
      const pPos = absPositions[visualSource] ?? { x: 0, y: 0 }
      const cPos = absPositions[visualTarget] ?? { x: 0, y: 0 }
      if (direction === 'LR') {
        sourceSide = 'right'
        if (packedMeta.siblingCount <= 4) {
          targetSide = 'left'
        } else {
          const pCenterY = pPos.y + NODE_HEIGHT / 2
          const cCenterY = cPos.y + NODE_HEIGHT / 2
          targetSide = cCenterY < pCenterY ? 'bottom' : 'top'
        }
      } else {
        sourceSide = 'bottom'
        const pCenterX = pPos.x + NODE_WIDTH / 2
        const cCenterX = cPos.x + NODE_WIDTH / 2
        targetSide = cCenterX < pCenterX ? 'right' : 'left'
      }
    }

    return {
      link,
      visualSource,
      visualTarget,
      sourceSide,
      targetSide,
      sourcePortLabel,
      targetPortLabel,
    }
  })

  interface SideAttachment {
    linkIdx: number
    end: 'source' | 'target'
    otherId: string
    otherX: number
    otherY: number
    linkId: string
  }

  const sideBuckets = new Map<string, SideAttachment[]>()
  const pushBucket = (nodeId: string, side: HandleSide, att: SideAttachment) => {
    const key = `${nodeId}::${side}`
    let list = sideBuckets.get(key)
    if (!list) {
      list = []
      sideBuckets.set(key, list)
    }
    list.push(att)
  }

  orientedLinks.forEach((ol, linkIdx) => {
    const srcPos = absPositions[ol.visualSource] ?? { x: 0, y: 0 }
    const dstPos = absPositions[ol.visualTarget] ?? { x: 0, y: 0 }
    pushBucket(ol.visualSource, ol.sourceSide, {
      linkIdx,
      end: 'source',
      otherId: ol.visualTarget,
      otherX: dstPos.x,
      otherY: dstPos.y,
      linkId: ol.link.id,
    })
    pushBucket(ol.visualTarget, ol.targetSide, {
      linkIdx,
      end: 'target',
      otherId: ol.visualSource,
      otherX: srcPos.x,
      otherY: srcPos.y,
      linkId: ol.link.id,
    })
  })

  const handleCountsByDevice: Record<string, HandleCounts> = {}
  for (const d of devices) {
    handleCountsByDevice[d.id] = { top: 1, bottom: 1, left: 1, right: 1 }
  }

  const assignedSourceHandle: string[] = new Array(orientedLinks.length)
  const assignedTargetHandle: string[] = new Array(orientedLinks.length)
  const sourceSlotMeta: Array<{ slotIdx: number; total: number }> = new Array(orientedLinks.length)

  for (const [key, list] of sideBuckets.entries()) {
    const [nodeId, side] = key.split('::') as [string, HandleSide]
    const horizontal = side === 'top' || side === 'bottom'
    list.sort((a, b) => {
      const primary = horizontal ? a.otherX - b.otherX : a.otherY - b.otherY
      if (primary !== 0) return primary
      const secondary = a.otherId.localeCompare(b.otherId)
      if (secondary !== 0) return secondary
      return a.linkId.localeCompare(b.linkId)
    })

    if (handleCountsByDevice[nodeId]) {
      handleCountsByDevice[nodeId][side] = Math.max(1, list.length)
    }

    list.forEach((att, slotIdx) => {
      const handleId = `${side}-${slotIdx}`
      if (att.end === 'source') {
        assignedSourceHandle[att.linkIdx] = handleId
        sourceSlotMeta[att.linkIdx] = { slotIdx, total: list.length }
      } else {
        assignedTargetHandle[att.linkIdx] = handleId
      }
    })
  }

  // 2. Build HA / MLAG parent container nodes (must precede their children in `nodes`)
  const parentGroupByDevice = new Map<string, { groupNodeId: string; origin: NodePosition }>()
  const groupNodes: Node[] = []

  for (const grp of haGroups) {
    const visibleMembers = grp.device_ids.filter((id) => visibleIdSet.has(id))
    if (visibleMembers.length < 2) continue

    const memberRects = visibleMembers.map((id) => absPositions[id] ?? { x: 0, y: 0 })
    const minX = Math.min(...memberRects.map((p) => p.x))
    const minY = Math.min(...memberRects.map((p) => p.y))
    const maxX = Math.max(...memberRects.map((p) => p.x + NODE_WIDTH))
    const maxY = Math.max(...memberRects.map((p) => p.y + NODE_HEIGHT))

    const gx = Math.round(minX - HA_GROUP_PAD_X)
    const gy = Math.round(minY - HA_GROUP_PAD_TOP)
    const gw = Math.round(maxX - minX + HA_GROUP_PAD_X * 2)
    const gh = Math.round(maxY - minY + HA_GROUP_PAD_TOP + HA_GROUP_PAD_BOTTOM)
    const groupNodeId = `ha-group:${grp.id}`

    for (const id of visibleMembers) {
      parentGroupByDevice.set(id, { groupNodeId, origin: { x: gx, y: gy } })
    }

    const groupDimmed = hlDevices
      ? visibleMembers.every((id) => !hlDevices.has(id))
      : focusDevices
        ? visibleMembers.every((id) => !focusDevices.has(id))
        : false

    groupNodes.push({
      id: groupNodeId,
      type: 'ha-group',
      position: { x: gx, y: gy },
      style: { width: `${gw}px`, height: `${gh}px` },
      zIndex: -1,
      selectable: false,
      data: {
        group: grp,
        dimmed: groupDimmed,
      },
    })
  }

  const deviceNodes: Node[] = devices.map((device) => {
    const isHighlighted = hlDevices ? hlDevices.has(device.id) : false
    const isDimmed = hlDevices
      ? !hlDevices.has(device.id)
      : focusDevices
        ? !focusDevices.has(device.id)
        : false
    const absPos = absPositions[device.id]
    const parent = parentGroupByDevice.get(device.id)

    return {
      id: device.id,
      type: 'device',
      parentNode: parent?.groupNodeId,
      position: parent
        ? { x: Math.round(absPos.x - parent.origin.x), y: Math.round(absPos.y - parent.origin.y) }
        : absPos,
      data: {
        device,
        selected: store.selectedDeviceId === device.id,
        highlighted: isHighlighted,
        dimmed: isDimmed,
        handleCounts: handleCountsByDevice[device.id],
        hostedGuestCount: (store.hostedGuestsByDevice[device.id] ?? []).length,
        attachedClientCount: (store.attachedClientsByDevice[device.id] ?? []).length,
      },
    }
  })

  nodes.value = [...groupNodes, ...deviceNodes]

  edges.value = orientedLinks.map((ol, idx) => {
    const { link } = ol
    const highlighted = hlLinks ? hlLinks.has(link.id) : false
    const focused = focusLinks ? focusLinks.has(link.id) : false
    const dimmed = hlLinks
      ? !hlLinks.has(link.id)
      : focusLinks
        ? !focusLinks.has(link.id)
        : false

    // Symmetric PCB-style fanout offset for orthogonal routing: outer cables turn earlier,
    // inner cables drop deeper so parallel trunk bundles never cross each other.
    const slotInfo = sourceSlotMeta[idx] ?? { slotIdx: 0, total: 1 }
    const distFromEdge = Math.min(slotInfo.slotIdx, slotInfo.total - 1 - slotInfo.slotIdx)
    const isPackedEdge = Boolean(packedChildParent.get(ol.visualTarget)?.parentId === ol.visualSource)
    const staggerOffset = isPackedEdge ? 18 : 22 + distFromEdge * 18

    return {
      id: link.id,
      type: 'link',
      source: ol.visualSource,
      target: ol.visualTarget,
      sourceHandle: assignedSourceHandle[idx] ?? `${ol.sourceSide}-0`,
      targetHandle: assignedTargetHandle[idx] ?? `${ol.targetSide}-0`,
      animated: highlighted,
      data: {
        link,
        selected: store.selectedLinkId === link.id,
        highlighted,
        focused,
        edgeHovered: hoveredEdgeId.value === link.id,
        dimmed,
        routingMode: store.edgeRoutingMode,
        staggerOffset,
        sourcePortLabel: ol.sourcePortLabel,
        targetPortLabel: ol.targetPortLabel,
      },
    }
  })

  if (forceAutoLayout || missingPositions) {
    await nextTick()
    fitView({ padding: 0.16, duration: 250 })
  }
}

watch(
  () => [
    store.snapshot,
    store.selectedVlanId,
    store.selectedSubnetCidr,
    store.selectedDeviceId,
    store.selectedLinkId,
    store.showInferredLinks,
    store.edgeRoutingMode,
    hoveredNodeId.value,
    hoveredEdgeId.value,
  ],
  () => {
    void rebuildGraph(false)
  },
  { immediate: true }
)

watch(
  () => store.layoutDirection,
  () => {
    void rebuildGraph(true)
  }
)

watch(
  () => [store.hideUnnamedEndpoints, store.hiddenNodeIds.join(',')],
  () => {
    void rebuildGraph(true)
  }
)

watch(
  () => [store.showHypervisors, store.showGuests, store.showClients],
  async () => {
    await rebuildGraph(true, false)
    await nextTick()
    fitView({ padding: 0.16, duration: 250 })
  }
)

function handleNodeClick({ node }: { node: Node }) {
  if (node.type === 'ha-group') return
  store.selectDevice(node.id)
}

function handleEdgeClick({ edge }: { edge: Edge }) {
  store.selectLink(edge.id)
}

function handlePaneClick() {
  store.clearSelection()
}

async function handleNodeDragStop({ node }: { node: Node }) {
  const updates: Record<string, NodePosition> = {}

  if (node.type === 'ha-group') {
    const group = node.data?.group as HaGroupInfo | undefined
    for (const memberId of group?.device_ids ?? []) {
      const child = findNode(memberId)
      if (!child) continue
      updates[memberId] = {
        x: Math.round(node.position.x + child.position.x),
        y: Math.round(node.position.y + child.position.y),
      }
    }
  } else if (node.parentNode) {
    const parent = findNode(node.parentNode)
    updates[node.id] = {
      x: Math.round((parent?.position.x ?? 0) + node.position.x),
      y: Math.round((parent?.position.y ?? 0) + node.position.y),
    }
  } else {
    updates[node.id] = {
      x: Math.round(node.position.x),
      y: Math.round(node.position.y),
    }
  }

  if (Object.keys(updates).length > 0) {
    livePositions.value = { ...livePositions.value, ...updates }
    await store.persistPositions(updates)
    await rebuildGraph(false)
  }
}

function handleNodeMouseEnter({ node }: { node: Node }) {
  if (node.type === 'ha-group') return
  hoveredNodeId.value = node.id
}

function handleNodeMouseLeave() {
  hoveredNodeId.value = null
}

function handleEdgeMouseEnter({ edge }: { edge: Edge }) {
  hoveredEdgeId.value = edge.id
}

function handleEdgeMouseLeave() {
  hoveredEdgeId.value = null
}

defineExpose({
  runAutoLayout: () => rebuildGraph(true),
})
</script>

<template>
  <div class="canvas-wrapper">
    <VueFlow
      v-model:nodes="nodes"
      v-model:edges="edges"
      :connection-mode="ConnectionMode.Loose"
      :default-viewport="{ zoom: 0.9, x: 40, y: 40 }"
      :min-zoom="0.2"
      :max-zoom="2.2"
      fit-view-on-init
      @node-click="handleNodeClick"
      @edge-click="handleEdgeClick"
      @pane-click="handlePaneClick"
      @node-drag-stop="handleNodeDragStop"
      @node-mouse-enter="handleNodeMouseEnter"
      @node-mouse-leave="handleNodeMouseLeave"
      @edge-mouse-enter="handleEdgeMouseEnter"
      @edge-mouse-leave="handleEdgeMouseLeave"
    >
      <template #node-ha-group="nodeProps">
        <HaGroupNode :data="nodeProps.data" />
      </template>

      <template #node-device="nodeProps">
        <DeviceNode :id="nodeProps.id" :data="nodeProps.data" />
      </template>

      <template #edge-link="edgeProps">
        <LinkEdge v-bind="edgeProps" />
      </template>

      <Background pattern-color="#1e293b" :gap="22" />
      <Controls position="bottom-left" />
      <MiniMap position="bottom-right" node-color="#334155" mask-color="rgba(15, 23, 42, 0.7)" />
    </VueFlow>

    <div class="legend-bar">
      <span class="legend-item"><span class="swatch" style="background: #6366f1" /> 100G+</span>
      <span class="legend-item"><span class="swatch" style="background: #14b8a6" /> 10G–40G</span>
      <span class="legend-item"><span class="swatch" style="background: #64748b" /> 1G</span>
      <span class="legend-item"><span class="swatch" style="background: #f59e0b" /> VLAN mismatch</span>
      <span class="legend-item"><span class="swatch swatch-dash" /> MAC-inferred</span>
      <span v-if="store.hypervisorCount > 0" class="legend-item">
        <span class="swatch swatch-virtual" /> Virtual bridge
      </span>
      <span v-if="store.clientCount > 0 && store.showClients" class="legend-item">
        <span class="swatch swatch-client" /> Client
      </span>
    </div>

    <div v-if="store.snapshot && store.snapshot.devices.length === 0" class="empty-overlay">
      <div class="empty-card">
        <h3>No topology snapshot for "{{ store.snapshot.site_name }}" yet</h3>
        <p>
          Click <strong>Discover (Read-Only)</strong> in the toolbar to poll devices in
          <code>sites/{{ store.snapshot.site_id }}.yaml</code>.
        </p>
      </div>
    </div>
  </div>
</template>

<style scoped>
.canvas-wrapper {
  position: relative;
  flex: 1;
  min-width: 0;
  height: 100%;
  background: #0b1120;
}

.legend-bar {
  position: absolute;
  top: 12px;
  left: 12px;
  display: inline-flex;
  align-items: center;
  gap: 12px;
  background: rgba(15, 23, 42, 0.88);
  border: 1px solid #1e293b;
  border-radius: 8px;
  padding: 5px 10px;
  font-size: 11px;
  color: #94a3b8;
  pointer-events: none;
  z-index: 10;
}

.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.swatch {
  width: 14px;
  height: 3px;
  border-radius: 2px;
}

.swatch-dash {
  background: repeating-linear-gradient(
    to right,
    #94a3b8 0,
    #94a3b8 4px,
    transparent 4px,
    transparent 7px
  );
}

.swatch-virtual {
  background: repeating-linear-gradient(
    to right,
    #a78bfa 0,
    #a78bfa 3px,
    transparent 3px,
    transparent 6px
  );
}

.swatch-client {
  background: repeating-linear-gradient(
    to right,
    #f472b6 0,
    #f472b6 2px,
    transparent 2px,
    transparent 5px
  );
}

.empty-overlay {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  pointer-events: none;
}

.empty-card {
  background: #111827;
  border: 1px solid #334155;
  border-radius: 12px;
  padding: 24px 28px;
  max-width: 440px;
  text-align: center;
  color: #cbd5e1;
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5);
}

.empty-card h3 {
  margin: 0 0 8px;
  color: #f8fafc;
  font-size: 16px;
}

.empty-card p {
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
}

.empty-card code {
  background: #1e293b;
  padding: 2px 6px;
  border-radius: 4px;
  color: #93c5fd;
}
</style>
