import ELK from 'elkjs/lib/elk.bundled.js'
import type { LayoutDirection } from '../stores/topology'
import type { DeviceFactSheet, HaGroupInfo, NodePosition, TopologyLink } from '../types/topology'

const elk = new ELK()

export const NODE_WIDTH = 240
export const NODE_HEIGHT = 112
export const HA_GROUP_PAD_X = 20
export const HA_GROUP_PAD_TOP = 40
export const HA_GROUP_PAD_BOTTOM = 18
export const HA_MEMBER_GAP = 100
export const HA_MEMBER_GAP_LR = 44

export const CHILD_GAP_X = 24
export const CHILD_GAP_Y = 20
export const SPINE_GAP = 64
export const BLOCK_OFFSET = 52
export const SINGLE_COL_OFFSET = 28

const ROLE_TIER: Record<string, number> = {
  firewall: 1,
  router: 1,
  core_switch: 2,
  access_switch: 3,
  ap: 4,
  hypervisor: 4,
  vm: 5,
  container: 5,
  client: 5,
  unknown: 6,
}

/**
 * Compute hierarchical tier/rank for every device using role + BFS hop distance
 * from top-tier infrastructure (firewalls/routers/spines).
 * Lower rank = closer to the upstream edge (top in TB, left in LR).
 */
export function computeNodeRanks(
  devices: DeviceFactSheet[],
  links: TopologyLink[],
  haGroups: HaGroupInfo[] = []
): Map<string, number> {
  const byId = new Map(devices.map((d) => [d.id, d]))
  const adj = new Map<string, string[]>()
  for (const d of devices) adj.set(d.id, [])
  for (const l of links) {
    if (byId.has(l.source_id) && byId.has(l.target_id)) {
      adj.get(l.source_id)!.push(l.target_id)
      adj.get(l.target_id)!.push(l.source_id)
    }
  }

  const tierOf = (id: string) => ROLE_TIER[byId.get(id)?.role ?? 'unknown'] ?? 6

  const rank = new Map<string, number>()
  const queue: string[] = []
  const roots = devices.filter((d) => tierOf(d.id) <= 2)

  // Seed firewalls/routers first, then spines/core switches
  roots.sort((a, b) => tierOf(a.id) - tierOf(b.id))
  for (const r of roots) {
    rank.set(r.id, tierOf(r.id))
    queue.push(r.id)
  }

  while (queue.length > 0) {
    const cur = queue.shift()!
    const curRank = rank.get(cur)!
    for (const nxt of adj.get(cur) ?? []) {
      const nxtTier = tierOf(nxt)
      // Don't pull a firewall/spine downward if reached from a leaf
      if (nxtTier <= 2 && rank.has(nxt)) continue
      const candidate = Math.max(curRank + 1, nxtTier)
      if (!rank.has(nxt) || candidate < rank.get(nxt)!) {
        rank.set(nxt, candidate)
        queue.push(nxt)
      }
    }
  }

  for (const d of devices) {
    if (!rank.has(d.id)) {
      rank.set(d.id, tierOf(d.id) + 10)
    }
  }

  // Keep HA / MLAG / PVE cluster members on the exact same tier
  for (const grp of haGroups) {
    const visibleMembers = grp.device_ids.filter((id) => byId.has(id))
    if (visibleMembers.length < 2) continue
    const minRank = Math.min(...visibleMembers.map((id) => rank.get(id) ?? 99))
    for (const id of visibleMembers) {
      rank.set(id, minRank)
    }
  }

  // Ensure guests and discovered clients always sit one tier beyond their parent host/switch
  for (const d of devices) {
    if (
      (d.role === 'vm' || d.role === 'container' || d.role === 'client') &&
      d.parent_device_id &&
      rank.has(d.parent_device_id)
    ) {
      rank.set(d.id, (rank.get(d.parent_device_id) ?? 4) + 1)
    }
  }

  return rank
}

/**
 * Identify single-parent leaf clusters (VMs/LXCs under a hypervisor, or 4+ single-parent
 * leaf endpoints under any switch) that should be packed tightly next to their parent
 * instead of stretching ELK's bottom layer into a mile-wide line.
 */
export function identifyPackedLeafGroups(
  devices: DeviceFactSheet[],
  links: TopologyLink[],
  haGroups: HaGroupInfo[],
  ranks: Map<string, number>
): Map<string, DeviceFactSheet[]> {
  const byId = new Map(devices.map((d) => [d.id, d]))
  const inActiveGroup = new Set<string>()
  for (const grp of haGroups) {
    const visible = grp.device_ids.filter((id) => byId.has(id))
    if (visible.length >= 2) {
      visible.forEach((id) => inActiveGroup.add(id))
    }
  }

  const neighborSets = new Map<string, Set<string>>()
  for (const d of devices) neighborSets.set(d.id, new Set())
  for (const l of links) {
    if (byId.has(l.source_id) && byId.has(l.target_id) && l.source_id !== l.target_id) {
      neighborSets.get(l.source_id)!.add(l.target_id)
      neighborSets.get(l.target_id)!.add(l.source_id)
    }
  }

  const candidateLeaves = new Map<string, DeviceFactSheet[]>()
  const forcedVirtualLeaves = new Map<string, DeviceFactSheet[]>()

  for (const d of devices) {
    if (inActiveGroup.has(d.id)) continue

    // Always pack VMs / LXCs under their hypervisor and end-device clients under their switch/AP
    if (
      (d.role === 'vm' || d.role === 'container' || d.role === 'client') &&
      d.parent_device_id &&
      byId.has(d.parent_device_id)
    ) {
      const list = forcedVirtualLeaves.get(d.parent_device_id) ?? []
      list.push(d)
      forcedVirtualLeaves.set(d.parent_device_id, list)
      continue
    }

    // Also pack high-fanout single-parent leaf endpoints (e.g., 4+ APs/stubs on one switch)
    const nbrs = neighborSets.get(d.id)
    if (!nbrs || nbrs.size !== 1) continue
    const parentId = Array.from(nbrs)[0]
    if ((ranks.get(d.id) ?? 99) <= (ranks.get(parentId) ?? 0)) continue
    const list = candidateLeaves.get(parentId) ?? []
    list.push(d)
    candidateLeaves.set(parentId, list)
  }

  const packed = new Map<string, DeviceFactSheet[]>()
  const sortLeaves = (list: DeviceFactSheet[]) =>
    list.sort((a, b) => {
      const statusA = a.status === 'online' ? 0 : 1
      const statusB = b.status === 'online' ? 0 : 1
      if (statusA !== statusB) return statusA - statusB
      if (a.role === 'client' && b.role === 'client') {
        const portA = a.interfaces[0]?.parent_bridge ?? ''
        const portB = b.interfaces[0]?.parent_bridge ?? ''
        const portCmp = portA.localeCompare(portB, undefined, { numeric: true, sensitivity: 'base' })
        if (portCmp !== 0) return portCmp
      }
      const vmA = a.vmid ?? Number.MAX_SAFE_INTEGER
      const vmB = b.vmid ?? Number.MAX_SAFE_INTEGER
      if (vmA !== vmB) return vmA - vmB
      return a.hostname.localeCompare(b.hostname)
    })

  for (const [parentId, list] of forcedVirtualLeaves.entries()) {
    packed.set(parentId, sortLeaves([...list]))
  }
  for (const [parentId, list] of candidateLeaves.entries()) {
    if (list.length >= 4 || packed.has(parentId)) {
      const merged = [...(packed.get(parentId) ?? []), ...list]
      packed.set(parentId, sortLeaves(merged))
    }
  }

  return packed
}

interface ChildBlockMetrics {
  width: number
  height: number
  spined: boolean
}

function measureChildBlock(count: number, direction: LayoutDirection): ChildBlockMetrics {
  if (count <= 0) return { width: 0, height: 0, spined: false }

  if (direction === 'TB') {
    if (count <= 5) {
      return {
        width: NODE_WIDTH + SINGLE_COL_OFFSET,
        height: BLOCK_OFFSET + count * NODE_HEIGHT + (count - 1) * CHILD_GAP_Y,
        spined: false,
      }
    }
    const rows = Math.ceil(count / 2)
    return {
      width: NODE_WIDTH * 2 + SPINE_GAP,
      height: BLOCK_OFFSET + rows * NODE_HEIGHT + (rows - 1) * CHILD_GAP_Y,
      spined: true,
    }
  }

  // LR (Left-to-Right)
  if (count <= 4) {
    return {
      width: BLOCK_OFFSET + NODE_WIDTH,
      height: count * NODE_HEIGHT + (count - 1) * CHILD_GAP_Y,
      spined: false,
    }
  }
  const cols = Math.ceil(count / 2)
  return {
    width: BLOCK_OFFSET + cols * NODE_WIDTH + (cols - 1) * CHILD_GAP_X,
    height: NODE_HEIGHT * 2 + SPINE_GAP,
    spined: true,
  }
}

function placeChildBlock(
  parentPos: NodePosition,
  children: DeviceFactSheet[],
  direction: LayoutDirection,
  extraOffset: number,
  outPositions: Record<string, NodePosition>
): void {
  const count = children.length
  if (count === 0) return

  if (direction === 'TB') {
    const startY = parentPos.y + NODE_HEIGHT + extraOffset + BLOCK_OFFSET
    if (count <= 5) {
      // Single neat vertical column slightly right of a dedicated left bus spine
      const colX = Math.round(parentPos.x + SINGLE_COL_OFFSET)
      children.forEach((child, idx) => {
        outPositions[child.id] = {
          x: colX,
          y: Math.round(startY + idx * (NODE_HEIGHT + CHILD_GAP_Y)),
        }
      })
      return
    }
    // Two balanced vertical columns straddling a center spine directly under the parent
    const centerX = parentPos.x + NODE_WIDTH / 2
    const leftX = Math.round(centerX - SPINE_GAP / 2 - NODE_WIDTH)
    const rightX = Math.round(centerX + SPINE_GAP / 2)
    children.forEach((child, idx) => {
      const row = Math.floor(idx / 2)
      const isRight = idx % 2 === 1
      outPositions[child.id] = {
        x: isRight ? rightX : leftX,
        y: Math.round(startY + row * (NODE_HEIGHT + CHILD_GAP_Y)),
      }
    })
    return
  }

  // LR (Left-to-Right)
  const startX = parentPos.x + NODE_WIDTH + extraOffset + BLOCK_OFFSET
  const centerY = parentPos.y + NODE_HEIGHT / 2
  if (count <= 4) {
    // Single neat vertical stack centered beside the parent
    const totalH = count * NODE_HEIGHT + (count - 1) * CHILD_GAP_Y
    const startY = centerY - totalH / 2
    children.forEach((child, idx) => {
      outPositions[child.id] = {
        x: Math.round(startX),
        y: Math.round(startY + idx * (NODE_HEIGHT + CHILD_GAP_Y)),
      }
    })
    return
  }
  // Two balanced horizontal rows straddling a center horizontal spine to the right of the parent
  const topY = Math.round(centerY - SPINE_GAP / 2 - NODE_HEIGHT)
  const bottomY = Math.round(centerY + SPINE_GAP / 2)
  children.forEach((child, idx) => {
    const col = Math.floor(idx / 2)
    const isBottom = idx % 2 === 1
    outPositions[child.id] = {
      x: Math.round(startX + col * (NODE_WIDTH + CHILD_GAP_X)),
      y: isBottom ? bottomY : topY,
    }
  })
}

/**
 * Compute a clean hierarchical network layout in either Top-Down (`TB`) or Left-to-Right (`LR`).
 * - Collapses 2+ member HA/MLAG/PVE groups into super-nodes during ELK layout.
 * - Algorithmically packs VMs/LXCs and high-fanout single-parent leaf clusters into compact
 *   vertical stacks / center-spined 2-column (TB) or 2-row (LR) blocks right next to their parent.
 * - Orients inter-tier edges strictly upstream -> downstream and keeps same-tier peers aligned.
 */
export async function computeAutoLayout(
  devices: DeviceFactSheet[],
  links: TopologyLink[],
  haGroups: HaGroupInfo[] = [],
  direction: LayoutDirection = 'TB'
): Promise<Record<string, NodePosition>> {
  const byId = new Map(devices.map((d) => [d.id, d]))
  const ranks = computeNodeRanks(devices, links, haGroups)
  const packedByParent = identifyPackedLeafGroups(devices, links, haGroups, ranks)

  const packedChildIds = new Set<string>()
  for (const children of packedByParent.values()) {
    children.forEach((c) => packedChildIds.add(c.id))
  }

  // Map each visible non-packed device belonging to a 2+ member HA/PVE group to its super-node ID
  const deviceToSuper = new Map<string, string>()
  const activeGroups: Array<{ superId: string; members: DeviceFactSheet[]; rank: number }> = []

  for (const grp of haGroups) {
    const members = grp.device_ids
      .map((id) => byId.get(id))
      .filter((d): d is DeviceFactSheet => d !== undefined && !packedChildIds.has(d.id))
      .sort((a, b) => a.hostname.localeCompare(b.hostname))
    if (members.length < 2) continue
    const superId = `__ha_super__${grp.id}`
    for (const m of members) {
      deviceToSuper.set(m.id, superId)
    }
    const groupRank = Math.min(...members.map((m) => ranks.get(m.id) ?? 99))
    activeGroups.push({ superId, members, rank: groupRank })
  }

  interface LayoutUnit {
    id: string
    rank: number
    sortKey: string
    width: number
    height: number
    members?: DeviceFactSheet[]
    memberSlots?: number[]
  }

  const units: LayoutUnit[] = []
  for (const g of activeGroups) {
    if (direction === 'TB') {
      const memberSlots = g.members.map((m) => {
        const block = measureChildBlock((packedByParent.get(m.id) ?? []).length, 'TB')
        return Math.max(NODE_WIDTH, block.width)
      })
      const maxChildHeight = Math.max(
        0,
        ...g.members.map((m) => measureChildBlock((packedByParent.get(m.id) ?? []).length, 'TB').height)
      )
      const width =
        HA_GROUP_PAD_X * 2 +
        memberSlots.reduce((sum, w) => sum + w, 0) +
        (g.members.length - 1) * HA_MEMBER_GAP
      const height =
        HA_GROUP_PAD_TOP +
        NODE_HEIGHT +
        HA_GROUP_PAD_BOTTOM +
        (maxChildHeight > 0 ? maxChildHeight + HA_GROUP_PAD_BOTTOM : 0)
      units.push({
        id: g.superId,
        rank: g.rank,
        sortKey: g.members[0].hostname,
        width,
        height,
        members: g.members,
        memberSlots,
      })
    } else {
      // LR: stack cluster members vertically; reserve room on the right for their packed child blocks
      const memberSlots = g.members.map((m) => {
        const block = measureChildBlock((packedByParent.get(m.id) ?? []).length, 'LR')
        return Math.max(NODE_HEIGHT, block.height)
      })
      const maxChildWidth = Math.max(
        0,
        ...g.members.map((m) => measureChildBlock((packedByParent.get(m.id) ?? []).length, 'LR').width)
      )
      const width =
        HA_GROUP_PAD_X * 2 +
        NODE_WIDTH +
        (maxChildWidth > 0 ? maxChildWidth + HA_GROUP_PAD_X : 0)
      const height =
        HA_GROUP_PAD_TOP +
        HA_GROUP_PAD_BOTTOM +
        memberSlots.reduce((sum, h) => sum + h, 0) +
        (g.members.length - 1) * HA_MEMBER_GAP_LR
      units.push({
        id: g.superId,
        rank: g.rank,
        sortKey: g.members[0].hostname,
        width,
        height,
        members: g.members,
        memberSlots,
      })
    }
  }

  for (const d of devices) {
    if (deviceToSuper.has(d.id) || packedChildIds.has(d.id)) continue
    const block = measureChildBlock((packedByParent.get(d.id) ?? []).length, direction)
    const width = direction === 'TB' ? Math.max(NODE_WIDTH, block.width) : NODE_WIDTH + block.width
    const height = direction === 'TB' ? NODE_HEIGHT + block.height : Math.max(NODE_HEIGHT, block.height)
    units.push({
      id: d.id,
      rank: ranks.get(d.id) ?? 99,
      sortKey: d.hostname,
      width,
      height,
    })
  }

  units.sort((a, b) => {
    if (a.rank !== b.rank) return a.rank - b.rank
    return a.sortKey.localeCompare(b.sortKey)
  })

  const unitRank = new Map(units.map((u) => [u.id, u.rank]))
  const peerPairs: Array<[string, string]> = []
  const seenEdges = new Set<string>()
  const elkEdges: Array<{ id: string; sources: string[]; targets: string[] }> = []

  for (const l of links) {
    if (!byId.has(l.source_id) || !byId.has(l.target_id)) continue
    if (packedChildIds.has(l.source_id) || packedChildIds.has(l.target_id)) continue

    const uSrc = deviceToSuper.get(l.source_id) ?? l.source_id
    const uDst = deviceToSuper.get(l.target_id) ?? l.target_id
    if (uSrc === uDst) continue

    const rSrc = unitRank.get(uSrc) ?? 99
    const rDst = unitRank.get(uDst) ?? 99
    if (rSrc === rDst) {
      peerPairs.push([uSrc, uDst])
      continue
    }

    const [from, to] = rSrc < rDst ? [uSrc, uDst] : [uDst, uSrc]
    const edgeKey = `${from}->${to}`
    if (seenEdges.has(edgeKey)) continue
    seenEdges.add(edgeKey)
    elkEdges.push({ id: `${l.id}__${edgeKey}`, sources: [from], targets: [to] })
  }

  const graph = {
    id: 'root',
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': direction === 'LR' ? 'RIGHT' : 'DOWN',
      'elk.spacing.nodeNode': direction === 'LR' ? '72' : '95',
      'elk.layered.spacing.nodeNodeBetweenLayers': direction === 'LR' ? '150' : '145',
      'elk.layered.nodePlacement.strategy': 'BRANDES_KOEPF',
      'elk.layered.crossingMinimization.strategy': 'LAYER_SWEEP',
      'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES',
    },
    children: units.map((u) => ({
      id: u.id,
      width: u.width,
      height: u.height,
    })),
    edges: elkEdges,
  }

  const laidOut = await elk.layout(graph)
  const unitPositions: Record<string, NodePosition> = {}
  for (const child of laidOut.children ?? []) {
    unitPositions[child.id] = {
      x: Math.round(child.x ?? 0),
      y: Math.round(child.y ?? 0),
    }
  }

  // Gentle alignment so same-tier ungrouped peers sit on matching tier coordinates
  for (const [a, b] of peerPairs) {
    if (!unitPositions[a] || !unitPositions[b]) continue
    if (direction === 'TB' && Math.abs(unitPositions[a].y - unitPositions[b].y) < 40) {
      const avgY = Math.round((unitPositions[a].y + unitPositions[b].y) / 2)
      unitPositions[a].y = avgY
      unitPositions[b].y = avgY
    } else if (direction === 'LR' && Math.abs(unitPositions[a].x - unitPositions[b].x) < 40) {
      const avgX = Math.round((unitPositions[a].x + unitPositions[b].x) / 2)
      unitPositions[a].x = avgX
      unitPositions[b].x = avgX
    }
  }

  // Unpack super-nodes and place each parent's packed leaf-child block cleanly
  const positions: Record<string, NodePosition> = {}
  for (const u of units) {
    const pos = unitPositions[u.id] ?? { x: 0, y: 0 }
    if (u.members && u.memberSlots) {
      if (direction === 'TB') {
        let cursorX = pos.x + HA_GROUP_PAD_X
        u.members.forEach((m, idx) => {
          const slotW = u.memberSlots![idx]
          const mPos: NodePosition = {
            x: Math.round(cursorX + (slotW - NODE_WIDTH) / 2),
            y: Math.round(pos.y + HA_GROUP_PAD_TOP),
          }
          positions[m.id] = mPos
          const children = packedByParent.get(m.id) ?? []
          placeChildBlock(mPos, children, 'TB', HA_GROUP_PAD_BOTTOM, positions)
          cursorX += slotW + HA_MEMBER_GAP
        })
      } else {
        let cursorY = pos.y + HA_GROUP_PAD_TOP
        u.members.forEach((m, idx) => {
          const slotH = u.memberSlots![idx]
          const mPos: NodePosition = {
            x: Math.round(pos.x + HA_GROUP_PAD_X),
            y: Math.round(cursorY + (slotH - NODE_HEIGHT) / 2),
          }
          positions[m.id] = mPos
          const children = packedByParent.get(m.id) ?? []
          placeChildBlock(mPos, children, 'LR', HA_GROUP_PAD_X, positions)
          cursorY += slotH + HA_MEMBER_GAP_LR
        })
      }
    } else {
      const children = packedByParent.get(u.id) ?? []
      const pPos: NodePosition =
        direction === 'TB'
          ? { x: Math.round(pos.x + (u.width - NODE_WIDTH) / 2), y: pos.y }
          : { x: pos.x, y: Math.round(pos.y + (u.height - NODE_HEIGHT) / 2) }
      positions[u.id] = pPos
      placeChildBlock(pPos, children, direction, 0, positions)
    }
  }

  return positions
}
