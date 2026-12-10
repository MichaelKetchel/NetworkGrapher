import ELK from 'elkjs/lib/elk.bundled.js'
import type { DeviceFactSheet, HaGroupInfo, NodePosition, TopologyLink } from '../types/topology'

const elk = new ELK()

export const NODE_WIDTH = 240
export const NODE_HEIGHT = 112
export const HA_GROUP_PAD_X = 20
export const HA_GROUP_PAD_TOP = 40
export const HA_GROUP_PAD_BOTTOM = 18
export const HA_MEMBER_GAP = 120

const ROLE_TIER: Record<string, number> = {
  firewall: 1,
  router: 1,
  core_switch: 2,
  access_switch: 3,
  ap: 4,
  unknown: 5,
}

/**
 * Compute hierarchical tier/rank for every device using role + BFS hop distance
 * from top-tier infrastructure (firewalls/routers/spines).
 * Lower rank = closer to the top of the network (upstream).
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

  const tierOf = (id: string) => ROLE_TIER[byId.get(id)?.role ?? 'unknown'] ?? 5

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

  // Keep HA / MLAG cluster members on the exact same tier
  for (const grp of haGroups) {
    const visibleMembers = grp.device_ids.filter((id) => byId.has(id))
    if (visibleMembers.length < 2) continue
    const minRank = Math.min(...visibleMembers.map((id) => rank.get(id) ?? 99))
    for (const id of visibleMembers) {
      rank.set(id, minRank)
    }
  }

  return rank
}

/**
 * Compute a clean top-down network hierarchy layout (Firewall -> Spine -> Leaf -> Downstream).
 * - Collapses 2+ member HA/MLAG groups into side-by-side super-nodes during ELK layout so pairs
 *   stay visually grouped with zero overlap and plenty of room for peer-link labels.
 * - Orients parent->child edges strictly from lower rank to higher rank.
 * - Excludes same-rank peer edges from ELK's vertical layering so peers stay side-by-side.
 */
export async function computeAutoLayout(
  devices: DeviceFactSheet[],
  links: TopologyLink[],
  haGroups: HaGroupInfo[] = []
): Promise<Record<string, NodePosition>> {
  const byId = new Map(devices.map((d) => [d.id, d]))
  const ranks = computeNodeRanks(devices, links, haGroups)

  // Map each visible device that belongs to a 2+ member HA group to its super-node ID
  const deviceToSuper = new Map<string, string>()
  const activeGroups: Array<{ superId: string; members: DeviceFactSheet[]; rank: number }> = []

  for (const grp of haGroups) {
    const members = grp.device_ids
      .map((id) => byId.get(id))
      .filter((d): d is DeviceFactSheet => Boolean(d))
      .sort((a, b) => a.hostname.localeCompare(b.hostname))
    if (members.length < 2) continue
    const superId = `__ha_super__${grp.id}`
    for (const m of members) {
      deviceToSuper.set(m.id, superId)
    }
    const groupRank = Math.min(...members.map((m) => ranks.get(m.id) ?? 99))
    activeGroups.push({ superId, members, rank: groupRank })
  }

  // Build ELK nodes (individual devices + HA super-nodes)
  interface LayoutUnit {
    id: string
    rank: number
    sortKey: string
    width: number
    height: number
    members?: DeviceFactSheet[]
  }

  const units: LayoutUnit[] = []
  for (const g of activeGroups) {
    const width =
      g.members.length * NODE_WIDTH +
      (g.members.length - 1) * HA_MEMBER_GAP +
      HA_GROUP_PAD_X * 2
    const height = NODE_HEIGHT + HA_GROUP_PAD_TOP + HA_GROUP_PAD_BOTTOM
    units.push({
      id: g.superId,
      rank: g.rank,
      sortKey: g.members[0].hostname,
      width,
      height,
      members: g.members,
    })
  }

  for (const d of devices) {
    if (deviceToSuper.has(d.id)) continue
    units.push({
      id: d.id,
      rank: ranks.get(d.id) ?? 99,
      sortKey: d.hostname,
      width: NODE_WIDTH,
      height: NODE_HEIGHT,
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
    const uSrc = deviceToSuper.get(l.source_id) ?? l.source_id
    const uDst = deviceToSuper.get(l.target_id) ?? l.target_id
    if (uSrc === uDst) continue // Internal HA peer link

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
      'elk.direction': 'DOWN',
      'elk.spacing.nodeNode': '95',
      'elk.layered.spacing.nodeNodeBetweenLayers': '145',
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

  // Gentle horizontal pull so same-tier ungrouped peers sit at matching Y coordinates
  for (const [a, b] of peerPairs) {
    if (unitPositions[a] && unitPositions[b] && Math.abs(unitPositions[a].y - unitPositions[b].y) < 40) {
      const avgY = Math.round((unitPositions[a].y + unitPositions[b].y) / 2)
      unitPositions[a].y = avgY
      unitPositions[b].y = avgY
    }
  }

  // Unpack super-nodes back into absolute device positions
  const positions: Record<string, NodePosition> = {}
  for (const u of units) {
    const pos = unitPositions[u.id] ?? { x: 0, y: 0 }
    if (u.members) {
      u.members.forEach((m, idx) => {
        positions[m.id] = {
          x: Math.round(pos.x + HA_GROUP_PAD_X + idx * (NODE_WIDTH + HA_MEMBER_GAP)),
          y: Math.round(pos.y + HA_GROUP_PAD_TOP),
        }
      })
    } else {
      positions[u.id] = pos
    }
  }

  return positions
}
