export type DeviceRole =
  | 'firewall'
  | 'router'
  | 'core_switch'
  | 'access_switch'
  | 'ap'
  | 'hypervisor'
  | 'vm'
  | 'container'
  | 'unknown'

export type DeviceStatus =
  | 'online'
  | 'degraded'
  | 'unreachable'
  | 'stopped'
  | 'discovered_neighbor'

export type LinkType = 'physical' | 'lag' | 'inferred_mac' | 'l3_gateway' | 'virtual'

export interface SiteSummary {
  id: string
  name: string
  description: string
  read_only: boolean
  device_count: number
  last_discovered_at: string | null
}

export interface InterfaceInfo {
  name: string
  description: string
  is_up: boolean
  is_enabled: boolean
  speed_mbps: number | null
  mac_address: string | null
  ip_addresses: string[]
  access_vlan: number | null
  tagged_vlans: number[]
  is_trunk: boolean
  trunk_allows_all?: boolean
  lag_member_of: string | null
  bridge_ports?: string[]
  parent_bridge?: string | null
  poe_enabled: boolean | null
  poe_watts: number | null
}

export interface LldpNeighbor {
  local_interface: string
  remote_hostname: string
  remote_interface: string
  remote_chassis_id: string | null
  remote_management_ip: string | null
}

export interface VlanInfo {
  vlan_id: number
  name: string
  interfaces: string[]
  tagged_interfaces: string[]
  untagged_interfaces: string[]
}

export interface ArpEntry {
  interface: string
  ip: string
  mac: string
}

export interface MacEntry {
  mac: string
  interface: string
  vlan_id: number | null
}

export interface RouteEntry {
  destination: string
  next_hop: string | null
  interface: string | null
  protocol: string
}

export interface DeviceFactSheet {
  id: string
  hostname: string
  management_ip: string
  driver_used: string
  role: DeviceRole
  status: DeviceStatus
  vendor: string
  model: string
  os_version: string
  serial_number: string
  uptime_seconds: number | null
  ha_group_id?: string | null
  ha_state?: string | null
  ha_peer_link?: string | null
  ha_system_id?: string | null
  parent_device_id?: string | null
  vmid?: number | null
  guest_type?: string | null
  capabilities: string[]
  interfaces: InterfaceInfo[]
  lldp_neighbors: LldpNeighbor[]
  vlans: VlanInfo[]
  arp_table: ArpEntry[]
  mac_table: MacEntry[]
  routes: RouteEntry[]
  warnings: string[]
  error: string | null
  collected_at: string
}

export interface TopologyLink {
  id: string
  source_id: string
  source_interface: string
  target_id: string
  target_interface: string
  link_type: LinkType
  speed_mbps: number | null
  member_links: number
  vlans: number[]
  vlan_mismatch: number[]
  source_only_vlans?: number[]
  target_only_vlans?: number[]
  pruned_vlans?: number[]
  is_trunk: boolean
  is_up: boolean
  discovery_source: string
}

export interface HaGroupInfo {
  id: string
  name: string
  protocol: string
  state: string
  device_ids: string[]
  peer_link_ids: string[]
}

export interface SubnetInfo {
  cidr: string
  vlan_id: number | null
  vlan_name: string
  gateway_device_ids: string[]
  device_ids: string[]
  arp_host_count: number
}

export interface VlanSummary {
  vlan_id: number
  name: string
  device_ids: string[]
  link_ids: string[]
  subnets: string[]
}

export interface NodePosition {
  x: number
  y: number
}

export interface TopologySnapshot {
  site_id: string
  site_name: string
  read_only: boolean
  collected_at: string
  devices: DeviceFactSheet[]
  links: TopologyLink[]
  ha_groups?: HaGroupInfo[]
  vlans: VlanSummary[]
  subnets: SubnetInfo[]
  positions: Record<string, NodePosition>
  hidden_node_ids: string[]
  warnings: string[]
}
