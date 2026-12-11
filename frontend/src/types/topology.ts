export type DeviceRole =
  | 'firewall'
  | 'router'
  | 'core_switch'
  | 'access_switch'
  | 'ap'
  | 'hypervisor'
  | 'vm'
  | 'container'
  | 'client'
  | 'unknown'

export type DeviceStatus =
  | 'online'
  | 'degraded'
  | 'unreachable'
  | 'stopped'
  | 'discovered_neighbor'

export type LinkType = 'physical' | 'lag' | 'inferred_mac' | 'l3_gateway' | 'virtual' | 'client'

export interface SiteSummary {
  id: string
  name: string
  description: string
  read_only: boolean
  device_count: number
  last_discovered_at: string | null
  has_netbox?: boolean
}

export interface InterfaceInfo {
  name: string
  description: string
  is_up: boolean
  is_enabled: boolean
  speed_mbps: number | null
  media_type?: string | null
  media_detail?: string | null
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
  rx_bytes?: number | null
  tx_bytes?: number | null
  rx_packets?: number | null
  tx_packets?: number | null
  rx_errors?: number | null
  tx_errors?: number | null
  rx_drops?: number | null
  tx_drops?: number | null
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
  hostname?: string | null
  vendor?: string | null
}

export interface DhcpLease {
  mac: string
  ip: string
  hostname: string
  interface: string
  state: string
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

export interface WirelessRadioInfo {
  name: string
  up: boolean
  band: string | null
  channel: number | null
  htmode: string | null
  tx_power_dbm: number | null
  noise_dbm: number | null
  channel_utilization_pct: number | null
  ssids: string[]
  client_count: number
}

export interface WirelessClientInfo {
  mac: string
  ssid: string
  bssid: string | null
  interface: string
  vlan_id: number | null
  band: string | null
  channel: number | null
  wifi_standard: string | null
  signal_dbm: number | null
  noise_dbm: number | null
  snr_db: number | null
  tx_bitrate_mbps: number | null
  rx_bitrate_mbps: number | null
  inactive_ms: number | null
  connected_seconds: number | null
  is_mlo: boolean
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
  dhcp_leases?: DhcpLease[]
  mac_table: MacEntry[]
  routes: RouteEntry[]
  wireless_radios?: WirelessRadioInfo[]
  wireless_clients?: WirelessClientInfo[]
  wireless?: WirelessClientInfo | null
  has_unsaved_config?: boolean | null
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
  media_type?: string | null
  media_detail?: string | null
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

export type NetBoxAuditStatus = 'matched' | 'drifted' | 'live_only' | 'netbox_only'

export interface NetBoxFieldDiff {
  field: string
  live_value: string
  netbox_value: string
}

export interface NetBoxDeviceAudit {
  status: NetBoxAuditStatus
  match_method: string | null
  is_vm: boolean
  live_id: string | null
  live_hostname: string | null
  live_role: string | null
  live_ip: string | null
  netbox_id: number | null
  netbox_name: string | null
  netbox_url: string | null
  netbox_site: string | null
  netbox_rack: string | null
  netbox_role: string | null
  diffs: NetBoxFieldDiff[]
  missing_interfaces_in_netbox: string[]
  extra_interfaces_in_netbox: string[]
}

export interface NetBoxCableAudit {
  status: NetBoxAuditStatus
  source_device: string
  source_interface: string
  target_device: string
  target_interface: string
  live_link_id: string | null
  discovery_source: string | null
  speed_mbps: number | null
  netbox_cable_id: number | null
  netbox_url: string | null
}

export interface NetBoxVlanAudit {
  status: NetBoxAuditStatus
  vlan_id: number
  live_name: string
  netbox_name: string
  netbox_id: number | null
  netbox_url: string | null
  live_device_count: number
  diffs: NetBoxFieldDiff[]
}

export interface NetBoxPrefixAudit {
  status: NetBoxAuditStatus
  cidr: string
  live_vlan_id: number | null
  netbox_vlan_id: number | null
  netbox_id: number | null
  netbox_url: string | null
  description: string
  diffs: NetBoxFieldDiff[]
}

export interface NetBoxCategoryCounts {
  matched: number
  drifted: number
  live_only: number
  netbox_only: number
}

export interface NetBoxAuditSummary {
  devices: NetBoxCategoryCounts
  vms: NetBoxCategoryCounts
  cables: NetBoxCategoryCounts
  vlans: NetBoxCategoryCounts
  prefixes: NetBoxCategoryCounts
}

export interface NetBoxAuditReport {
  site_id: string
  site_name: string
  netbox_version: string
  site_filter: string | null
  read_only: boolean
  audited_at: string
  summary: NetBoxAuditSummary
  devices: NetBoxDeviceAudit[]
  vms: NetBoxDeviceAudit[]
  cables: NetBoxCableAudit[]
  vlans: NetBoxVlanAudit[]
  prefixes: NetBoxPrefixAudit[]
  warnings: string[]
}

export type DriftSeverity = 'critical' | 'warning' | 'info'
export type DriftCategory = 'device' | 'link' | 'vlan' | 'subnet'

export interface SnapshotSummary {
  id: number
  site_id: string
  collected_at: string
  device_count: number
  link_count: number
  vlan_count: number
  warning_count: number
}

export interface DriftEvent {
  severity: DriftSeverity
  category: DriftCategory
  kind: string
  entity_id: string | null
  title: string
  detail: string
  before: string | null
  after: string | null
}

export interface DriftCounts {
  critical: number
  warning: number
  info: number
  total: number
}

export interface TopologyDriftReport {
  site_id: string
  site_name: string
  from_snapshot_id: number | null
  from_collected_at: string | null
  to_snapshot_id: number | null
  to_collected_at: string | null
  has_baseline: boolean
  counts: DriftCounts
  events: DriftEvent[]
}

export interface ConfigBackupSummary {
  id: number
  site_id: string
  device_id: string
  hostname: string
  driver_used: string
  collected_at: string
  sha256: string
  line_count: number
  byte_size: number
  changed: boolean
  has_unsaved_changes?: boolean | null
  format: string
  error: string | null
}

export interface ConfigBackupDetail extends ConfigBackupSummary {
  config_text: string
  startup_config_text?: string
}

export interface ConfigBackupRunResult {
  site_id: string
  site_name: string
  read_only: boolean
  collected_at: string
  total_devices: number
  succeeded: number
  changed: number
  unchanged: number
  unsaved?: number
  failed: number
  backups: ConfigBackupSummary[]
}

export interface DiffRow {
  tag: 'equal' | 'insert' | 'delete' | 'replace'
  left_line: number | null
  left_text: string
  right_line: number | null
  right_text: string
}

export interface ConfigDiffReport {
  site_id: string
  device_id: string
  hostname: string
  from_backup: ConfigBackupSummary
  to_backup: ConfigBackupSummary
  identical: boolean
  added_lines: number
  removed_lines: number
  unified_diff: string
  rows: DiffRow[]
}
