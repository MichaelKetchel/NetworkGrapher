"""Device driver protocol and registry (strictly read-only in Phase 1)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import DeviceFactSheet


class ReadOnlyViolationError(RuntimeError):
    """Raised if any code path attempts a write operation while read-only mode is active."""


@runtime_checkable
class DiscoveryDriver(Protocol):
    """Vendor-agnostic read-only discovery interface."""

    name: str

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet | list[DeviceFactSheet]:
        """Collect normalized read-only facts from `target` without modifying device state."""
        ...


def get_driver(target: DeviceTarget) -> DiscoveryDriver:
    """Instantiate the appropriate read-only driver for a device target."""
    from networkgrapher.drivers.arista_ssh_driver import AristaSshDriver
    from networkgrapher.drivers.demo_driver import DemoDriver
    from networkgrapher.drivers.napalm_driver import NapalmDriver
    from networkgrapher.drivers.openwrt_driver import OpenWrtDriver
    from networkgrapher.drivers.opnsense_driver import OpnsenseDriver
    from networkgrapher.drivers.proxmox_driver import ProxmoxDriver
    from networkgrapher.drivers.ruckus_icx_driver import RuckusIcxDriver
    from networkgrapher.drivers.snmp_driver import SnmpDriver
    from networkgrapher.drivers.sonicwall_driver import SonicWallDriver
    from networkgrapher.drivers.tplink_ssh_driver import TpLinkSshDriver
    from networkgrapher.drivers.trendnet_ssh_driver import TrendnetSshDriver

    match target.driver:
        case "napalm":
            return NapalmDriver()
        case "arista_ssh":
            return AristaSshDriver()
        case "snmp":
            return SnmpDriver()
        case "sonicwall":
            return SonicWallDriver()
        case "opnsense":
            return OpnsenseDriver()
        case "ruckus_icx":
            return RuckusIcxDriver()
        case "tplink_ssh":
            return TpLinkSshDriver()
        case "trendnet_ssh":
            return TrendnetSshDriver()
        case "proxmox":
            return ProxmoxDriver()
        case "openwrt":
            return OpenWrtDriver()
        case "demo":
            return DemoDriver()
        case _:
            raise ValueError(f"Unsupported driver type: {target.driver!r}")
