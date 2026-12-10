"""Concurrent, fault-isolated read-only collector for a single site/project."""

from __future__ import annotations

import asyncio

from networkgrapher.config import settings
from networkgrapher.drivers.base import get_driver
from networkgrapher.models.site import DeviceTarget, SiteConfig
from networkgrapher.models.topology import DeviceFactSheet, DeviceStatus


async def _collect_device(
    target: DeviceTarget, semaphore: asyncio.Semaphore
) -> list[DeviceFactSheet]:
    async with semaphore:
        try:
            driver = get_driver(target)
            result = await driver.discover(target)
            return result if isinstance(result, list) else [result]
        except Exception as exc:  # noqa: BLE001
            return [
                DeviceFactSheet(
                    id=target.id,
                    hostname=target.hostname,
                    management_ip=target.host,
                    driver_used=target.driver,
                    role=target.role,
                    status=DeviceStatus.UNREACHABLE,
                    vendor=target.vendor or "Unknown",
                    model=target.model or "Unknown",
                    error=str(exc),
                )
            ]


async def collect_site(site: SiteConfig) -> list[DeviceFactSheet]:
    """Poll all devices in a site concurrently in strictly read-only mode."""
    semaphore = asyncio.Semaphore(settings.discovery_concurrency)
    tasks = [_collect_device(target, semaphore) for target in site.devices]
    batches = await asyncio.gather(*tasks)
    collected: list[DeviceFactSheet] = []
    for batch in batches:
        collected.extend(batch)
    return collected
