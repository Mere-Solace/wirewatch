"""Capture interfaces, listed by the compiled extension. The only backend module that loads it."""

from ._wirewatch import default_device, list_devices

__all__ = ["default_device", "list_devices"]
