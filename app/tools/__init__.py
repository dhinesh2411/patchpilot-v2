"""Tool registry assembly: all tools are real integrations (no demo/simulated tools)."""
from __future__ import annotations

from ..config import AppConfig
from .base import ToolRegistry
from .ci import build_ci_tools
from .discovery import build_discovery_tools
from .docker_tools import build_docker_tools
from .graph_tools import build_graph_tools
from .http_tools import build_http_tools
from .k8s_tools import build_k8s_tools
from .linux_patch import build_linux_tools
from .platforms import build_platform_tools
from .scanner import build_scanner_tools
from .ssh import SSHTransport, build_ssh_tools
from .windows_patch import build_windows_tools
from .winrm import WinRMTransport, build_winrm_tools


def build_registry(config: AppConfig, *, ssh_transport: SSHTransport | None = None,
                   winrm_transport: WinRMTransport | None = None) -> ToolRegistry:
    ssh_t = ssh_transport or SSHTransport(config)
    winrm_t = winrm_transport or WinRMTransport(config)
    reg = ToolRegistry()
    specs = []
    specs += build_ssh_tools(config, ssh_t)
    specs += build_winrm_tools(config, winrm_t)
    specs += build_discovery_tools(config, ssh_t, winrm_t)
    specs += build_scanner_tools(config, ssh_t)
    specs += build_platform_tools(config)
    specs += build_linux_tools(config, ssh_t)
    specs += build_windows_tools(config, winrm_t)
    specs += build_docker_tools(config, ssh_t)
    specs += build_k8s_tools(config, ssh_t)
    specs += build_http_tools(config)
    specs += build_graph_tools(config)
    specs += build_ci_tools(config)
    for spec in specs:
        reg.register(spec)
    return reg
