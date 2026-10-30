"""Build and run the Kali toolbox container.

NET_ADMIN + /dev/net/tun are granted so the container can set up its own firewall
(and an optional VPN). The firewall then drops everything outbound except scope,
so these capabilities don't widen what the agent can reach.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from . import config
from .scope import Scope

KALI_DIR = Path(__file__).resolve().parent.parent / "kali"


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def image_exists() -> bool:
    return _run(["docker", "image", "inspect", config.KALI_IMAGE]).returncode == 0


def build_image() -> None:
    proc = subprocess.run(
        ["docker", "build", "-t", config.KALI_IMAGE, str(KALI_DIR)],
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError("docker build of the Kali image failed")


def is_running() -> bool:
    out = _run(["docker", "ps", "--filter", f"name=^{config.KALI_CONTAINER}$", "--format", "{{.Names}}"])
    return config.KALI_CONTAINER in out.stdout


def start(scope: Scope, vpn_ovpn: str | None = None, network: str | None = None) -> None:
    """(Re)start the container with the firewall built from this engagement's scope.

    `network` (or scope.raw['docker_network']) attaches the container to an existing
    Docker network so it can reach lab targets that live on it — used for local
    testing against containerised vulnerable apps.
    """
    stop()

    # Host-network mode: for a target on one of THIS machine's own networks (a VM on
    # vmnet/virbr, or the local LAN) the bridge+NAT path is unreliable, so share the
    # host's network stack and reach the target directly. The container firewall is
    # SKIPPED here on purpose — iptables in the host namespace would wreck the host's
    # own networking — so scope is enforced solely at the command level by
    # sandbox.validate_argv (binary allow-list + every IP must be in scope). Opt-in,
    # for authorized targets on your own machine only.
    if scope.raw.get("host_network"):
        cmd = [
            "docker", "run", "-d", "--name", config.KALI_CONTAINER,
            "--network", "host", "--cap-add=NET_ADMIN",
            "--entrypoint", "sleep", config.KALI_IMAGE, "infinity",
        ]
        proc = _run(cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"failed to start container (host net): {proc.stderr.strip()}")
        return

    targets = ",".join(str(n) for n in scope.targets)
    network = network or scope.raw.get("docker_network")
    cmd = [
        "docker", "run", "-d", "--name", config.KALI_CONTAINER,
        "--cap-add=NET_ADMIN",
        "--device", "/dev/net/tun",
        "-e", f"SCOPE_TARGETS={targets}",
    ]
    if network:
        cmd += ["--network", network]
    if vpn_ovpn:
        cmd += ["-v", f"{Path(vpn_ovpn).resolve()}:/vpn/engagement.ovpn:ro"]
    cmd += [config.KALI_IMAGE]
    proc = _run(cmd)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to start container: {proc.stderr.strip()}")


def stop() -> None:
    _run(["docker", "rm", "-f", config.KALI_CONTAINER])


def ensure(scope: Scope, vpn_ovpn: str | None = None) -> None:
    """Build the image if missing, then start a fresh container for this scope."""
    if not image_exists():
        build_image()
    start(scope, vpn_ovpn)
