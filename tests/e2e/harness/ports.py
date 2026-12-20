"""Ephemeral TCP port allocation utilities with strict production-port exclusions."""

from __future__ import annotations

import socket

# Production MASSPORTAL Master (6277/8444), Node (8445), and Ollama (11434) ports.
FORBIDDEN_PORTS: frozenset[int] = frozenset({6277, 8444, 8445, 11434})


def allocate_distinct_ports(
    count: int,
    exclude: set[int] | None = None,
    host: str = "127.0.0.1",
) -> list[int]:
    """Allocate ``count`` distinct ephemeral loopback ports avoiding forbidden ports.

    Keeps all candidate sockets bound simultaneously until ``count`` distinct ports
    are selected, then closes them in a ``finally`` block.
    """
    if count < 1:
        raise ValueError(f"count must be >= 1, got {count}")

    blocked = set(FORBIDDEN_PORTS)
    if exclude:
        blocked.update(exclude)

    sockets: list[socket.socket] = []
    ports: list[int] = []
    seen: set[int] = set()
    max_attempts = max(64, count * 16)
    attempts = 0

    try:
        while len(ports) < count:
            attempts += 1
            if attempts > max_attempts:
                raise RuntimeError(
                    f"Unable to allocate {count} distinct free ports after {max_attempts} attempts"
                )
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind((host, 0))
                port = int(sock.getsockname()[1])
            except Exception:
                sock.close()
                raise

            if port in blocked or port in seen:
                sock.close()
                continue

            seen.add(port)
            ports.append(port)
            sockets.append(sock)
        return ports
    finally:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass


def allocate_free_port(exclude: set[int] | None = None, host: str = "127.0.0.1") -> int:
    """Allocate a single ephemeral free TCP port on ``127.0.0.1`` excluding forbidden ports."""
    return allocate_distinct_ports(1, exclude=exclude, host=host)[0]
