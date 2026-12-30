"""Match IPv4 or IPv6 addresses against configured networks."""

import ipaddress


class ThreatIntelligence:
    """Hold parsed networks and answer whether an address matches them."""

    def __init__(self, blocked_networks: list[str] | None = None):
        self.blocked_networks = []

        for network in blocked_networks or []:
            try:
                self.blocked_networks.append(
                    ipaddress.ip_network(network, strict=False)
                )
            except ValueError as exc:
                raise ValueError(
                    f"Invalid threat intelligence network: {network}"
                ) from exc

    def is_suspicious(self, ip: str) -> bool:
        """Return whether *ip* belongs to any configured network."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip}") from exc

        return any(
            address in network
            for network in self.blocked_networks
        )
