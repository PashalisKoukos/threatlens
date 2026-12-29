
import ipaddress


class ThreatIntelligence:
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
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip}") from exc

        return any(
            address in network
            for network in self.blocked_networks
        )
