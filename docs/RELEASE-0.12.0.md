# Rime 0.12.0

## Automatic IP updates for managed nodes

When a server keeps its identity and changes its public IPv4, Rime can follow
its DNS record and update management and same-domain proxy addresses. Clients
keep their existing subscription links.

The panel waits for two consistent observations, verifies the pinned Xray
certificate or Hysteria2 SSH key and checks DNS again before saving. No login
credentials are sent to a candidate during verification. The panel records
changes and rejected identity checks in fleet events.

Enable `provision.dns_sync_enabled` in the private fleet configuration.
The option defaults to off. Tunnelled nodes keep their separate routing
rules. See [the configuration guide](NATIVE-SECURITY.md#following-a-public-dns-address).
