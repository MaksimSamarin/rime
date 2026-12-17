# Rime 0.11.0

## Install a new node through an existing entry

The node wizard can now install a fresh exit even when the panel cannot
reach its SSH port directly. Choose an active entry, provide separate SSH
credentials for the entry and exit, and verify the exit fingerprint.

- Review the VPN and management port map before installation.
- Use the entry for SSH, file transfers, VPN checks and Xray management.
  SSH forwarding for installation ends when the connection closes.
- Publish the node and its routed subscription only after the data path and
  required management services have passed verification.
- Preserve existing rules on a shared entry when an installation fails.

Direct installation remains the default. The exit still needs outbound
HTTPS to the panel. See [the tunnel guide](TUNNELS.md) for requirements.
