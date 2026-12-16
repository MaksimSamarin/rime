# Rime 0.10.0

A managed Xray node can now offer several connection profiles through the user's existing subscription. The wizard checks every selected profile before publication.

## Connections

- VLESS XHTTP supports HTTP/2, HTTP/3 and Split. Split sends uploads over HTTP/3 and downloads over HTTP/2. Keep a separate HTTP/2 option for clients without UDP connectivity.
- MASQUE CONNECT-IP supports HTTP/2 and HTTP/3 with per-user authentication. Traffic for both protocols counts toward the same Xray usage totals. Enable MASQUE only for trusted groups because the tunnel address pool permits communication between clients.
- Stable profile IDs keep variants on the same host and port distinct in compatible clients. URI encoding preserves XHTTP settings in Android clients. The link list and Xray JSON formats include the new profiles.
- Node visibility, access controls, credential rotation and transfer preserve the association between each user and the physical node.

## Console

- Select profiles and review the required TCP and UDP ports in the deployment wizard.
- The console remembers the selected light or dark theme. Narrow screens have a compact menu and improved tables and controls.

## Upgrade notes

Existing nodes and subscription URLs are preserved. The hub and the original deployment template continue to use Xray 26.6.1. New profiles use a separate Xray 26.11.9 runtime and Caddy 2.11.9. Allow space for both release images and a fresh database backup.

Install the matching signed panel release and qualified node bundle before enabling the new wizard options. Set `provision.transport_profiles_enabled` to `true` after verifying the VLESS template, management source, TLS files and probe account. See the [operator guide](https://github.com/MaksimSamarin/rime/blob/v0.10.0/docs/TRANSPORT_PROFILES.md). Older clients may ignore MASQUE. Test the actual client before switching users.
