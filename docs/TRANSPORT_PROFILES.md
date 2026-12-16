# Managed XHTTP and MASQUE profiles

A managed Xray node can expose up to five choices under each existing subscription URL. Select the new profile option in the deployment wizard, choose the transports and review the port plan. Existing gRPC, REALITY and Hysteria2 profiles keep their current runtimes and URLs.

| Profile identifier | Uplink | Downlink | Public port by default |
|---|---|---|---|
| `xhttp-h2` | HTTP/2 stream-up | HTTP/2 | TCP 443 |
| `xhttp-h3` | HTTP/3 packet-up | HTTP/3 | UDP 443 |
| `xhttp-split` | HTTP/3 packet-up | HTTP/2 | UDP and TCP 443 |
| `masque-h2` | HTTP/2 CONNECT-IP | HTTP/2 | TCP 8443 |
| `masque-h3` | HTTP/3 CONNECT-IP | HTTP/3 | UDP 8443 |

Split requires both transports. It does not automatically fall back to TCP when UDP is unavailable. Clients that rely on HTTP/2 need a separate H2 profile. The external network and any provider firewall must allow the ports in the plan.

## Operator setup

1. Build the panel and its matching Linux amd64 `node-source` image from this revision. Export the node with `python scripts/export_node.py --image IMAGE --output OUTPUT`. Check the bundle digest and the transport versions in the manifest before replacing the wizard's pinned image and bundle together. Keep the previous image, configuration and a consistent database backup for rollback.
2. Keep the existing `provision.vless_template` with a real VLESS inbound tag, controller certificate, service and API ports and a pinned image. Use the existing `control_source` policy for management. Provide the node domain, its matching certificate chain and private key through the existing wizard or operator settings. Caddy uses the supplied files. Certificate renewal remains an operator task.
3. Set `transport_profiles_enabled` to `true` in the private `provision` section. Supply `probe_username` for an active test user that can reach the node, with access to the source VLESS inbound. The profile probe uses `/opt/rime-transports/xray` by default. An operator can set `transport_probe_binary` to a compatible, pinned build. This selection is separate from the original `client_probe_xray_binary` for legacy nodes.
4. Review `GET /api/fleet/provision/options`. A false profile flag means the feature is disabled or the template, probe account setting or probe executable is missing. The installer rejects images without the matching transports and authenticated management labels. Preview the plan, validate the SSH host key and wait for all selected payload checks before publication.
5. Test the original subscription with a compatible client, including upload, download, UDP, reconnection and account revocation. Check the node's usage and a second account. Use the existing node visibility control to withdraw the new profiles from subscriptions. Hiding an entry alone does not revoke cached credentials.

The existing preflight request carries `protocol: "vless"` to select the native controller. New fields are additive. This example shows only the profile fields.

```json
{
  "protocol": "vless",
  "vpn_port": 443,
  "masque_port": 8443,
  "transport_profiles": ["xhttp-h2", "xhttp-h3", "xhttp-split", "masque-h2", "masque-h3"]
}
```

For MASQUE alone set both numeric fields to the MASQUE port. Combined XHTTP and MASQUE deployments require distinct port numbers. Transfer reads the existing profiles from the managed record and encrypted recovery data. The installer refuses incomplete recovery data. Do not select new transports during transfer.

## Subscription and account model

- The link list uses standard VLESS XHTTP fields and MASQUE over TLS. The opaque `rimeId` query parameter identifies each variant within one subscription. It stays stable across reordering, user credential rotation and a move of the same managed node. Treat all links, including the encoded Authorization header, as credentials. Never log them.
- Explicit Xray JSON subscriptions also include these outbounds. Clients must support the transport and authentication fields. The existing sing-box and Clash converters retain their prior output. They do not advertise these new variants.
- Both protocols use the applicable VLESS policy, per-user access and expiry. MASQUE has a derived credential per user and managed node. Rotating the source UUID also rotates the MASQUE credential. The Xray API reconciles both types of account. The node and user totals combine all variants. There is no separate per-variant quota.
- XHTTP uses [Caddy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy) as the TLS frontend and a local HTTP/2 backend. Only requested external ports are published. MASQUE uses [Xray CONNECT-IP](https://xtls.github.io/ru/config/inbounds/masque.html) with TLS and HTTP Basic. Xray can route traffic between assigned client addresses inside a MASQUE tunnel pool. Use this mode only where that client trust boundary is appropriate. Verify routing and subnet overlap before enabling it for multiple users.
- The optional runtime includes Xray 26.11.9 and Caddy 2.11.9. Checksums are pinned in `scripts/vendor_transports.py`. The default hub and original VLESS wizard still use their qualified Xray 26.6.1. The transport binaries increase build and storage requirements.

## Verification

The [checks workflow](../.github/workflows/rime-checks.yml) runs the following tests in isolated containers with synthetic keys and no external routes.

| Test | Coverage |
|---|---|
| [Profile units](../tests/test_transport_profiles.py) | All 31 non-empty profile selections, subscription visibility, access control, mapping, ports, transfer and relay routing |
| [Panel subscription](../tests/profile_subscription.py) | Migration, real panel URL, VLESS and MASQUE links and JSON, scope, hiding and restart |
| [Payload](../tests/profile_traffic.py) | TLS, TCP echo, UDP echo, user byte counters and live credential changes |
| [Native runtime](../tests/profile_native.py) | Start with authenticated controller, verify private API and profile traffic, stop the test core |
| [UI](../tests/transport_profiles_ui.test.cjs) | Options, validation, retry and safe handling of unavailable variants |

For a client interoperability test, pass `--outbounds FILE` to the two traffic scripts. Supply a JSON array of five Xray outbounds in the table order, built from the synthetic identifiers in `tests/profile_traffic.py`. Keep the fixture and output independent of real subscriptions.
