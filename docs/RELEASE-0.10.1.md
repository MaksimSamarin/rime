# Rime 0.10.1

## Probes for nodes hidden from subscriptions

Hiding an existing VLESS node could prevent the panel from constructing a probe configuration. Manual checks returned HTTP 409, and scheduled and tunnel checks could show stale or unknown results.

- Manual, scheduled, transfer and tunnel checks can now use enabled hosts on the specific node being tested, even when it is hidden from subscriptions.
- The probe still requires an authorized account and the matching node and inbound. Disabled hosts stay excluded. Public link lists and Xray JSON subscriptions retain their visibility rules.
- No user key, subscription URL or node setting needs to change. Existing 0.10.0 node runtimes remain compatible.

The regression tests exercise hidden and visible hosts, wrong-node requests, limited accounts and the absence of a configured access policy.
