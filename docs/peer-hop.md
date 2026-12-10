# Peer hop: forwarding through a reachable client

Status: design only (EGRESS-312). Nothing here is implemented.

## Problem

A client needs three things from the hub (Aegis): the control plane, DoH, and
the WireGuard link that carries blocked traffic. On a network that blocks the
hub's public address, the client already has two fallbacks: the WebSocket relay
and the DERP relay. Both depend on the relay being reachable and, for DERP, on
both ends being in the same region. When the relay is blocked or the hub is in
another region, but some other device in the circle is reachable on the LAN or
directly, that device could carry the traffic instead.

This is a mesh-style forwarding hop: one egress client forwards for another on
its way to the hub. It is not an exit. An exit NATs traffic to the internet; a
hop forwards ciphertext it cannot read toward the hub.

## What exists today

- Peer links: point-to-point WireGuard to circle devices over DERP or directly
  (`peer_manager.go`, `peerLink` with `direct`/`derping`/`derped` states).
- Peer exits: opt-in app-level forwarding of blocked traffic to the internet,
  with a monthly limit and usage tracking (`peer_exit.go`, `exit_serve_cmd.go`).
- Hub DERP: the supervisor can point WireGuard at the hub over the relay when
  the public address is blocked (`hub_serve_cmd.go`, `derp_transport.go`).
- No forwarding between peers toward the hub or the control plane. The only
  forwarder is the exit's NAT to the internet.

LAN visibility: `dialable()` accepts any endpoint except loopback, so a private
LAN address is dialable and a direct LAN handshake is usable and logged. The
endpoint map comes from `/var/lib/bypass/endpoints.json`, published by the
direct-exit peer sync, which was disabled on Aegis during the Charon cutover.
That map may be stale or empty, so LAN reachability may not be discovered until
it is republished.

## Design

### 1. Capability announcement

A device that can reach the hub announces it, the way an exit announces
service (`/api/exit/announce`). Add a hop capability with a weight and an
optional quota:

```
{"hop": true, "weight": 10, "quota_mb": 0, "circle_only": true}
```

The control plane publishes the list. A client sees which circle peers offer a
hop and how loaded each is.

### 2. Forwarder on the hop

Two tiers, matching the proposal:

- Low traffic (DNS, control plane, admin): an HTTP CONNECT or SOCKS5 front for
  `bypass.breadway.dev` and the DoH endpoint. The hop terminates the client's
  TCP, opens its own connection to the hub, and splices bytes. This is the same
  shape as the existing split proxy, pointed at the hub instead of the internet.
- Full tunnel (optional, opt-in): forward the client's WireGuard ciphertext to
  the hub endpoint. The hop needs no key material: WireGuard is end-to-end
  between the client and the hub, so the hop forwards packets it cannot
  decrypt and sees metadata only (source, destination, sizes, timing).

### 3. Client selector

Order of preference, cheapest first:

1. Direct to the hub.
2. DERP (existing).
3. WebSocket relay (existing).
4. A peer hop.

A hop is used only when the cheaper paths fail, and the client returns to them
when they recover, the same way the exit router retries the cloud exit.

### 4. Policy

- Opt-in per device that forwards, and per device that uses a hop.
- Circle only: a hop forwards nothing for a device outside its circle.
- Rate limits and quotas per hop, tracked in the same usage ledger as exit
  sharing.
- High-traffic hops (the whole tunnel) default off; low-traffic hops may
  default on when the device opts in.

### 5. Security

- WireGuard stays end-to-end to the hub. A hop forwards ciphertext.
- The hop sees metadata. It is a trusted circle member, not an anonymous
  relay, and the client chooses it.
- Hop announcements are authenticated like exit announcements (device
  credential), and the control plane only lists hops in the caller's circle.
- No hop may forward to the internet; that is the exit role, kept separate.

## Acceptance (when implemented)

- A client whose hub address is blocked but which can reach a hop on the LAN
  restores DNS and the control plane within one probe cycle.
- The hop is consent-gated, quota-limited, and its usage is recorded.
- No traffic is forwarded for a device outside the hop's circle or one that
  has not opted in.
- A hop cannot decrypt forwarded traffic (it holds no hub key).

## Open questions

- Does the control-plane CONNECT need the hub's TLS identity pinned end to
  end, or is the hop trusted to splice to the real hub? Prefer pinning.
- How does a hop prove to the client that it can reach the hub, without the
  client trusting a claim? A challenge through the hop to the hub's key.
- How is a hop's load published and kept fresh without a chatty heartbeat?
- Does the endpoint map need republishing first for LAN discovery to work?

## Confidence

Medium for the low-traffic CONNECT tier (it reuses the split proxy shape and
the announce/auth code). Lower for the full-tunnel ciphertext forward, which is
untested and needs a real multi-device setup to verify.
