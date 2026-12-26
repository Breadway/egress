# TLS interception for path and category blocks

The split proxy normally handles HTTPS as a CONNECT tunnel. It sees the host,
decides whether the host is blocked, and then either opens the site directly or
carries it through the exit. That is enough for a host-level block.

It is not enough for a filter that allows the host and blocks one path or
category. A FortiGate can serve its block page for
`https://steamunlocked.org/naruto-.../` while the site root is allowed. A
CONNECT tunnel never sees the path or the page, so the client keeps treating
the host as allowed and the browser shows the FortiGuard screen.

TLS interception closes that gap. The proxy terminates the browser's TLS
connection with a locally generated certificate, reads the actual request and
response, and watches for an appliance block page. When it sees one it marks the
host blocked and retries the request through the exit, so the user gets the real
page instead of the block page.

## Trust model

This is a local man-in-the-middle, so treat it as a trust decision, not a
toggle.

- The proxy generates an ECDSA CA once. The private key is
  `mitm-ca.key` in the egress profile directory and is never sent anywhere.
- `egress proxy --install-ca` adds the CA to the Windows machine root store.
  Chrome, Edge and Brave use that store. Firefox needs
  `security.enterprise_roots.enabled` set to true, or its own import. On Linux
  `egress intercept --install-ca` writes a p11-kit anchor and the invoking
  user's NSS database instead.
- Every leaf certificate is generated in memory for the requested host and
  cached for 30 days. Nothing is written to disk per host.
- Anyone who can read the CA key can impersonate any site to this browser.
  Keep the file ACL restricted, and remove the CA from the store when the
  feature is retired.
- Interception is opt-in. It runs only when the proxy is started with
  `--intercept` or the `intercept-tls` marker is present in the profile
  directory.

## Enable

Run once, elevated:

```powershell
egress proxy --install-ca
```

That installs the CA and writes the `intercept-tls` marker so the login
autostart picks it up. Restart the browser. The proxy logs
`TLS interception enabled for non-blocked hosts` when it is active.

On Linux:

```sh
sudo egress intercept --install-ca
sudo systemctl restart egress
```

The supervisor then runs the local proxy on `127.0.0.1:1081`. Point the browser
or the system proxy at `http://127.0.0.1:1081/proxy.pac`, or at host
`127.0.0.1` port `1081`. The install writes the system anchor, runs the
platform update (`trust extract-compat` on Arch), and adds the CA to the
invoking user's `~/.pki/nssdb` when `certutil` is available. Close the browser
before the install so the NSS database can be updated, then reopen it.

A block seen on Linux calls the split controller's `MarkBlocked`, which adds
the host's routes before the retry. That is what makes the retry leave through
the tunnel instead of going direct again.

To disable, run `egress intercept --remove-ca` elevated (through `sudo` from
the account whose browser was set up, on Linux). It deletes the marker, takes
the CA out of the system store and the browser NSS database, and deletes the CA
key. Then restart the proxy or service and the browser. `egress remove` does
the same.

## Scope and limits

- Only port 443 is intercepted, and only when the host is not already
  classified as blocked. A known-blocked host goes straight through the exit.
- The proxy forces HTTP/1.1 in both directions so it reads requests without an
  HTTP/2 frame parser. This costs some multiplexing performance.
- It strips `Accept-Encoding` so the response arrives uncompressed and the
  block page is readable; the browser gets identity encoding for intercepted
  hosts.
- HTML responses are inspected; other content types stream untouched.
- WebSocket and other `101` upgrades are relayed after the handshake, not
  inspected.
- A request body up to 8 MiB is buffered so it can be retried after a block
  page. A larger body is streamed and the request is not retried; the block
  page is passed through instead.
- A block marks the whole host, not one path. The split router routes by
  address, so the host is the unit that can be carried.
- The CA is installed machine-wide, so every account on the machine that
  trusts the Windows store also trusts it. This is the usual trade for a local
  intercepting proxy.
