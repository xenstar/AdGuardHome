# Encrypted Client Hello (ECH)

AdGuard Home supports three ECH workflows.  All three are opt-in and default
to off:

1. **Incoming ECH** for DoH, DoT, and DoQ listeners terminated by AdGuard Home.
2. **Outgoing ECH** for encrypted upstreams handled by the embedded dnsproxy.
3. **Browser setup and diagnostics** through the web UI.

Browser-to-website ECH, browser-to-resolver ECH, and resolver-to-upstream ECH
are separate connections.  AdGuard Home can terminate and originate ECH, but it
cannot observe or prove the browser's TLS handshake with another website.

## Incoming ECH

Incoming ECH is configured under **Protocols → Encrypted Client Hello**.  The
private key file must be readable only by the AdGuard Home user.  The setting
requires encrypted DNS to be enabled and takes effect atomically after a valid
reload; an invalid reload keeps the previously loaded key set.

Generate the first key file and public artifact:

```sh
go run ./scripts/echkeygen \
  -public-name dns.example.com \
  -id 1 \
  -private-out /var/lib/AdGuardHome/ech.json \
  -public-out /var/lib/AdGuardHome/ech-public.json
```

The private file is written with mode `0600`.  Only the public artifact should
be copied into DNS records or shared.  Never publish, log, export, or paste the
private key file.

Publish the public `ech_config_list` in an HTTPS record for the public name
(the exact record is included in `ech-public.json`).  The public name must be
covered by the TLS certificate.  ECH hides the inner name but still exposes the
destination IP address and the outer public name.

### Key rotation

1. Add a new key with a fresh ID rather than replacing the only key:

   ```sh
   go run ./scripts/echkeygen \
     -add-to /var/lib/AdGuardHome/ech.json \
     -id 2 \
     -private-out /var/lib/AdGuardHome/ech.json \
     -public-out /var/lib/AdGuardHome/ech-public.json
   ```

2. Publish the new public `ECHConfigList` at all authoritative servers and let
   the old DNS TTL expire.  Keep both keys loaded during the overlap window so
   clients using the previous config can still connect.
3. Retain the old key for at least the DNS TTL plus an operational grace
   period, then remove it and publish an updated list.

### Reverse proxies

AdGuard Home only terminates ECH on listeners it owns.  If a reverse proxy
terminates TLS in front of AdGuard Home, the proxy owns incoming ECH; keep
AdGuard Home's incoming ECH setting off and configure ECH in the proxy.

## Outgoing ECH

Outgoing ECH rules are configured under **DNS settings → Upstream ECH**.  Each
rule targets one exact encrypted upstream address (`https://`, `h3://`,
`tls://`, or `quic://`).

- **Off** preserves existing upstream behavior.
- **Auto** uses a supplied `config_list` or obtains one through an
  independently trusted encrypted discovery resolver.  It permits ordinary TLS
  only when trusted discovery confirms that no ECH is advertised.
- **Required** fails closed when ECH cannot be negotiated and never falls back
  to ordinary TLS.

Discovery must use a separately trusted encrypted resolver, such as
`tls://1.1.1.1`, and must not be the target upstream itself.  Plaintext
discovery is rejected.  A configured `ECHConfigList` takes precedence over
initial discovery.  HTTPS/SVCB discovery is cached with bounded TTLs and
concurrent refreshes are coalesced.  A server ECH rejection may trigger one
authenticated retry with the returned retry config list on a new connection;
that retry list is not persisted.

The status API (`GET /control/upstream_ech/status`) reports readiness, recent
acceptance/rejection, and sanitized errors.  It never returns key material or
raw ECH configuration bytes.

## Browser setup and diagnostics

Use the **Browser DoH and record check** panel on the Encryption page to:

- display the local DoH URL and copy it into a browser;
- copy the public `ECHConfigList` when incoming ECH is active;
- query HTTPS and SVCB records through the real local DoH listener; and
- compare transport, certificate trust, filtering, and record results.

Filtering is reported separately and is never bypassed by the diagnostic.
The check does not inspect a browser TLS handshake.  Type 65/GREASE queries are
not proof of ECH acceptance.  Acceptance must be confirmed with a real browser
and a compatible ECH-capable resolver.  A LAN-only resolver will not work when
the browser is away from home.

## Security and compatibility notes

- TLS 1.3 is required when ECH is used.
- ECH config bytes are validated for suitability and the key file is reloaded
  atomically.
- Required mode does not downgrade after an ECH failure.
- DNS filtering, client attribution, query logs, and existing custom rules are
  unchanged.
- A unique public name can identify the service even when the inner name is
  hidden.
