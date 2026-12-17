package dnsforward

import (
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
)

// isEncryptedUpstreamURL reports whether raw uses a DNS-over-HTTPS,
// DNS-over-TLS, DNS-over-QUIC, or HTTP/3 URL scheme.
func isEncryptedUpstreamURL(raw string) (ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}

	switch strings.ToLower(u.Scheme) {
	case "https", "h3", "tls", "quic":
		return true
	default:
		return false
	}
}

// sameResolverEndpoint reports whether a and b refer to the same configured
// resolver endpoint.
func sameResolverEndpoint(a, b string) (same bool) {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// checkUpstreamECH validates the outgoing ECH settings supplied by the HTTP
// API.  It does not create any network connections.
func checkUpstreamECH(entries []configmgr.UpstreamECHConfig) (err error) {
	seen := map[string]struct{}{}
	for i, e := range entries {
		err = configmgr.ValidateUpstreamECHConfig(e)
		if err != nil {
			return fmt.Errorf("upstream_ech[%d]: %w", i, err)
		}

		addr := strings.TrimSpace(e.Upstream)
		if _, dup := seen[addr]; dup {
			return fmt.Errorf("upstream_ech[%d]: duplicate config for %q", i, addr)
		}
		seen[addr] = struct{}{}

		mode := strings.ToLower(strings.TrimSpace(e.Mode))
		if mode != "auto" && mode != "required" {
			continue
		}
		if !isEncryptedUpstreamURL(addr) {
			return fmt.Errorf(
				"upstream_ech[%d]: mode %q requires an encrypted upstream",
				i,
				mode,
			)
		}

		discovery := strings.TrimSpace(e.Discovery)
		if discovery == "" {
			continue
		}
		if sameResolverEndpoint(discovery, addr) {
			return fmt.Errorf(
				"upstream_ech[%d]: discovery resolver cannot be the upstream itself",
				i,
			)
		}
		if !isEncryptedUpstreamURL(discovery) {
			return fmt.Errorf(
				"upstream_ech[%d]: discovery resolver must be encrypted",
				i,
			)
		}
	}

	return nil
}

// buildUpstreamECHConfigs converts the persisted ECH settings into dnsproxy
// options.  The returned closers own the discovery resolvers and must be
// closed when the server is stopped.
func buildUpstreamECHConfigs(
	entries []configmgr.UpstreamECHConfig,
	base *upstream.Options,
) (configs map[string]upstream.ECHConfig, closers []io.Closer, err error) {
	if len(entries) == 0 {
		return nil, nil, nil
	}

	err = checkUpstreamECH(entries)
	if err != nil {
		return nil, nil, err
	}

	defer func() {
		if err != nil {
			for _, c := range closers {
				_ = c.Close()
			}

			configs = nil
			closers = nil
		}
	}()

	configs = make(map[string]upstream.ECHConfig, len(entries))
	for i, e := range entries {
		mode := upstream.ECHMode(strings.ToLower(strings.TrimSpace(e.Mode)))
		if mode == "" || mode == upstream.ECHModeOff {
			continue
		}

		addr := strings.TrimSpace(e.Upstream)
		var list []byte
		if e.ConfigList != "" {
			list, err = base64.StdEncoding.DecodeString(e.ConfigList)
			if err != nil {
				return nil, nil, fmt.Errorf("upstream_ech[%d]: decoding config_list: %w", i, err)
			}
		}

		var discovery upstream.ECHDiscovery
		if d := strings.TrimSpace(e.Discovery); d != "" {
			discOpts := base.Clone()
			discOpts.ECH = nil
			discOpts.ECHConfigs = nil
			if discOpts.Logger == nil {
				discOpts.Logger = slog.Default()
			}
			discOpts.Logger = discOpts.Logger.With("ech_discovery", d)

			var u upstream.Upstream
			u, err = upstream.AddressToUpstream(d, discOpts)
			if err != nil {
				return nil, nil, fmt.Errorf(
					"upstream_ech[%d]: creating discovery resolver: %w",
					i,
					err,
				)
			}

			closers = append(closers, u)
			discovery = u
		}

		configs[addr] = upstream.ECHConfig{
			Mode:       mode,
			ConfigList: list,
			Discovery:  discovery,
		}
	}

	return configs, closers, nil
}

// jsonUpstreamECHStatus is the sanitized ECH status of one configured
// upstream.
type jsonUpstreamECHStatus struct {
	LastHandshake time.Time `json:"last_handshake,omitempty"`
	Upstream      string    `json:"upstream"`
	Mode          string    `json:"mode"`
	LastError     string    `json:"last_error,omitempty"`
	ConfigReady   bool      `json:"config_ready"`
	ECHAccepted   bool      `json:"ech_accepted"`
	Rejected      bool      `json:"rejected"`
}

// upstreamECHStatuses collects the ECH status of all configured outgoing
// upstreams.  uc may be nil.
func upstreamECHStatuses(
	uc *proxy.UpstreamConfig,
	entries []configmgr.UpstreamECHConfig,
) (statuses []jsonUpstreamECHStatus) {
	if uc == nil || len(entries) == 0 {
		return nil
	}

	byAddress := map[string]upstream.ECHStatus{}
	collect := func(ups []upstream.Upstream) {
		for _, u := range ups {
			p, ok := u.(upstream.ECHStatusProvider)
			if !ok {
				continue
			}

			byAddress[u.Address()] = p.ECHStatus()
		}
	}

	collect(uc.Upstreams)
	for _, ups := range uc.DomainReservedUpstreams {
		collect(ups)
	}
	for _, ups := range uc.SpecifiedDomainUpstreams {
		collect(ups)
	}

	statuses = make([]jsonUpstreamECHStatus, 0, len(entries))
	for _, e := range entries {
		mode := strings.ToLower(strings.TrimSpace(e.Mode))
		if mode == "" {
			mode = string(upstream.ECHModeOff)
		}

		st := jsonUpstreamECHStatus{
			Upstream: strings.TrimSpace(e.Upstream),
			Mode:     mode,
		}
		if s, ok := byAddress[st.Upstream]; ok {
			st.ConfigReady = s.ConfigReady
			st.ECHAccepted = s.ECHAccepted
			st.Rejected = s.Rejected
			st.LastHandshake = s.LastHandshake
			st.LastError = s.LastError
		}

		statuses = append(statuses, st)
	}

	return statuses
}
