package home

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/miekg/dns"
)

const (
	defaultECHCheckName   = "cloudflare.com"
	echCheckTimeout       = 6 * time.Second
	echCheckMaxAliasDepth = 3
	echCheckMaxBodySize   = 64 << 10
)

// echInfoResponse is the response for GET /control/ech/info.
type echInfoResponse struct {
	PublicName         string `json:"public_name,omitempty"`
	DoHURL             string `json:"doh_url,omitempty"`
	Notice             string `json:"notice,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	ECHConfigList      string `json:"ech_config_list,omitempty"`
	HTTPSPort          uint16 `json:"port_https,omitempty"`
	DoTPort            uint16 `json:"port_dns_over_tls,omitempty"`
	DoQPort            uint16 `json:"port_dns_over_quic,omitempty"`
	ListenerECHEnabled bool   `json:"listener_ech_enabled"`
	ListenerECHActive  bool   `json:"listener_ech_active"`
	EncryptionEnabled  bool   `json:"encryption_enabled"`
	CertTrusted        bool   `json:"cert_trusted"`
}

// echCheckRequest is the request body for POST /control/ech/check.
type echCheckRequest struct {
	Name     string `json:"name"`
	ClientID string `json:"client_id"`
}

// echCheckRecord is the diagnostic result for one DNS query type.
type echCheckRecord struct {
	Rcode         string   `json:"rcode,omitempty"`
	Error         string   `json:"error,omitempty"`
	Records       []string `json:"records,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
	ECHConfigList string   `json:"ech_config_list,omitempty"`
	Queried       bool     `json:"queried"`
	TransportOK   bool     `json:"transport_ok"`
	HasECH        bool     `json:"has_ech"`
}

// echCheckFiltering is the filter decision for the checked name.
type echCheckFiltering struct {
	Reason   string   `json:"reason,omitempty"`
	Rules    []string `json:"rules,omitempty"`
	Checked  bool     `json:"checked"`
	Filtered bool     `json:"filtered"`
}

// echCheckResponse is the response for POST /control/ech/check.
type echCheckResponse struct {
	Name               string            `json:"name"`
	DoHURL             string            `json:"doh_url,omitempty"`
	TransportError     string            `json:"transport_error,omitempty"`
	HTTPS              echCheckRecord    `json:"https"`
	SVCB               echCheckRecord    `json:"svcb"`
	Filtering          echCheckFiltering `json:"filtering"`
	Notes              []string          `json:"notes,omitempty"`
	TransportOK        bool              `json:"transport_ok"`
	CertificateTrusted bool              `json:"certificate_trusted"`
}

// handleECHInfo is the handler for GET /control/ech/info.
func (web *webAPI) handleECHInfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ext := web.tlsManager.ExtendedTLSConfig()

	resp := echInfoResponse{
		EncryptionEnabled:  ext.Enabled,
		ListenerECHEnabled: ext.ECHEnabled,
		ListenerECHActive:  ext.ECHEnabled && len(ext.ECHKeys) > 0,
		HTTPSPort:          ext.PortHTTPS,
		DoTPort:            ext.PortDNSOverTLS,
		DoQPort:            ext.PortDNSOverQUIC,
		ServerName:         ext.ServerName,
		CertTrusted:        ext.Status.ValidChain,
	}

	if len(ext.ECHConfigList) > 0 {
		resp.ECHConfigList = base64.StdEncoding.EncodeToString(ext.ECHConfigList)
		if name, err := aghtls.ECHPublicNameFromList(ext.ECHConfigList); err == nil {
			resp.PublicName = name
		}
	}

	resp.DoHURL = buildLocalDoHURL(ext, "")
	if !ext.Enabled {
		resp.Notice = "Encrypted DNS is disabled; enable it before testing browser DoH."
	} else if ext.ECHEnabled && len(ext.ECHKeys) == 0 {
		resp.Notice = "Incoming ECH is enabled but no valid key set is loaded."
	} else if !ext.ECHEnabled {
		resp.Notice = "Incoming ECH is off. Ordinary DoH still works. If a reverse proxy terminates TLS, that proxy owns incoming ECH."
	}

	aghhttp.WriteJSONResponseOK(ctx, web.logger, w, r, resp)
}

// handleECHCheck is the handler for POST /control/ech/check.  It performs a
// real DNS-over-HTTPS query against this AdGuard Home instance using the
// configured certificate and reports transport and record results separately
// from the filtering decision.
func (web *webAPI) handleECHCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	var req echCheckRequest
	err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "reading req: %s", err)

		return
	}

	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Name), "."))
	if name == "" {
		name = defaultECHCheckName
	}
	err = netutil.ValidateDomainName(name)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid name: %s", err)

		return
	}
	if req.ClientID != "" {
		err = client.ValidateClientID(req.ClientID)
		if err != nil {
			aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid client_id: %s", err)

			return
		}
	}

	ext := web.tlsManager.ExtendedTLSConfig()
	resp := echCheckResponse{
		Name:      name,
		Filtering: checkECHFiltering(ctx, name, req.ClientID),
		Notes: []string{
			"This checks records and transport from the server through its own DoH listener.",
			"Browser-to-website ECH and browser-to-resolver ECH are separate; confirm the browser result separately.",
		},
	}

	if !ext.Enabled || ext.PortHTTPS == 0 {
		resp.TransportError = "the HTTPS/DoH listener is disabled"
		resp.DoHURL = buildLocalDoHURL(ext, req.ClientID)
		aghhttp.WriteJSONResponseOK(ctx, l, w, r, resp)

		return
	}

	resp.DoHURL = buildLocalDoHURL(ext, req.ClientID)
	dohURL, serverName, err := localDoHTarget(ext, req.ClientID)
	if err != nil {
		resp.TransportError = err.Error()
		aghhttp.WriteJSONResponseOK(ctx, l, w, r, resp)

		return
	}

	checkCtx, cancel := context.WithTimeout(ctx, echCheckTimeout)
	defer cancel()

	q := &echCheckQuerier{
		url:        dohURL,
		serverName: serverName,
		client:     newLocalDoHClient(serverName),
	}
	defer q.client.CloseIdleConnections()

	resp.HTTPS = q.queryRecords(checkCtx, name, dns.TypeHTTPS, 0)
	resp.SVCB = q.queryRecords(checkCtx, name, dns.TypeSVCB, 0)
	resp.TransportOK = resp.HTTPS.TransportOK || resp.SVCB.TransportOK
	resp.CertificateTrusted = q.certTrusted
	if !resp.TransportOK {
		resp.TransportError = q.lastTransportErr
		if resp.TransportError == "" {
			resp.TransportError = "could not reach the local DoH listener"
		}
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, resp)
}

// buildLocalDoHURL returns the human-readable DoH URL for display.
func buildLocalDoHURL(ext *aghtls.ExtendedTLSConfig, clientID string) (dohURL string) {
	if !ext.Enabled || ext.PortHTTPS == 0 {
		return ""
	}

	host := strings.TrimSpace(ext.ServerName)
	if host == "" && len(ext.Status.DNSNames) > 0 {
		host = ext.Status.DNSNames[0]
	}
	if host == "" {
		host = "127.0.0.1"
	}

	hostPort := host
	if ext.PortHTTPS != 443 {
		hostPort = net.JoinHostPort(host, strconv.Itoa(int(ext.PortHTTPS)))
	}

	path := "/dns-query"
	if clientID != "" {
		path += "/" + url.PathEscape(clientID)
	}

	return "https://" + hostPort + path
}

// localDoHTarget returns the URL and TLS server name used for the local
// diagnostic connection.
func localDoHTarget(
	ext *aghtls.ExtendedTLSConfig,
	clientID string,
) (dohURL, serverName string, err error) {
	serverName = strings.TrimSpace(ext.ServerName)
	if serverName == "" && len(ext.Status.DNSNames) > 0 {
		serverName = ext.Status.DNSNames[0]
	}
	if serverName == "" {
		return "", "", fmt.Errorf("a server_name or certificate DNS name is required for the local DoH check")
	}

	hostPort := net.JoinHostPort(serverName, strconv.Itoa(int(ext.PortHTTPS)))
	path := "/dns-query"
	if clientID != "" {
		path += "/" + url.PathEscape(clientID)
	}

	return "https://" + hostPort + path, serverName, nil
}

// newLocalDoHClient creates an HTTP client that always dials loopback while
// keeping the configured host, path, and TLS server name.  Certificate
// verification is performed separately for reporting.
func newLocalDoHClient(serverName string) (c *http.Client) {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(
			ctx context.Context,
			network, addr string,
		) (conn net.Conn, err error) {
			_, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}

			return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
		TLSClientConfig: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
			// #nosec G402 -- This diagnostic connects only to the local
			// AdGuard Home listener.  Trust is verified explicitly in
			// verifyPeerCertificate for reporting.
			InsecureSkipVerify: true,
		},
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
	}

	return &http.Client{Transport: tr}
}

// echCheckQuerier performs local DoH queries and remembers transport state.
type echCheckQuerier struct {
	client           *http.Client
	url              string
	serverName       string
	lastTransportErr string
	certTrusted      bool
}

// queryRecords queries name/qtype through the local DoH URL and follows service
// binding aliases a bounded number of times.
func (q *echCheckQuerier) queryRecords(
	ctx context.Context,
	name string,
	qtype uint16,
	depth int,
) (rec echCheckRecord) {
	rec.Queried = true
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(4096, false)

	resp, transportErr := q.exchange(ctx, msg)
	if transportErr != nil {
		rec.Error = transportErr.Error()
		if q.lastTransportErr == "" {
			q.lastTransportErr = transportErr.Error()
		}

		return rec
	}

	rec.TransportOK = true
	rec.Rcode = dns.RcodeToString[resp.Rcode]
	if rec.Rcode == "" {
		rec.Rcode = strconv.Itoa(resp.Rcode)
	}

	rec.Records, rec.Aliases, rec.HasECH, rec.ECHConfigList = parseECHRecords(resp, name)

	if rec.HasECH || depth >= echCheckMaxAliasDepth {
		return rec
	}

	for _, alias := range rec.Aliases {
		if alias == "" || strings.EqualFold(alias, name) {
			continue
		}

		next := q.queryRecords(ctx, alias, qtype, depth+1)
		if next.Queried && next.TransportOK {
			rec.Records = append(rec.Records, next.Records...)
			rec.Aliases = append(rec.Aliases, next.Aliases...)
			if next.HasECH {
				rec.HasECH = true
				rec.ECHConfigList = next.ECHConfigList
			}
			if rec.HasECH {
				break
			}
		}
	}

	return rec
}

// exchange sends one DNS message over the local DoH endpoint.
func (q *echCheckQuerier) exchange(ctx context.Context, msg *dns.Msg) (resp *dns.Msg, err error) {
	raw, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("packing dns query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, q.url, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("building doh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	httpResp, err := q.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh request failed: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	if httpResp.TLS != nil {
		q.certTrusted = verifyPeerCertificate(httpResp.TLS, q.serverName)
	}
	if httpResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(httpResp.Body, 512))
		return nil, fmt.Errorf(
			"doh endpoint returned HTTP %d: %s",
			httpResp.StatusCode,
			strings.TrimSpace(string(body)),
		)
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, echCheckMaxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading doh response: %w", err)
	}
	if len(body) > echCheckMaxBodySize {
		return nil, fmt.Errorf("doh response exceeds %d bytes", echCheckMaxBodySize)
	}

	resp = &dns.Msg{}
	err = resp.Unpack(body)
	if err != nil {
		return nil, fmt.Errorf("unpacking doh response: %w", err)
	}

	return resp, nil
}

// verifyPeerCertificate reports whether the local listener certificate chains
// to a trusted root and matches serverName.
func verifyPeerCertificate(state *tls.ConnectionState, serverName string) (ok bool) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return false
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return false
	}
	inter := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		inter.AddCert(cert)
	}

	opts := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: inter,
	}
	_, err = state.PeerCertificates[0].Verify(opts)

	return err == nil
}

// parseECHRecords extracts presentation records, alias targets, and the ECH
// parameter from an HTTPS or SVCB response.
func parseECHRecords(
	resp *dns.Msg,
	name string,
) (records, aliases []string, hasECH bool, echList string) {
	for _, rr := range resp.Answer {
		var (
			priority uint16
			target   string
			vals     []dns.SVCBKeyValue
		)

		switch v := rr.(type) {
		case *dns.HTTPS:
			records = append(records, v.String())
			priority, target, vals = v.Priority, v.Target, v.Value
		case *dns.SVCB:
			records = append(records, v.String())
			priority, target, vals = v.Priority, v.Target, v.Value
		default:
			continue
		}

		if priority == 0 {
			t := strings.TrimSuffix(target, ".")
			if t != "" && !strings.EqualFold(t, name) {
				aliases = append(aliases, t)
			}
		}

		for _, val := range vals {
			ech, ok := val.(*dns.SVCBECHConfig)
			if ok && len(ech.ECH) > 0 {
				hasECH = true
				echList = base64.StdEncoding.EncodeToString(ech.ECH)
			}
		}
	}

	return records, aliases, hasECH, echList
}

// checkECHFiltering returns the filter decision for the checked name.  It does
// not modify the DNS response or bypass any blocklist.
func checkECHFiltering(
	ctx context.Context,
	name, clientID string,
) (out echCheckFiltering) {
	flt := globalContext.filters
	if flt == nil {
		return out
	}

	setts := flt.Settings()
	if globalContext.dnsServer != nil {
		enabled, _ := globalContext.dnsServer.UpdatedProtectionStatus(ctx)
		setts.ProtectionEnabled = enabled
	}
	flt.ApplyAdditionalFiltering(netip.Addr{}, clientID, setts)

	res, err := flt.CheckHost(name, dns.TypeHTTPS, setts)
	if err != nil {
		return out
	}

	out.Checked = true
	out.Filtered = res.IsFiltered
	out.Reason = string(res.Reason)
	for _, rule := range res.Rules {
		if rule != nil {
			out.Rules = append(out.Rules, rule.Text)
		}
	}

	return out
}
