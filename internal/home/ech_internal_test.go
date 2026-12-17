package home

import (
	"encoding/base64"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

func TestTLSECHConfigMapping(t *testing.T) {
	in := &tlsConfigSettings{
		Enabled:       true,
		ECHEnabled:    true,
		ECHConfigFile: "/var/lib/AdGuardHome/ech.json",
	}

	conf := confFromTLSSettings(in, &aghtls.ExtendedTLSConfig{})
	assert.True(t, conf.ECHEnabled)
	assert.Equal(t, in.ECHConfigFile, conf.ECHConfigFile)

	out := confToTLSSettings(conf)
	assert.True(t, out.ECHEnabled)
	assert.Equal(t, in.ECHConfigFile, out.ECHConfigFile)
}

func TestParseECHRecords(t *testing.T) {
	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{
		&dns.HTTPS{SVCB: dns.SVCB{
			Hdr: dns.RR_Header{
				Name:   "example.com.",
				Rrtype: dns.TypeHTTPS,
				Class:  dns.ClassINET,
			},
			Priority: 0,
			Target:   "alias.example.com.",
		}},
		&dns.HTTPS{SVCB: dns.SVCB{
			Hdr: dns.RR_Header{
				Name:   "alias.example.com.",
				Rrtype: dns.TypeHTTPS,
				Class:  dns.ClassINET,
			},
			Priority: 1,
			Target:   ".",
			Value: []dns.SVCBKeyValue{
				&dns.SVCBAlpn{Alpn: []string{"h2"}},
				&dns.SVCBECHConfig{ECH: []byte{1, 2, 3}},
			},
		}},
	}

	records, aliases, hasECH, list := parseECHRecords(resp, "example.com")
	assert.Len(t, records, 2)
	assert.Equal(t, []string{"alias.example.com"}, aliases)
	assert.True(t, hasECH)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), list)
}

func TestBuildLocalDoHURL(t *testing.T) {
	testCases := []struct {
		name       string
		ext        *aghtls.ExtendedTLSConfig
		clientID   string
		wantURL    string
		wantHost   string
		wantTarget string
	}{
		{
			name: "disabled",
			ext:  &aghtls.ExtendedTLSConfig{},
		},
		{
			name: "server_name_default_port",
			ext: &aghtls.ExtendedTLSConfig{
				Enabled:    true,
				ServerName: "dns.example",
				PortHTTPS:  443,
			},
			clientID:   "home-client",
			wantURL:    "https://dns.example/dns-query/home-client",
			wantHost:   "dns.example",
			wantTarget: "https://dns.example:443/dns-query/home-client",
		},
		{
			name: "dns_name_custom_port",
			ext: &aghtls.ExtendedTLSConfig{
				Enabled:   true,
				PortHTTPS: 9443,
				Status: aghtls.TLSConfigStatus{
					DNSNames: []string{"dns.example"},
				},
			},
			wantURL:    "https://dns.example:9443/dns-query",
			wantHost:   "dns.example",
			wantTarget: "https://dns.example:9443/dns-query",
		},
		{
			name: "loopback_display_fallback",
			ext: &aghtls.ExtendedTLSConfig{
				Enabled:   true,
				PortHTTPS: 8443,
			},
			wantURL: "https://127.0.0.1:8443/dns-query",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantURL, buildLocalDoHURL(tc.ext, tc.clientID))

			dohURL, serverName, err := localDoHTarget(tc.ext, tc.clientID)
			if tc.wantHost == "" {
				assert.Error(t, err)
				assert.Empty(t, dohURL)
				assert.Empty(t, serverName)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.wantHost, serverName)
			assert.Equal(t, tc.wantTarget, dohURL)
		})
	}
}

func TestVerifyPeerCertificateNil(t *testing.T) {
	assert.False(t, verifyPeerCertificate(nil, "dns.example"))
}
