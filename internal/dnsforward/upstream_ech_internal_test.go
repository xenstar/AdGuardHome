package dnsforward

import (
	"encoding/base64"
	"net"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckUpstreamECH(t *testing.T) {
	validList := base64.StdEncoding.EncodeToString([]byte("test-ech-config-list"))

	testCases := []struct {
		name    string
		entries []configmgr.UpstreamECHConfig
		wantErr string
	}{{
		name:    "empty",
		entries: nil,
	}, {
		name: "off_plain",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream: "8.8.8.8:53",
			Mode:     "off",
		}},
	}, {
		name: "auto_explicit",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:   "https://dns.example/dns-query",
			Mode:       "auto",
			ConfigList: validList,
		}},
	}, {
		name: "required_discovery",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:  "tls://dns.example",
			Mode:      "required",
			Discovery: "tls://1.1.1.1",
		}},
	}, {
		name: "missing_source",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream: "https://dns.example/dns-query",
			Mode:     "required",
		}},
		wantErr: "requires config_list or discovery",
	}, {
		name: "plaintext_target",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:   "udp://8.8.8.8",
			Mode:       "auto",
			ConfigList: validList,
		}},
		wantErr: "requires an encrypted upstream",
	}, {
		name: "plaintext_discovery",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:  "https://dns.example/dns-query",
			Mode:      "auto",
			Discovery: "8.8.8.8:53",
		}},
		wantErr: "discovery resolver must be encrypted",
	}, {
		name: "self_discovery",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:  "https://dns.example/dns-query",
			Mode:      "auto",
			Discovery: "https://dns.example/dns-query",
		}},
		wantErr: "cannot be the upstream itself",
	}, {
		name: "duplicate",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream:   "https://dns.example/dns-query",
			Mode:       "auto",
			ConfigList: validList,
		}, {
			Upstream:   "https://dns.example/dns-query",
			Mode:       "off",
			ConfigList: "",
		}},
		wantErr: "duplicate config",
	}, {
		name: "invalid_mode",
		entries: []configmgr.UpstreamECHConfig{{
			Upstream: "https://dns.example/dns-query",
			Mode:     "sometimes",
		}},
		wantErr: "unsupported mode",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkUpstreamECH(tc.entries)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestBuildUpstreamECHConfigs(t *testing.T) {
	list := []byte("test-ech-config-list")
	encoded := base64.StdEncoding.EncodeToString(list)
	base := &upstream.Options{}

	configs, closers, err := buildUpstreamECHConfigs([]configmgr.UpstreamECHConfig{{
		Upstream:   "https://dns.example/dns-query",
		Mode:       "required",
		ConfigList: encoded,
	}}, base)
	require.NoError(t, err)
	assert.Empty(t, closers)
	require.Contains(t, configs, "https://dns.example/dns-query")
	assert.Equal(t, upstream.ECHModeRequired, configs["https://dns.example/dns-query"].Mode)
	assert.Equal(t, list, configs["https://dns.example/dns-query"].ConfigList)
}

func TestBuildUpstreamECHConfigsDiscoveryCleanup(t *testing.T) {
	base := &upstream.Options{
		Logger: nil,
	}

	configs, closers, err := buildUpstreamECHConfigs([]configmgr.UpstreamECHConfig{{
		Upstream:  "https://dns.example/dns-query",
		Mode:      "auto",
		Discovery: "tls://127.0.0.1:853",
	}, {
		Upstream: "udp://8.8.8.8",
		Mode:     "required",
	}}, base)
	require.Error(t, err)
	assert.Nil(t, configs)
	assert.Nil(t, closers)
}

func TestBuildUpstreamECHConfigsSkipsOff(t *testing.T) {
	configs, closers, err := buildUpstreamECHConfigs([]configmgr.UpstreamECHConfig{{
		Upstream: "https://dns.example/dns-query",
		Mode:     "off",
	}}, &upstream.Options{})
	require.NoError(t, err)
	assert.Empty(t, configs)
	assert.Empty(t, closers)
}

func TestIsEncryptedUpstreamURL(t *testing.T) {
	testCases := []struct {
		raw  string
		want bool
	}{
		{raw: "https://dns.example/dns-query", want: true},
		{raw: "h3://dns.example/dns-query", want: true},
		{raw: "tls://dns.example", want: true},
		{raw: "quic://dns.example", want: true},
		{raw: "8.8.8.8:53", want: false},
		{raw: "udp://8.8.8.8", want: false},
		{raw: "not a url %", want: false},
		{raw: "://", want: false},
	}
	for _, tc := range testCases {
		assert.Equal(t, tc.want, isEncryptedUpstreamURL(tc.raw), "raw=%q", tc.raw)
	}

	assert.True(t, sameResolverEndpoint("https://DNS.example/q", " https://dns.example/q "))
	assert.True(t, isEncryptedUpstreamURL("tls://"+net.JoinHostPort("1.1.1.1", "853")))
}
