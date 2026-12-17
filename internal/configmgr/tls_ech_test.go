package configmgr

import (
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSECHEnabledDefaultsOff(t *testing.T) {
	conf := (&TLSConfig{Enabled: true}).ToInternal()
	assert.False(t, conf.ECHEnabled)
	assert.Empty(t, conf.ECHConfigFile)

	out := NewTLSConfig(&aghtls.ExtendedTLSConfig{Enabled: true})
	assert.False(t, out.ECHEnabled)
}

func TestTLSECHConfigValidation(t *testing.T) {
	conf := &TLSConfig{
		Enabled:    true,
		ECHEnabled: true,
	}
	require.ErrorContains(t, conf.Validate(), "ech_config_file is required")

	conf.ECHConfigFile = "/var/lib/AdGuardHome/ech.json"
	assert.NoError(t, conf.Validate())
}
