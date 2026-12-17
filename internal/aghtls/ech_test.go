package aghtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCertWithDNSNames(tb testing.TB, names ...string) (certPEM, keyPEM []byte) {
	tb.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(tb, err)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(tb, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(tb, err)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM
}

// writeECHFile writes data to a new restricted ECH key file in tb's temporary
// directory and returns its path.
func writeECHFile(tb testing.TB, data []byte) (path string) {
	tb.Helper()

	path = filepath.Join(tb.TempDir(), "ech.json")
	require.NoError(tb, os.WriteFile(path, data, 0o600))

	return path
}

func TestGenerateAndLoadECHConfig(t *testing.T) {
	const (
		publicName = "public.example"
		secretName = "secret.example"
	)

	certPEM, keyPEM := newCertWithDNSNames(t, publicName, secretName)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	privateJSON, publicJSON, err := GenerateECHKeyFile(publicName, 7, 64)
	require.NoError(t, err)

	var privateFile ECHKeyFile
	require.NoError(t, json.Unmarshal(privateJSON, &privateFile))
	assert.True(t, privateFile.Keys[0].SendAsRetry)

	var publicFile ECHPublicConfig
	require.NoError(t, json.Unmarshal(publicJSON, &publicFile))
	assert.Equal(t, publicName, publicFile.PublicName)
	assert.NotEmpty(t, publicFile.DNSRecord)
	assert.NotContains(t, string(publicJSON), privateFile.Keys[0].PrivateKey)

	path := writeECHFile(t, privateJSON)
	keys, list, err := LoadECHConfigFile(path, cert.Leaf)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, publicFile.ConfigList, base64.StdEncoding.EncodeToString(list))
	assert.True(t, keys[0].SendAsRetry)

	// The loaded key set and config list must result in an ECH handshake with
	// an ordinary fallback still working.
	serverConf := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
	}

	t.Run("ech_accepted", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(cert.Leaf)

		clientConn, serverConn := net.Pipe()
		defer func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		}()

		serverErr := make(chan error, 1)
		go func() {
			serverErr <- tls.Server(serverConn, serverConf.Clone()).Handshake()
		}()

		client := tls.Client(clientConn, &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			RootCAs:                        pool,
			ServerName:                     secretName,
			EncryptedClientHelloConfigList: list,
		})
		err = client.Handshake()
		require.NoError(t, err)
		assert.True(t, client.ConnectionState().ECHAccepted)
		require.NoError(t, <-serverErr)
	})

	t.Run("ordinary_client", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(cert.Leaf)

		clientConn, serverConn := net.Pipe()
		defer func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		}()

		serverErr := make(chan error, 1)
		go func() {
			serverErr <- tls.Server(serverConn, serverConf.Clone()).Handshake()
		}()

		client := tls.Client(clientConn, &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: publicName,
		})
		require.NoError(t, client.Handshake())
		assert.False(t, client.ConnectionState().ECHAccepted)
		require.NoError(t, <-serverErr)
	})
}

func TestLoadECHConfigFileRejects(t *testing.T) {
	const publicName = "public.example"

	certPEM, keyPEM := newCertWithDNSNames(t, publicName)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	privateJSON, _, err := GenerateECHKeyFile(publicName, 1, 64)
	require.NoError(t, err)

	t.Run("malformed_json", func(t *testing.T) {
		path := writeECHFile(t, []byte("{not json"))
		_, _, err = LoadECHConfigFile(path, cert.Leaf)
		assert.Error(t, err)
	})

	t.Run("wrong_public_name", func(t *testing.T) {
		otherJSON, _, genErr := GenerateECHKeyFile("other.example", 1, 64)
		require.NoError(t, genErr)

		path := writeECHFile(t, otherJSON)
		_, _, err = LoadECHConfigFile(path, cert.Leaf)
		assert.ErrorContains(t, err, "does not cover ech public_name")
	})

	t.Run("mismatched_private_key", func(t *testing.T) {
		var f ECHKeyFile
		require.NoError(t, json.Unmarshal(privateJSON, &f))

		otherJSON, _, genErr := GenerateECHKeyFile(publicName, 1, 64)
		require.NoError(t, genErr)
		var other ECHKeyFile
		require.NoError(t, json.Unmarshal(otherJSON, &other))

		f.Keys[0].PrivateKey = other.Keys[0].PrivateKey
		bad, marshalErr := json.Marshal(&f)
		require.NoError(t, marshalErr)

		path := writeECHFile(t, bad)
		_, _, err = LoadECHConfigFile(path, cert.Leaf)
		assert.ErrorContains(t, err, "does not match config public key")
	})

	t.Run("config_list_mismatch", func(t *testing.T) {
		var f ECHKeyFile
		require.NoError(t, json.Unmarshal(privateJSON, &f))

		f.ConfigList = ""
		bad, marshalErr := json.Marshal(&f)
		require.NoError(t, marshalErr)

		path := writeECHFile(t, bad)
		_, _, err = LoadECHConfigFile(path, cert.Leaf)
		assert.Error(t, err)
	})

	t.Run("insecure_permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permission bits are not enforced on Windows")
		}

		path := filepath.Join(t.TempDir(), "ech.json")
		require.NoError(t, os.WriteFile(path, privateJSON, 0o644))

		_, _, err = LoadECHConfigFile(path, cert.Leaf)
		assert.ErrorContains(t, err, "insecure permissions")
	})
}

func TestAppendECHKeyFile(t *testing.T) {
	const publicName = "public.example"

	first, _, err := GenerateECHKeyFile(publicName, 1, 64)
	require.NoError(t, err)

	second, publicJSON, err := AppendECHKeyFile(first, 2, 0)
	require.NoError(t, err)

	var public ECHPublicConfig
	require.NoError(t, json.Unmarshal(publicJSON, &public))
	assert.Equal(t, publicName, public.PublicName)

	var file ECHKeyFile
	require.NoError(t, json.Unmarshal(second, &file))
	require.Len(t, file.Keys, 2)
	assert.Equal(t, file.ConfigList, public.ConfigList)

	certPEM, keyPEM := newCertWithDNSNames(t, publicName)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	path := writeECHFile(t, second)
	keys, _, err := LoadECHConfigFile(path, cert.Leaf)
	require.NoError(t, err)
	assert.Len(t, keys, 2)

	// A duplicate key ID must be rejected.
	_, _, err = AppendECHKeyFile(second, 2, 0)
	assert.ErrorContains(t, err, "already exists")
}

func TestDefaultManager_ECHReloadAtomically(t *testing.T) {
	const publicName = "public.example"

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	echPath := filepath.Join(dir, "ech.json")

	certPEM, keyPEM := newCertWithDNSNames(t, publicName)
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

	firstJSON, _, err := GenerateECHKeyFile(publicName, 1, 64)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(echPath, firstJSON, 0o600))

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	mgr, err := NewDefaultManager(ctx, &DefaultManagerConfig{
		Logger:  testLogger,
		Watcher: aghos.EmptyFSWatcher{},
		ExtendedTLSConfig: &ExtendedTLSConfig{
			Enabled:         true,
			ECHEnabled:      true,
			CertificatePath: certPath,
			PrivateKeyPath:  keyPath,
			ECHConfigFile:   echPath,
		},
	})
	require.NoError(t, err)

	firstConf := mgr.ExtendedTLSConfig()
	require.Len(t, firstConf.ECHKeys, 1)
	firstConfig := firstConf.ECHKeys[0].Config
	assert.Equal(t, uint16(tls.VersionTLS13), mgr.TLSConfig().MinVersion)
	require.Len(t, mgr.TLSConfig().EncryptedClientHelloKeys, 1)

	// A bad reload must keep the last working key set.
	require.NoError(t, os.WriteFile(echPath, []byte("not json"), 0o600))
	bumpMTime(t, echPath)
	mgr.reload(ctx)

	afterBad := mgr.ExtendedTLSConfig()
	require.Len(t, afterBad.ECHKeys, 1)
	assert.Equal(t, firstConfig, afterBad.ECHKeys[0].Config)
	require.Len(t, mgr.TLSConfig().EncryptedClientHelloKeys, 1)

	// A valid reload must swap in the new key set.
	secondJSON, _, err := GenerateECHKeyFile(publicName, 2, 64)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(echPath, secondJSON, 0o600))
	bumpMTime(t, echPath)
	mgr.reload(ctx)

	afterGood := mgr.ExtendedTLSConfig()
	require.Len(t, afterGood.ECHKeys, 1)
	assert.NotEqual(t, firstConfig, afterGood.ECHKeys[0].Config)
	tlsConf := mgr.TLSConfig()
	require.Len(t, tlsConf.EncryptedClientHelloKeys, 1)
	assert.Equal(t, afterGood.ECHKeys[0].Config, tlsConf.EncryptedClientHelloKeys[0].Config)
}

func bumpMTime(tb testing.TB, path string) {
	tb.Helper()

	future := time.Now().Add(time.Minute)
	require.NoError(tb, os.Chtimes(path, future, future))
}
