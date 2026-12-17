package aghtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/AdguardTeam/golibs/netutil"
)

const (
	echConfigVersion = 0xfe0d
	maxECHFileSize   = 1 << 20
	maxECHKeys       = 8
)

// ECHKeyFile is the restricted private key file used by incoming ECH
// listeners.  ConfigList is the serialized ECHConfigList published in HTTPS
// or SVCB records; each key must correspond to one entry in ConfigList.
type ECHKeyFile struct {
	ConfigList string        `json:"config_list"`
	Keys       []ECHKeyEntry `json:"keys"`
}

// ECHKeyEntry is one private ECH key and its byte-for-byte public config.
type ECHKeyEntry struct {
	Config      string `json:"config"`
	PrivateKey  string `json:"private_key"`
	SendAsRetry bool   `json:"send_as_retry"`
}

// ECHPublicConfig is the non-secret publication artifact for an ECH key file.
type ECHPublicConfig struct {
	ConfigList string `json:"ech_config_list"`
	PublicName string `json:"public_name"`
	DNSRecord  string `json:"dns_record"`
}

type parsedECHConfig struct {
	id         uint8
	kemID      uint16
	publicKey  []byte
	publicName string
	maxNameLen uint8
	raw        []byte
}

// GenerateECHKeyFile creates a new private ECH key file for one endpoint.
// It uses DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-128-GCM, which are
// supported by the Go TLS implementation used by AdGuard Home.
func GenerateECHKeyFile(
	publicName string,
	keyID uint8,
	maxNameLen uint8,
) (privateJSON, publicJSON []byte, err error) {
	publicName = strings.ToLower(strings.TrimSuffix(publicName, "."))
	err = netutil.ValidateDomainName(publicName)
	if err != nil {
		return nil, nil, fmt.Errorf("public name: %w", err)
	}
	if maxNameLen == 0 {
		return nil, nil, fmt.Errorf("max_name_len must be greater than zero")
	}

	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generating ech key: %w", err)
	}

	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("encoding ech private key: %w", err)
	}

	cfg := marshalECHConfig(
		keyID,
		kem.ID(),
		priv.PublicKey().Bytes(),
		publicName,
		maxNameLen,
	)
	list := marshalECHConfigList(cfg)

	file := ECHKeyFile{
		ConfigList: base64.StdEncoding.EncodeToString(list),
		Keys: []ECHKeyEntry{{
			Config:      base64.StdEncoding.EncodeToString(cfg),
			PrivateKey:  base64.StdEncoding.EncodeToString(privBytes),
			SendAsRetry: true,
		}},
	}
	privateJSON, err = json.MarshalIndent(&file, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encoding ech key file: %w", err)
	}
	privateJSON = append(privateJSON, '\n')

	pub := ECHPublicConfig{
		ConfigList: file.ConfigList,
		PublicName: publicName,
		DNSRecord:  fmt.Sprintf(`HTTPS 1 . alpn="h2,h3" ech="%s"`, file.ConfigList),
	}
	publicJSON, err = json.MarshalIndent(&pub, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encoding public ech config: %w", err)
	}
	publicJSON = append(publicJSON, '\n')

	return privateJSON, publicJSON, nil
}

// AppendECHKeyFile adds a newly generated key to an existing private ECH key
// file for key rotation.  It returns the updated private file and the new
// public publication artifact.  Existing keys are preserved in order.
func AppendECHKeyFile(
	data []byte,
	keyID uint8,
	maxNameLen uint8,
) (privateJSON, publicJSON []byte, err error) {
	var file ECHKeyFile
	err = json.Unmarshal(data, &file)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding existing ech key file: %w", err)
	}
	if len(file.Keys) == 0 || len(file.Keys) > maxECHKeys {
		return nil, nil, fmt.Errorf("ech key file must contain between 1 and %d keys", maxECHKeys)
	}
	if len(file.Keys) >= maxECHKeys {
		return nil, nil, fmt.Errorf("ech key file already contains the maximum of %d keys", maxECHKeys)
	}

	oldList, err := base64.StdEncoding.DecodeString(file.ConfigList)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding existing ech config_list: %w", err)
	}
	oldConfigs, err := splitECHConfigList(oldList)
	if err != nil {
		return nil, nil, err
	}
	if len(oldConfigs) != len(file.Keys) {
		return nil, nil, fmt.Errorf(
			"ech config_list has %d configs but key file has %d keys",
			len(oldConfigs),
			len(file.Keys),
		)
	}

	firstCfg, err := parseECHConfig(oldConfigs[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parsing existing ech config: %w", err)
	}
	for i, cfgBytes := range oldConfigs {
		cfg, parseErr := parseECHConfig(cfgBytes)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("parsing existing ech config %d: %w", i, parseErr)
		}
		if cfg.publicName != firstCfg.publicName {
			return nil, nil, fmt.Errorf("all ech keys must use the same public_name")
		}
		if cfg.id == keyID {
			return nil, nil, fmt.Errorf("ech config id %d already exists", keyID)
		}
	}

	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generating ech key: %w", err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("encoding ech private key: %w", err)
	}
	if maxNameLen == 0 {
		maxNameLen = firstCfg.maxNameLen
	}
	cfgBytes := marshalECHConfig(
		keyID,
		kem.ID(),
		priv.PublicKey().Bytes(),
		firstCfg.publicName,
		maxNameLen,
	)
	newConfigs := append(oldConfigs, cfgBytes)
	file.ConfigList = base64.StdEncoding.EncodeToString(marshalECHConfigList(newConfigs...))
	file.Keys = append(file.Keys, ECHKeyEntry{
		Config:      base64.StdEncoding.EncodeToString(cfgBytes),
		PrivateKey:  base64.StdEncoding.EncodeToString(privBytes),
		SendAsRetry: true,
	})

	privateJSON, err = json.MarshalIndent(&file, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encoding ech key file: %w", err)
	}
	privateJSON = append(privateJSON, '\n')

	pub := ECHPublicConfig{
		ConfigList: file.ConfigList,
		PublicName: firstCfg.publicName,
		DNSRecord:  fmt.Sprintf(`HTTPS 1 . alpn="h2,h3" ech="%s"`, file.ConfigList),
	}
	publicJSON, err = json.MarshalIndent(&pub, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encoding public ech config: %w", err)
	}
	publicJSON = append(publicJSON, '\n')

	return privateJSON, publicJSON, nil
}

// LoadECHConfigFile loads a restricted key file, validates every key/config
// pair and the advertised list, and verifies that leaf covers the outer public
// name.  The returned slices are fresh copies.
func LoadECHConfigFile(
	path string,
	leaf *x509.Certificate,
) (keys []tls.EncryptedClientHelloKey, list []byte, err error) {
	if leaf == nil {
		return nil, nil, fmt.Errorf("tls certificate has no parsed leaf")
	}

	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("checking ech key file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("ech key file must be a regular file")
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf(
			"ech key file %q has insecure permissions %03o; require 0600 or stricter",
			path,
			fi.Mode().Perm(),
		)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening ech key file: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxECHFileSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("reading ech key file: %w", err)
	}
	if len(data) > maxECHFileSize {
		return nil, nil, fmt.Errorf("ech key file exceeds %d bytes", maxECHFileSize)
	}

	var file ECHKeyFile
	err = json.Unmarshal(data, &file)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding ech key file: %w", err)
	}
	if len(file.Keys) == 0 || len(file.Keys) > maxECHKeys {
		return nil, nil, fmt.Errorf("ech key file must contain between 1 and %d keys", maxECHKeys)
	}

	list, err = base64.StdEncoding.DecodeString(file.ConfigList)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding ech config_list: %w", err)
	}

	configs, err := splitECHConfigList(list)
	if err != nil {
		return nil, nil, err
	}
	if len(configs) != len(file.Keys) {
		return nil, nil, fmt.Errorf(
			"ech config_list has %d configs but key file has %d keys",
			len(configs),
			len(file.Keys),
		)
	}

	seenIDs := map[uint8]struct{}{}
	var outerName string
	keys = make([]tls.EncryptedClientHelloKey, 0, len(file.Keys))
	for i, entry := range file.Keys {
		cfgBytes, decErr := base64.StdEncoding.DecodeString(entry.Config)
		if decErr != nil {
			return nil, nil, fmt.Errorf("decoding ech key %d config: %w", i, decErr)
		}
		if !bytes.Equal(cfgBytes, configs[i]) {
			return nil, nil, fmt.Errorf("ech key %d config does not match config_list", i)
		}

		cfg, parseErr := parseECHConfig(cfgBytes)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("validating ech key %d config: %w", i, parseErr)
		}
		if _, dup := seenIDs[cfg.id]; dup {
			return nil, nil, fmt.Errorf("duplicate ech config id %d", cfg.id)
		}
		seenIDs[cfg.id] = struct{}{}

		if i == 0 {
			outerName = cfg.publicName
		} else if cfg.publicName != outerName {
			return nil, nil, fmt.Errorf("all ech keys must use the same public_name")
		}

		privBytes, keyErr := base64.StdEncoding.DecodeString(entry.PrivateKey)
		if keyErr != nil {
			return nil, nil, fmt.Errorf("decoding ech key %d private key: %w", i, keyErr)
		}
		keyErr = validateECHKeyPair(cfg, privBytes)
		if keyErr != nil {
			return nil, nil, fmt.Errorf("validating ech key %d pair: %w", i, keyErr)
		}

		keys = append(keys, tls.EncryptedClientHelloKey{
			Config:      bytes.Clone(cfgBytes),
			PrivateKey:  bytes.Clone(privBytes),
			SendAsRetry: entry.SendAsRetry,
		})
	}

	err = leaf.VerifyHostname(outerName)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"tls certificate does not cover ech public_name %q: %w",
			outerName,
			err,
		)
	}

	return keys, bytes.Clone(list), nil
}

func validateECHKeyPair(cfg *parsedECHConfig, privBytes []byte) (err error) {
	var curve ecdh.Curve
	switch cfg.kemID {
	case 0x0010:
		curve = ecdh.P256()
	case 0x0011:
		curve = ecdh.P384()
	case 0x0012:
		curve = ecdh.P521()
	case 0x0020:
		curve = ecdh.X25519()
	default:
		return fmt.Errorf("unsupported HPKE KEM id 0x%04x", cfg.kemID)
	}

	priv, err := curve.NewPrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("invalid private key for KEM 0x%04x: %w", cfg.kemID, err)
	}
	if subtle.ConstantTimeCompare(priv.PublicKey().Bytes(), cfg.publicKey) != 1 {
		return fmt.Errorf("private key does not match config public key")
	}

	return nil
}

func parseECHConfig(data []byte) (cfg *parsedECHConfig, err error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("ECHConfig is too short")
	}
	if binary.BigEndian.Uint16(data[:2]) != echConfigVersion {
		return nil, fmt.Errorf(
			"unsupported ECHConfig version 0x%04x",
			binary.BigEndian.Uint16(data[:2]),
		)
	}
	bodyLen := int(binary.BigEndian.Uint16(data[2:4]))
	body := data[4:]
	if len(body) != bodyLen {
		return nil, fmt.Errorf("ECHConfig length mismatch")
	}
	if len(body) < 9 {
		return nil, fmt.Errorf("ECHConfig body is too short")
	}

	cfg = &parsedECHConfig{
		id:  body[0],
		raw: bytes.Clone(data),
	}
	pos := 1
	cfg.kemID = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2

	pubLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pubLen == 0 || pos+pubLen > len(body) {
		return nil, fmt.Errorf("invalid ECHConfig public key length")
	}
	cfg.publicKey = bytes.Clone(body[pos : pos+pubLen])
	pos += pubLen

	if pos+2 > len(body) {
		return nil, fmt.Errorf("missing ECHConfig cipher suites")
	}
	ciphersLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if ciphersLen == 0 || ciphersLen%4 != 0 || pos+ciphersLen > len(body) {
		return nil, fmt.Errorf("invalid ECHConfig cipher suites length")
	}
	pos += ciphersLen

	if pos+2 > len(body) {
		return nil, fmt.Errorf("missing ECHConfig public name")
	}
	cfg.maxNameLen = body[pos]
	pos++
	if cfg.maxNameLen == 0 {
		return nil, fmt.Errorf("ECHConfig max_name_len must be greater than zero")
	}
	nameLen := int(body[pos])
	pos++
	if nameLen == 0 || pos+nameLen > len(body) {
		return nil, fmt.Errorf("invalid ECHConfig public name length")
	}
	cfg.publicName = strings.ToLower(string(body[pos : pos+nameLen]))
	pos += nameLen

	if strings.HasSuffix(cfg.publicName, ".") {
		return nil, fmt.Errorf("ECHConfig public_name must not have a trailing dot")
	}
	if nameErr := netutil.ValidateDomainName(cfg.publicName); nameErr != nil {
		return nil, fmt.Errorf("invalid ECHConfig public_name: %w", nameErr)
	}

	if pos+2 > len(body) {
		return nil, fmt.Errorf("missing ECHConfig extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos != len(body)-extLen {
		return nil, fmt.Errorf("invalid ECHConfig extensions length")
	}

	return cfg, nil
}

func splitECHConfigList(data []byte) (configs [][]byte, err error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("ECHConfigList is too short")
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if listLen != len(data)-2 {
		return nil, fmt.Errorf("ECHConfigList length mismatch")
	}
	rest := data[2:]
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, fmt.Errorf("truncated ECHConfig in list")
		}
		cfgLen := int(binary.BigEndian.Uint16(rest[2:4]))
		if cfgLen == 0 || len(rest) < 4+cfgLen {
			return nil, fmt.Errorf("invalid ECHConfig length in list")
		}
		configs = append(configs, bytes.Clone(rest[:4+cfgLen]))
		rest = rest[4+cfgLen:]
	}
	if len(configs) == 0 {
		return nil, fmt.Errorf("ECHConfigList is empty")
	}

	return configs, nil
}

// ECHPublicNameFromList returns the outer public name advertised by the first
// config in a serialized ECHConfigList.  It is safe to expose the public name
// and the config list itself; private keys are never part of a config list.
func ECHPublicNameFromList(list []byte) (name string, err error) {
	configs, err := splitECHConfigList(list)
	if err != nil {
		return "", err
	}

	cfg, err := parseECHConfig(configs[0])
	if err != nil {
		return "", err
	}

	return cfg.publicName, nil
}

func marshalECHConfig(
	keyID uint8,
	kemID uint16,
	publicKey []byte,
	publicName string,
	maxNameLen uint8,
) (cfg []byte) {
	body := make([]byte, 0, 64+len(publicName))
	body = append(body, keyID)
	body = binary.BigEndian.AppendUint16(body, kemID)
	body = binary.BigEndian.AppendUint16(body, uint16(len(publicKey)))
	body = append(body, publicKey...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001) // HKDF-SHA256
	body = binary.BigEndian.AppendUint16(body, 0x0001) // AES-128-GCM
	body = append(body, maxNameLen)
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0) // extensions

	cfg = binary.BigEndian.AppendUint16(nil, echConfigVersion)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	return cfg
}

func marshalECHConfigList(configs ...[]byte) (list []byte) {
	list = make([]byte, 2)
	for _, cfg := range configs {
		list = append(list, cfg...)
	}
	binary.BigEndian.PutUint16(list, uint16(len(list)-2))

	return list
}
