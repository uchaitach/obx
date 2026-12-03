package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	MasterKeySize = 32 // AES-256
	NonceSize     = 12 // 96-bit GCM nonce

	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// Vault wraps an AES-256-GCM master key in memory.
type Vault struct {
	key []byte
}

func New(masterKey []byte) (*Vault, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("invalid master key length %d: expected %d", len(masterKey), MasterKeySize)
	}
	copied := make([]byte, MasterKeySize)
	copy(copied, masterKey)
	return &Vault{key: copied}, nil
}

func (v *Vault) Close() {
	ZeroBytes(v.key)
}

func GenerateMasterKey(path string) ([]byte, error) {
	key := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate random key: %w", err)
	}
	if err := WriteMasterKey(path, key); err != nil {
		ZeroBytes(key)
		return nil, err
	}
	return key, nil
}

func WriteMasterKey(path string, key []byte) error {
	if len(key) != MasterKeySize {
		return fmt.Errorf("invalid master key size %d", len(key))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir for master key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(encoded), 0o400); err != nil {
		return fmt.Errorf("write master key: %w", err)
	}
	if err := os.Chmod(tmp, 0o400); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod master key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename master key: %w", err)
	}
	return nil
}

func LoadMasterKey(path string) (*Vault, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat master key %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("master key %s has overly permissive mode %o (want 0400)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key %s: %w", path, err)
	}
	defer ZeroBytes(raw)

	trimmed := strings.TrimSpace(string(raw))
	key, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode master key %s: %w", path, err)
	}
	defer ZeroBytes(key)
	return New(key)
}

func (v *Vault) Encrypt(plaintext []byte, aad string) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = aead.Seal(nil, nonce, plaintext, []byte(aad))
	return ciphertext, nonce, nil
}

func (v *Vault) Decrypt(ciphertext, nonce []byte, aad string) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("decrypt failed (invalid key or AAD mismatch): %w", err)
	}
	return pt, nil
}

func AccountAAD(clusterName, tenantName, username string) string {
	return fmt.Sprintf("account:%s:%s:%s", clusterName, tenantName, username)
}

func ClusterSysAAD(clusterName, sysUser string) string {
	return fmt.Sprintf("cluster_sys:%s:%s", clusterName, sysUser)
}

func OCPSourceAAD(name string) string {
	return fmt.Sprintf("ocp:%s", name)
}

func OCPSourceAdminAAD(name string) string {
	return fmt.Sprintf("ocp_admin:%s", name)
}

func PresetAAD(name string) string {
	return fmt.Sprintf("preset:%s", name)
}

func ProbePoolAAD(poolType string) string {
	return fmt.Sprintf("probe_pool:%s", poolType)
}

func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func HashPassphrase(passphrase string) (string, error) {
	if passphrase == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer ZeroBytes(hash)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func VerifyPassphrase(passphrase, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, fmt.Errorf("parse argon2id params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	actual := argon2.IDKey([]byte(passphrase), salt, t, m, p, uint32(len(expectedHash)))
	defer ZeroBytes(actual)

	return subtle.ConstantTimeCompare(actual, expectedHash) == 1, nil
}

const (
	upperChars   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	lowerChars   = "abcdefghijkmnopqrstuvwxyz"
	digitChars   = "23456789"
	symbolChars  = "!%^&*_+-=.:?"
	defaultExcl  = "@#'\"$`\\"
)

// GenerateSafePassword creates a strong random password with upper, lower, digit, and symbol
// while strictly excluding OB connection-string and shell escape characters.
func GenerateSafePassword(length int, excludeChars string) (string, error) {
	if length < 12 {
		length = 16
	}
	if excludeChars == "" {
		excludeChars = defaultExcl
	}
	filter := func(pool string) string {
		var sb strings.Builder
		for _, r := range pool {
			if !strings.ContainsRune(excludeChars, r) {
				sb.WriteRune(r)
			}
		}
		return sb.String()
	}

	pools := []string{
		filter(upperChars),
		filter(lowerChars),
		filter(digitChars),
		filter(symbolChars),
	}
	var all strings.Builder
	for _, p := range pools {
		if len(p) == 0 {
			return "", errors.New("character pool empty after exclusions")
		}
		all.WriteString(p)
	}
	combined := all.String()

	buf := make([]byte, length)
	for i := 0; i < len(pools); i++ {
		ch, err := randChar(pools[i])
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(pools); i < length; i++ {
		ch, err := randChar(combined)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	// Fisher-Yates shuffle
	for i := len(buf) - 1; i > 0; i-- {
		nBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(nBig.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}
	res := string(buf)
	ZeroBytes(buf)
	return res, nil
}

func randChar(pool string) (byte, error) {
	nBig, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	if err != nil {
		return 0, err
	}
	return pool[nBig.Int64()], nil
}
