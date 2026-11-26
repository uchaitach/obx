package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptDecryptAndAAD(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	rawKey, err := GenerateMasterKey(keyPath)
	if err != nil {
		t.Fatalf("GenerateMasterKey failed: %v", err)
	}
	ZeroBytes(rawKey)

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("expected 0400 permission, got %o", info.Mode().Perm())
	}

	v, err := LoadMasterKey(keyPath)
	if err != nil {
		t.Fatalf("LoadMasterKey failed: %v", err)
	}
	defer v.Close()

	aad := AccountAAD("ob_prod_01", "t_pay", "ro_t_pay")
	secret := []byte("Str0ng!Pass#2026")
	ct, nonce, err := v.Encrypt(secret, aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	pt, err := v.Decrypt(ct, nonce, aad)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if string(pt) != string(secret) {
		t.Fatalf("decrypted mismatch: got %q want %q", pt, secret)
	}

	// Tampered AAD must fail
	wrongAAD := AccountAAD("ob_prod_01", "t_other", "ro_t_pay")
	if _, err := v.Decrypt(ct, nonce, wrongAAD); err == nil {
		t.Fatal("expected decryption failure with wrong AAD")
	}
}

func TestArgon2idPassphrase(t *testing.T) {
	encoded, err := HashPassphrase("VaultMaster!99")
	if err != nil {
		t.Fatalf("HashPassphrase failed: %v", err)
	}
	ok, err := VerifyPassphrase("VaultMaster!99", encoded)
	if err != nil || !ok {
		t.Fatalf("VerifyPassphrase expected true, got ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassphrase("wrong-pass", encoded)
	if err != nil || ok {
		t.Fatalf("VerifyPassphrase expected false for wrong passphrase, got ok=%v err=%v", ok, err)
	}
}

func TestGenerateSafePassword(t *testing.T) {
	excl := "@#'\"$`\\"
	for i := 0; i < 20; i++ {
		pw, err := GenerateSafePassword(18, excl)
		if err != nil {
			t.Fatalf("GenerateSafePassword failed: %v", err)
		}
		if len(pw) != 18 {
			t.Fatalf("expected length 18, got %d", len(pw))
		}
		for _, ch := range excl {
			if strings.ContainsRune(pw, ch) {
				t.Fatalf("password %q contains excluded char %q", pw, ch)
			}
		}
	}
}
