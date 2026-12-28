package report

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// LoadKey returns fs.ErrNotExist when the machine has no key yet.
func LoadKey(file string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("Can't use %s: it is damaged.", file)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func LoadOrCreateKey(file string) (key ed25519.PrivateKey, created bool, err error) {
	key, err = LoadKey(file)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, false, err
	}
	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	// Linking a finished file means a crash can't leave half a key, and an
	// existing key is never replaced. CreateTemp makes it readable by root only.
	temp, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return nil, false, err
	}
	defer os.Remove(temp.Name())
	_, err = temp.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
	if err := errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return nil, false, err
	}
	if err := os.Link(temp.Name(), file); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

func Public(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

// Fingerprint is short enough to copy by hand: 128 bits in groups of four.
func Fingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	var groups []string
	for i := 0; i < 16; i += 2 {
		groups = append(groups, fmt.Sprintf("%x", sum[i:i+2]))
	}
	return strings.Join(groups, " ")
}
