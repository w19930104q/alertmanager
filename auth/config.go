// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v2"
)

// UserConfig describes one username and password credential.
type UserConfig struct {
	// Username is the exact Basic Auth username.
	Username string `yaml:"username"`
	// Role is admin, user, or viewer. An empty role defaults to read-only.
	Role string `yaml:"role"`
	// Password is the plaintext password. Prefer PasswordFile or PasswordSHA256.
	Password string `yaml:"password"`
	// PasswordFile contains the password. Trailing line endings are removed.
	PasswordFile string `yaml:"password_file"`
	// PasswordSHA256 is the lowercase or uppercase hex SHA-256 digest of the password.
	PasswordSHA256 string `yaml:"password_sha256"`
}

// TokenConfig describes one bearer API token.
type TokenConfig struct {
	// Name is the audit name for the token.
	Name string `yaml:"name"`
	// Role is admin, user, or viewer. An empty role defaults to read-only.
	Role string `yaml:"role"`
	// Token is the plaintext bearer token. Prefer TokenFile or TokenSHA256.
	Token string `yaml:"token"`
	// TokenFile contains the token. Trailing line endings are removed.
	TokenFile string `yaml:"token_file"`
	// TokenSHA256 is the hex SHA-256 digest of the token.
	TokenSHA256 string `yaml:"token_sha256"`
}

// Config is the root schema for the management API authentication file.
type Config struct {
	// Users contains username/password credentials.
	Users []UserConfig `yaml:"users"`
	// Tokens contains bearer token credentials.
	Tokens []TokenConfig `yaml:"tokens"`
}

// ParseConfig parses and strictly validates an authentication configuration.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse auth config: %w", err)
	}
	return cfg, nil
}

// LoadConfigFile reads an authentication configuration and builds an
// Authenticator. Relative secret file paths are resolved relative to the
// configuration file directory.
func LoadConfigFile(path string) (*Authenticator, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auth config %q: %w", path, err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(path)
	resolveSecretPath := func(secretPath string) string {
		if secretPath == "" || filepath.IsAbs(secretPath) {
			return secretPath
		}
		return filepath.Join(baseDir, secretPath)
	}
	for i := range cfg.Users {
		cfg.Users[i].PasswordFile = resolveSecretPath(cfg.Users[i].PasswordFile)
	}
	for i := range cfg.Tokens {
		cfg.Tokens[i].TokenFile = resolveSecretPath(cfg.Tokens[i].TokenFile)
	}
	return NewAuthenticator(cfg)
}

// NormalizeRole converts configured role aliases to the canonical Role type.
// An empty role is treated as the least-privilege ordinary user role.
func NormalizeRole(raw string) (Role, error) {
	switch Role(strings.ToLower(strings.TrimSpace(raw))) {
	case RoleAdmin, "administrator", "superuser":
		return RoleAdmin, nil
	case RoleUser:
		return RoleUser, nil
	case RoleViewer, "read-only", "readonly", "reader":
		return RoleViewer, nil
	case "":
		return RoleUser, nil
	default:
		return "", fmt.Errorf("unsupported role %q: expected %q, %q, or %q", raw, RoleAdmin, RoleUser, RoleViewer)
	}
}

// secretHash resolves exactly one secret representation and returns its
// SHA-256 digest. The returned hash lets the Authenticator compare requests
// without retaining the configured plaintext secret.
func secretHash(plaintext, secretFile, digest string) ([sha256.Size]byte, error) {
	var hash [sha256.Size]byte
	provided := 0
	if plaintext != "" {
		provided++
	}
	if secretFile != "" {
		provided++
	}
	if digest != "" {
		provided++
	}
	if provided != 1 {
		return hash, errors.New("exactly one of plaintext secret, secret_file, or secret_sha256 must be set")
	}
	switch {
	case plaintext != "":
		hash = sha256.Sum256([]byte(plaintext))
	case secretFile != "":
		data, err := os.ReadFile(secretFile)
		if err != nil {
			return hash, fmt.Errorf("read secret file %q: %w", secretFile, err)
		}
		hash = sha256.Sum256(bytes.TrimRight(data, "\r\n"))
	case digest != "":
		decoded, err := hex.DecodeString(strings.TrimSpace(digest))
		if err != nil {
			return hash, fmt.Errorf("decode SHA-256 digest: %w", err)
		}
		if len(decoded) != sha256.Size {
			return hash, fmt.Errorf("SHA-256 digest must be %d bytes after hex decoding, got %d", sha256.Size, len(decoded))
		}
		copy(hash[:], decoded)
	}
	return hash, nil
}
