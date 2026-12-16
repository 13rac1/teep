package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// tomlLocalAccess is shared by Load and UpdateConfig. Only Load resolves
// environment references. Updates preserve the settings in the output file.
type tomlLocalAccess struct {
	APIKey       string   `toml:"api_key,omitempty"`
	APIKeyEnv    string   `toml:"api_key_env,omitempty"`
	AllowedHosts []string `toml:"allowed_hosts,omitempty"`
}

func (a *tomlLocalAccess) validateLocalAccess(meta *toml.MetaData) ([]string, error) {
	if meta.IsDefined("api_key") && meta.IsDefined("api_key_env") {
		return nil, errors.New("api_key and api_key_env are mutually exclusive")
	}
	if meta.IsDefined("api_key") {
		if err := ValidateAPIKey(a.APIKey, "api_key"); err != nil {
			return nil, err
		}
	}
	if meta.IsDefined("api_key_env") {
		if err := validateEnvVarName(a.APIKeyEnv, "api_key_env"); err != nil {
			return nil, err
		}
	}
	return NormalizeAllowedHosts(a.AllowedHosts, "allowed_hosts")
}

// ValidateAPIKey checks that key is non-empty and consists only of printable
// non-whitespace ASCII bytes so it can be sent unambiguously in an HTTP
// Authorization Bearer header. Error messages never include the key value.
func ValidateAPIKey(key, source string) error {
	if key == "" {
		return fmt.Errorf("%s must not be empty", source)
	}
	for i := range len(key) {
		b := key[i]
		if b < 0x21 || b > 0x7e {
			return fmt.Errorf("%s contains invalid characters (must be printable non-whitespace ASCII)", source)
		}
	}
	return nil
}

// validateEnvVarName checks that an api_key_env reference is a non-empty
// environment variable name without whitespace or control characters.
func validateEnvVarName(name, source string) error {
	if name == "" {
		return fmt.Errorf("%s must not be empty", source)
	}
	for i := range len(name) {
		b := name[i]
		if b < 0x21 || b > 0x7e || b == '=' {
			return fmt.Errorf("%s contains invalid environment variable name %q", source, name)
		}
	}
	return nil
}

// NormalizeHost validates and canonicalizes a single HTTP Host header value
// (host or host:port). Hostnames are lowercased, IPv6 literals must be
// bracketed and are canonicalized per RFC 5952, and ports (when present) must
// be canonical decimal integers in 1..65535 without leading zeros.
func NormalizeHost(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("host must not be empty")
	}
	for i := range len(raw) {
		b := raw[i]
		if b < 0x21 || b > 0x7e {
			return "", fmt.Errorf("host %q contains invalid characters", raw)
		}
		switch b {
		case '/', '?', '#', '@', '\\', '*':
			return "", fmt.Errorf("host %q contains forbidden character %q", raw, b)
		}
	}

	if strings.HasPrefix(raw, "[") {
		return normalizeBracketedIPv6Host(raw)
	}
	if strings.ContainsAny(raw, "[]") {
		return "", fmt.Errorf("host %q contains unexpected brackets", raw)
	}

	switch strings.Count(raw, ":") {
	case 0:
		if err := validateHostnameOrIPv4(raw); err != nil {
			return "", fmt.Errorf("host %q: %w", raw, err)
		}
		return strings.ToLower(raw), nil
	case 1:
		host, port, _ := strings.Cut(raw, ":")
		if err := validateHostnameOrIPv4(host); err != nil {
			return "", fmt.Errorf("host %q: %w", raw, err)
		}
		if err := validatePort(port); err != nil {
			return "", fmt.Errorf("host %q: %w", raw, err)
		}
		return strings.ToLower(host) + ":" + port, nil
	default:
		return "", fmt.Errorf("host %q: IPv6 address must be enclosed in brackets", raw)
	}
}

func normalizeBracketedIPv6Host(raw string) (string, error) {
	end := strings.IndexByte(raw, ']')
	if end < 0 {
		return "", fmt.Errorf("host %q: missing closing bracket", raw)
	}
	ipText := raw[1:end]
	addr, err := netip.ParseAddr(ipText)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return "", fmt.Errorf("host %q: invalid bracketed IPv6 address", raw)
	}
	canonical := "[" + addr.String() + "]"
	rest := raw[end+1:]
	if rest == "" {
		return canonical, nil
	}
	if !strings.HasPrefix(rest, ":") {
		return "", fmt.Errorf("host %q: unexpected characters after closing bracket", raw)
	}
	port := rest[1:]
	if err := validatePort(port); err != nil {
		return "", fmt.Errorf("host %q: %w", raw, err)
	}
	return canonical + ":" + port, nil
}

func validatePort(port string) error {
	if port == "" {
		return errors.New("port must not be empty")
	}
	if port[0] == '0' {
		return fmt.Errorf("port %q must not have leading zeros", port)
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("port %q must contain only digits", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port %q out of range (1-65535)", port)
	}
	return nil
}

func validateHostnameOrIPv4(host string) error {
	if host == "" {
		return errors.New("hostname must not be empty")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() || addr.Zone() != "" {
			return errors.New("invalid IPv4 address")
		}
		return nil
	}
	if isAllDigitsAndDots(host) {
		return errors.New("invalid IPv4 address")
	}
	if len(host) > 253 {
		return errors.New("hostname exceeds 253 characters")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return errors.New("hostname must not start or end with a dot")
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("hostname contains invalid label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("hostname label must not start or end with hyphen")
		}
		for i := range len(label) {
			b := label[i]
			isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
			if !isAlphaNum && b != '-' {
				return fmt.Errorf("hostname contains invalid character %q", b)
			}
		}
	}
	return nil
}

// isAllDigitsAndDots reports whether host consists exclusively of ASCII digits
// and dots (for example mistyped IPv4 literals like "1.2.3" or "999.1.1.1").
func isAllDigitsAndDots(host string) bool {
	for i := range len(host) {
		b := host[i]
		if b != '.' && (b < '0' || b > '9') {
			return false
		}
	}
	return true
}

// NormalizeAllowedHosts validates, normalizes, and deduplicates an allowed_hosts
// list while preserving order. A nil slice disables Host enforcement; a non-nil
// empty slice is rejected to fail closed.
func NormalizeAllowedHosts(raw []string, source string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s is set but empty; remove the key to disable host checks, or add at least one host", source)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		norm, err := NormalizeHost(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func parseAllowedHostsEnv(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("TEEP_ALLOWED_HOSTS is set but empty; unset it to disable host checks, or provide at least one host")
	}
	parts := strings.Split(raw, ",")
	trimmed := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			return nil, errors.New("TEEP_ALLOWED_HOSTS contains an empty host entry")
		}
		trimmed = append(trimmed, s)
	}
	return NormalizeAllowedHosts(trimmed, "TEEP_ALLOWED_HOSTS")
}

// resolveLocalAccess resolves the effective local API key and allowed_hosts
// from TOML settings and environment overrides.
func resolveLocalAccess(cfg *Config) error {
	if envKey, ok := os.LookupEnv("TEEP_API_KEY"); ok {
		if err := ValidateAPIKey(envKey, "TEEP_API_KEY"); err != nil {
			return err
		}
		cfg.APIKey = envKey
	} else if cfg.tomlAPIKeyEnv != "" {
		v, ok := os.LookupEnv(cfg.tomlAPIKeyEnv)
		if !ok || v == "" {
			return fmt.Errorf("api_key_env %q is not set or empty", cfg.tomlAPIKeyEnv)
		}
		if err := ValidateAPIKey(v, fmt.Sprintf("api_key_env (%s)", cfg.tomlAPIKeyEnv)); err != nil {
			return err
		}
		cfg.APIKey = v
	} else if cfg.tomlAPIKey != "" {
		cfg.APIKey = cfg.tomlAPIKey
	}

	if envHosts, ok := os.LookupEnv("TEEP_ALLOWED_HOSTS"); ok {
		hosts, err := parseAllowedHostsEnv(envHosts)
		if err != nil {
			return err
		}
		cfg.AllowedHosts = hosts
	}
	return nil
}
