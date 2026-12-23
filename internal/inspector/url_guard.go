package inspector

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
)

// DefaultURLArgKeys are inspected in order when extracting URLs from tool arguments.
var DefaultURLArgKeys = []string{"url", "uri", "endpoint", "href", "target_url"}

// Restricted metadata & loopback hostnames always blocked when block_private_ips=true.
var restrictedHostnames = map[string]struct{}{
	"localhost":                {},
	"localhost.localdomain":    {},
	"ip6-localhost":            {},
	"ip6-loopback":             {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"metadata":                 {},
	"instance-data":            {},
	"instance-data.ec2.internal": {},
}

var restrictedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "This" network
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),    // Loopback
	netip.MustParsePrefix("169.254.0.0/16"), // Link-local & AWS/GCP/Azure IMDS (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("198.18.0.0/15"),  // Benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),    // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// URLReport summarizes SSRF and URL allowlist inspection.
type URLReport struct {
	Allowed     bool     `json:"allowed"`
	OriginalURL string   `json:"original_url"`
	Host        string   `json:"host,omitempty"`
	Scheme      string   `json:"scheme,omitempty"`
	Violations  []string `json:"violations,omitempty"`
}

// DNSLookupFunc abstracts DNS resolution for deterministic SSRF testing.
type DNSLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// URLInspector enforces strict outbound URL allowlists and SSRF protections.
type URLInspector struct {
	lookup DNSLookupFunc
}

// NewURLInspector constructs a URLInspector using the system resolver (or custom lookup in tests).
func NewURLInspector(lookup DNSLookupFunc) *URLInspector {
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
		}
	}
	return &URLInspector{lookup: lookup}
}

// ExtractURL locates the first non-empty URL string from args using keys.
func ExtractURL(args map[string]any, keys []string) (string, string, bool) {
	if len(keys) == 0 {
		keys = DefaultURLArgKeys
	}
	for _, k := range keys {
		if raw, ok := args[k]; ok {
			if s, isStr := raw.(string); isStr && strings.TrimSpace(s) != "" {
				return s, k, true
			}
		}
	}
	return "", "", false
}

// Inspect validates rawURL against scheme, domain, IP/CIDR, obfuscated IPv4,
// and optional DNS resolution SSRF guardrails (fail-closed).
func (u *URLInspector) Inspect(ctx context.Context, rawURL string, cfg policy.URLGuardConfig) URLReport {
	report := URLReport{
		Allowed:     true,
		OriginalURL: rawURL,
	}

	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return URLReport{
			Allowed:    false,
			Violations: []string{"empty URL denied (fail-closed)"},
		}
	}
	if strings.ContainsAny(trimmed, "\\\r\n\t\x00") {
		return URLReport{
			Allowed:     false,
			OriginalURL: rawURL,
			Violations:  []string{"URL contains forbidden backslash or control characters"},
		}
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return URLReport{
			Allowed:     false,
			OriginalURL: rawURL,
			Violations:  []string{fmt.Sprintf("URL parse error (fail-closed): %v", err)},
		}
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	report.Scheme = scheme
	allowedSchemes := cfg.AllowedSchemes
	if len(allowedSchemes) == 0 {
		allowedSchemes = []string{"https"}
	}
	schemeOK := false
	for _, s := range allowedSchemes {
		if strings.EqualFold(strings.TrimSpace(s), scheme) {
			schemeOK = true
			break
		}
	}
	if !schemeOK {
		report.Violations = append(report.Violations, fmt.Sprintf("URL scheme %q is blocked (allowed: %v)", scheme, allowedSchemes))
	}

	if parsed.User != nil {
		report.Violations = append(report.Violations, "URL with embedded userinfo credentials (user:pass@host) is forbidden")
	}

	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	report.Host = host
	if host == "" {
		report.Violations = append(report.Violations, "URL missing host (fail-closed)")
		report.Allowed = false
		return report
	}

	blockPrivate := cfg.ShouldBlockPrivateIPs()
	if blockPrivate {
		if _, restricted := restrictedHostnames[host]; restricted || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
			report.Violations = append(report.Violations, fmt.Sprintf("host %q is a restricted local/metadata hostname (SSRF blocked)", host))
		}
	}

	// Check literal IP (including IPv4-mapped IPv6 and decimal/hex/octal obfuscated IPv4!).
	if ipAddr, isIP := parseFlexibleIP(host); isIP {
		unmapped := ipAddr.Unmap()
		if blockPrivate && isPrivateOrRestrictedIP(unmapped) {
			report.Violations = append(report.Violations, fmt.Sprintf("IP address %s is private/loopback/metadata (SSRF blocked)", unmapped.String()))
		}
	} else if blockPrivate && cfg.ResolveDNS {
		addrs, dnsErr := u.lookup(ctx, host)
		if dnsErr != nil || len(addrs) == 0 {
			report.Violations = append(report.Violations, fmt.Sprintf("DNS resolution failed for %q (fail-closed): %v", host, dnsErr))
		} else {
			for _, addr := range addrs {
				unmapped := addr.Unmap()
				if isPrivateOrRestrictedIP(unmapped) {
					report.Violations = append(report.Violations, fmt.Sprintf("host %q resolved to private/restricted IP %s (SSRF blocked)", host, unmapped.String()))
				}
			}
		}
	}

	for _, blocked := range cfg.BlockedDomains {
		if matchDomain(host, blocked) {
			report.Violations = append(report.Violations, fmt.Sprintf("domain %q matched blocked_domains %q", host, blocked))
		}
	}

	if len(cfg.AllowedDomains) > 0 {
		domainAllowed := false
		for _, allowed := range cfg.AllowedDomains {
			if matchDomain(host, allowed) {
				domainAllowed = true
				break
			}
		}
		if !domainAllowed {
			report.Violations = append(report.Violations, fmt.Sprintf("domain %q is not in allowed_domains %v", host, cfg.AllowedDomains))
		}
	}

	if len(report.Violations) > 0 {
		report.Allowed = false
	}
	return report
}

// NewURLGuardFunc adapts URLInspector into policy.URLGuardFunc.
// Inspects every present key from cfg.ArgKeys (or DefaultURLArgKeys) and fails
// closed if no key is present or any present key is non-string/empty/invalid.
func NewURLGuardFunc(insp *URLInspector) policy.URLGuardFunc {
	if insp == nil {
		insp = NewURLInspector(nil)
	}
	return func(ctx context.Context, args map[string]any, cfg policy.URLGuardConfig) (bool, []string, error) {
		keys := cfg.ArgKeys
		if len(keys) == 0 {
			keys = DefaultURLArgKeys
		}
		var (
			found      int
			violations []string
		)
		for _, k := range keys {
			raw, exists := args[k]
			if !exists {
				continue
			}
			found++
			s, isStr := raw.(string)
			if !isStr || strings.TrimSpace(s) == "" {
				violations = append(violations, fmt.Sprintf("url_guard key %q must be a non-empty string (fail-closed)", k))
				continue
			}
			report := insp.Inspect(ctx, s, cfg)
			if !report.Allowed {
				violations = append(violations, report.Violations...)
			}
		}
		if found == 0 {
			return false, []string{
				fmt.Sprintf("url_guard enabled but no non-empty URL argument found in keys %v (fail-closed)", keys),
			}, nil
		}
		return len(violations) == 0, violations, nil
	}
}

func isPrivateOrRestrictedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.Unmap()
	if !unmapped.IsGlobalUnicast() || unmapped.IsPrivate() || unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() || unmapped.IsUnspecified() {
		return true
	}
	for _, pfx := range restrictedPrefixes {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// parseFlexibleIP handles standard IPv4/IPv6 plus SSRF bypass encodings:
// single-integer IPv4 (2130706433), hex (0x7f000001), and dotted octal/hex (0177.0.0.1).
func parseFlexibleIP(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr, true
	}

	// Single decimal or hex 32-bit integer IPv4 (e.g. 2130706433 or 0x7f000001 or 0x7f000001).
	if v, err := strconv.ParseUint(host, 0, 32); err == nil {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	}

	// Dotted octal/hex/short IPv4 (e.g. 0177.0.0.1 or 0x7f.0.0.1 or 127.1).
	parts := strings.Split(host, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		var vals [4]uint64
		for i, p := range parts {
			if p == "" {
				return netip.Addr{}, false
			}
			v, err := strconv.ParseUint(p, 0, 32)
			if err != nil {
				return netip.Addr{}, false
			}
			vals[i] = v
		}
		var ip uint32
		switch len(parts) {
		case 2:
			if vals[0] > 0xff || vals[1] > 0xffffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1])
		case 3:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
		case 4:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ip)
		return netip.AddrFrom4(b), true
	}

	return netip.Addr{}, false
}

func matchDomain(host, pattern string) bool {
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	if p == "" {
		return false
	}
	if p == "*" {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return host == p
}
