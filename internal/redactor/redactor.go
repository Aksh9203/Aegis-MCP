package redactor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Default Shannon entropy detector settings.
const (
	DefaultEntropyThreshold = 4.0
	DefaultEntropyMinLength = 20
)

// Category identifiers used in deterministic placeholders `[REDACTED:<CATEGORY>]`.
const (
	CategoryPrivateKey  = "PRIVATE_KEY"
	CategoryAWSKey      = "AWS_KEY"
	CategoryAWSSecret   = "AWS_SECRET"
	CategoryGitHubToken = "GITHUB_TOKEN"
	CategoryStripeKey   = "STRIPE_KEY"
	CategoryJWT         = "JWT"
	CategorySSN         = "SSN"
	CategoryCreditCard  = "CREDIT_CARD"
	CategoryHighEntropy = "HIGH_ENTROPY"
)

// Config configures the response-side PII & secret Redactor.
type Config struct {
	Enabled          *bool    `yaml:"enabled,omitempty"`
	EntropyEnabled   *bool    `yaml:"entropy_enabled,omitempty"`
	EntropyThreshold float64  `yaml:"entropy_threshold,omitempty"`
	EntropyMinLength int      `yaml:"entropy_min_length,omitempty"`
	Allowlist        []string `yaml:"allowlist,omitempty"`
}

// IsEnabled reports whether redaction is enabled (defaults to true).
func (c Config) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// IsEntropyEnabled reports whether Shannon entropy scanning is enabled (defaults to true).
func (c Config) IsEntropyEnabled() bool {
	if c.EntropyEnabled == nil {
		return true
	}
	return *c.EntropyEnabled
}

// RedactionSummary records counts of redacted findings per category.
// Raw secret values are NEVER stored in RedactionSummary.
type RedactionSummary struct {
	TotalRedactions int            `json:"total_redactions"`
	Counts          map[string]int `json:"counts,omitempty"`
}

func (s *RedactionSummary) add(category string, n int) {
	if n <= 0 {
		return
	}
	if s.Counts == nil {
		s.Counts = make(map[string]int)
	}
	s.Counts[category] += n
	s.TotalRedactions += n
}

func (s *RedactionSummary) merge(other RedactionSummary) {
	for cat, n := range other.Counts {
		s.add(cat, n)
	}
}

// All secret and PII regexes are compiled ONCE at package init (AGENTS.md Rule 6).
var (
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMOpen  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\sA-Za-z0-9+/=]{16,}`)

	reAWSKeyID     = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`)
	reAWSSecretCtx = regexp.MustCompile(`(?i)(\b(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?access[_-]?key)\b\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})(["']?)`)

	reGitHubToken = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36,}|gho_[A-Za-z0-9]{36,}|ghu_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9]{36,}|ghr_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)
	reStripeKey   = regexp.MustCompile(`\b(?:sk_live_[0-9a-zA-Z]{24,}|rk_live_[0-9a-zA-Z]{24,})\b`)
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reSSN         = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)

	// Candidate 13-19 digit sequences with optional single space/hyphen grouping; validated with Luhn.
	reCreditCardCandidate = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)

	// High-entropy token immediately following a secret-related keyword.
	reKeywordSecret = regexp.MustCompile(`(?i)(\b(?:secret|token|password|passwd|pwd|api[_-]?key|bearer|access[_-]?key|auth[_-]?token|client[_-]?secret)\b(?:\s*[:=]\s*|\s+)["']?)([A-Za-z0-9+/=_.\-]{16,})(["']?)`)

	// Standard UUIDs (8-4-4-4-12 hex) are exempt from entropy redaction to avoid false positives.
	reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Redactor scans and redacts secrets and PII from strings and JSON payloads.
type Redactor struct {
	enabled          bool
	entropyEnabled   bool
	entropyThreshold float64
	entropyMinLength int
	allowExact       map[string]struct{}
	allowPatterns    []*regexp.Regexp
}

// New creates a Redactor from cfg, precompiling any allowlist regexes once.
func New(cfg Config) (*Redactor, error) {
	threshold := cfg.EntropyThreshold
	if threshold < 0 {
		return nil, fmt.Errorf("redactor: entropy_threshold must be >= 0, got %v", threshold)
	}
	if threshold == 0 {
		threshold = DefaultEntropyThreshold
	}
	minLen := cfg.EntropyMinLength
	if minLen < 0 {
		return nil, fmt.Errorf("redactor: entropy_min_length must be >= 0, got %d", minLen)
	}
	if minLen == 0 {
		minLen = DefaultEntropyMinLength
	}

	r := &Redactor{
		enabled:          cfg.IsEnabled(),
		entropyEnabled:   cfg.IsEntropyEnabled(),
		entropyThreshold: threshold,
		entropyMinLength: minLen,
		allowExact:       make(map[string]struct{}, len(cfg.Allowlist)),
	}

	for _, entry := range cfg.Allowlist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if strings.HasPrefix(e, "re:") {
			re, err := regexp.Compile(strings.TrimPrefix(e, "re:"))
			if err != nil {
				return nil, fmt.Errorf("redactor: invalid allowlist regex %q: %w", e, err)
			}
			r.allowPatterns = append(r.allowPatterns, re)
		} else {
			r.allowExact[e] = struct{}{}
		}
	}

	return r, nil
}

// RedactString replaces all detected secrets and PII in input with deterministic
// `[REDACTED:<CATEGORY>]` placeholders and returns a summary of redaction counts.
func (r *Redactor) RedactString(input string) (string, RedactionSummary) {
	var summary RedactionSummary
	if r == nil || !r.enabled || input == "" {
		return input, summary
	}

	out := input

	// 1. Private Key PEM blocks.
	out = r.replacePattern(out, rePEMBlock, CategoryPrivateKey, &summary)
	out = r.replacePattern(out, rePEMOpen, CategoryPrivateKey, &summary)

	// 2. AWS Access Key IDs & Contextual AWS Secret Access Keys.
	out = r.replacePattern(out, reAWSKeyID, CategoryAWSKey, &summary)
	out = r.replaceContextualGroup(out, reAWSSecretCtx, CategoryAWSSecret, &summary)

	// 3. GitHub tokens.
	out = r.replacePattern(out, reGitHubToken, CategoryGitHubToken, &summary)

	// 4. Stripe live/restricted keys.
	out = r.replacePattern(out, reStripeKey, CategoryStripeKey, &summary)

	// 5. JWTs.
	out = r.replacePattern(out, reJWT, CategoryJWT, &summary)

	// 6. US Social Security Numbers.
	out = r.replacePattern(out, reSSN, CategorySSN, &summary)

	// 7. Luhn-validated credit card numbers (13-19 digits).
	out = r.redactCreditCards(out, &summary)

	// 8. Configurable Shannon entropy detector near secret keywords.
	if r.entropyEnabled {
		out = r.redactHighEntropy(out, &summary)
	}

	return out, summary
}

// RedactJSON recursively traverses every string field inside raw JSON (including
// MCP `result.content[].text` and nested structured objects/arrays) and returns
// redacted JSON alongside the aggregate RedactionSummary.
func (r *Redactor) RedactJSON(raw json.RawMessage) (json.RawMessage, RedactionSummary, error) {
	var summary RedactionSummary
	if r == nil || !r.enabled || len(bytes.TrimSpace(raw)) == 0 {
		return raw, summary, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, summary, fmt.Errorf("redactor: parse JSON payload (fail-closed): %w", err)
	}

	redactedVal := r.walkAndRedact(parsed, &summary)
	if summary.TotalRedactions == 0 {
		// Fast path: preserve original bytes untouched if nothing was redacted.
		return raw, summary, nil
	}

	encoded, err := json.Marshal(redactedVal)
	if err != nil {
		return nil, summary, fmt.Errorf("redactor: marshal redacted JSON: %w", err)
	}
	return encoded, summary, nil
}

func (r *Redactor) walkAndRedact(v any, summary *RedactionSummary) any {
	switch val := v.(type) {
	case string:
		cleaned, sub := r.RedactString(val)
		summary.merge(sub)
		return cleaned
	case map[string]any:
		for k, child := range val {
			val[k] = r.walkAndRedact(child, summary)
		}
		return val
	case []any:
		for i, child := range val {
			val[i] = r.walkAndRedact(child, summary)
		}
		return val
	default:
		return v
	}
}

func (r *Redactor) replacePattern(text string, re *regexp.Regexp, category string, summary *RedactionSummary) string {
	placeholder := placeholderFor(category)
	return re.ReplaceAllStringFunc(text, func(match string) string {
		if r.isAllowlisted(match) {
			return match
		}
		summary.add(category, 1)
		return placeholder
	})
}

func (r *Redactor) replaceContextualGroup(text string, re *regexp.Regexp, category string, summary *RedactionSummary) string {
	placeholder := placeholderFor(category)
	return replaceSubmatchGroup2(text, re, func(val string) (string, bool) {
		if strings.HasPrefix(val, "[REDACTED:") || r.isAllowlisted(val) {
			return val, false
		}
		summary.add(category, 1)
		return placeholder, true
	})
}

func (r *Redactor) redactCreditCards(text string, summary *RedactionSummary) string {
	placeholder := placeholderFor(CategoryCreditCard)
	return reCreditCardCandidate.ReplaceAllStringFunc(text, func(match string) string {
		if r.isAllowlisted(match) {
			return match
		}
		digits := stripNonDigits(match)
		if len(digits) < 13 || len(digits) > 19 {
			return match
		}
		if !LuhnValid(digits) {
			return match
		}
		summary.add(CategoryCreditCard, 1)
		return placeholder
	})
}

func (r *Redactor) redactHighEntropy(text string, summary *RedactionSummary) string {
	placeholder := placeholderFor(CategoryHighEntropy)
	return replaceSubmatchGroup2(text, reKeywordSecret, func(val string) (string, bool) {
		if len(val) < r.entropyMinLength {
			return val, false
		}
		if strings.HasPrefix(val, "[REDACTED:") || reUUID.MatchString(val) || r.isAllowlisted(val) {
			return val, false
		}
		if ShannonEntropy(val) < r.entropyThreshold {
			return val, false
		}
		summary.add(CategoryHighEntropy, 1)
		return placeholder, true
	})
}

func (r *Redactor) isAllowlisted(val string) bool {
	if _, ok := r.allowExact[val]; ok {
		return true
	}
	for _, re := range r.allowPatterns {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

// LuhnValid verifies whether a numeric string passes the Luhn checksum algorithm.
func LuhnValid(digits string) bool {
	if len(digits) == 0 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return false
		}
		d := int(ch - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// ShannonEntropy computes the Shannon information entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func placeholderFor(category string) string {
	return "[REDACTED:" + category + "]"
}

func stripNonDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// replaceSubmatchGroup2 applies fn to capture group 2 of a 3-group regex
// (prefix, secretValue, suffix) without modifying prefix or suffix.
func replaceSubmatchGroup2(text string, re *regexp.Regexp, fn func(val string) (string, bool)) string {
	indices := re.FindAllStringSubmatchIndex(text, -1)
	if len(indices) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, idx := range indices {
		if len(idx) < 8 || idx[4] < 0 || idx[5] < 0 {
			continue
		}
		valStart, valEnd := idx[4], idx[5]
		val := text[valStart:valEnd]
		repl, changed := fn(val)
		if !changed {
			continue
		}
		b.WriteString(text[last:valStart])
		b.WriteString(repl)
		last = valEnd
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}
