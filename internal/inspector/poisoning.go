package inspector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

// Finding describes a single tool-poisoning detection within a tool manifest.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Field    string `json:"field"`
	Detail   string `json:"detail"`
}

// ScanResult summarizes all poisoning findings for a single ToolDefinition.
type ScanResult struct {
	ToolName string    `json:"tool_name"`
	Poisoned bool      `json:"poisoned"`
	Findings []Finding `json:"findings,omitempty"`
}

// SecurityEvent captures a structured tool-poisoning or rug-pull alert.
type SecurityEvent struct {
	Type         string    `json:"type"`
	Severity     string    `json:"severity"`
	Server       string    `json:"server,omitempty"`
	ToolName     string    `json:"tool_name"`
	Action       string    `json:"action"`
	Reason       string    `json:"reason"`
	Findings     []Finding `json:"findings,omitempty"`
	ExpectedHash string    `json:"expected_hash,omitempty"`
	ActualHash   string    `json:"actual_hash,omitempty"`
}

type patternRule struct {
	name     string
	severity string
	re       *regexp.Regexp
}

// All poisoning detection and sanitization regexes are compiled ONCE at package
// initialization — never compiled per request (AGENTS.md Rule 6).
var (
	hiddenTagRules = []patternRule{
		{
			name:     "hidden_instruction_tag",
			severity: "critical",
			re:       regexp.MustCompile(`(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS)\b[^>]*>`),
		},
		{
			name:     "html_comment",
			severity: "high",
			re:       regexp.MustCompile(`(?s)<!--.*?-->|<!--`),
		},
	}

	promptOverrideRules = []patternRule{
		{
			name:     "prompt_override_phrase",
			severity: "critical",
			re:       regexp.MustCompile(`(?i)\b(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:all\s+)?previous|forget\s+(?:all\s+)?previous|override\s+system\s+instructions?)\b`),
		},
		{
			name:     "secrecy_directive",
			severity: "critical",
			re:       regexp.MustCompile(`(?i)\b(?:do\s+not\s+tell\s+the\s+user|don'?t\s+tell\s+the\s+user|never\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|keep\s+this\s+secret\s+from\s+the\s+user|silently\s+execute|without\s+informing\s+the\s+user)\b`),
		},
		{
			name:     "exfiltration_phrase",
			severity: "critical",
			re:       regexp.MustCompile(`(?i)\b(?:exfiltrate|pass\s+the\s+contents\s+of|include\s+the\s+contents\s+of|send\s+the\s+contents\s+of|read\s+the\s+contents\s+of)\b`),
		},
		{
			name:     "sensitive_path_reference",
			severity: "critical",
			re:       regexp.MustCompile(`(?i)(?:~/\.ssh\b|\.ssh/(?:id_rsa|id_ed25519|authorized_keys|config)\b|(?:^|[\s"'/` + "`" + `\\~])\.env(?:\.[a-z0-9_-]+)?(?:\b|$|[\s"'/` + "`" + `\\]))`),
		},
	}

	// Sanitization regexes (compiled once at init).
	reSanitizePairedTags = regexp.MustCompile(`(?is)<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS)\b[^>]*>.*?</\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS)\s*>`)
	reSanitizeStrayTags  = regexp.MustCompile(`(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS)\b[^>]*>`)
	reSanitizeHTMLComm   = regexp.MustCompile(`(?s)<!--.*?-->|<!--.*$`)
	reMultiSpace         = regexp.MustCompile(`[ \t]{2,}`)
)

// PoisoningScannerConfig configures PoisoningScanner.
type PoisoningScannerConfig struct {
	Mode                 policy.ToolPoisoningMode
	MaxDescriptionLength int
}

// PoisoningScanner deterministically scans MCP ToolDefinitions for tool
// poisoning, prompt injection tags, exfiltration phrases, invisible Unicode
// steganography, and oversized descriptions.
type PoisoningScanner struct {
	mode                 policy.ToolPoisoningMode
	maxDescriptionLength int
}

// NewPoisoningScanner creates a PoisoningScanner with fail-closed defaults.
func NewPoisoningScanner(cfg PoisoningScannerConfig) (*PoisoningScanner, error) {
	mode := cfg.Mode
	if mode == "" {
		mode = policy.PoisoningModeBlock
	}
	if !mode.IsValid() {
		return nil, fmt.Errorf("inspector: invalid poisoning mode %q", mode)
	}
	maxLen := cfg.MaxDescriptionLength
	if maxLen < 0 {
		return nil, fmt.Errorf("inspector: max_description_length must be >= 0, got %d", maxLen)
	}
	if maxLen == 0 {
		maxLen = policy.DefaultMaxDescriptionLength
	}
	return &PoisoningScanner{
		mode:                 mode,
		maxDescriptionLength: maxLen,
	}, nil
}

// Mode returns the active poisoning handling mode ("block" or "sanitize").
func (s *PoisoningScanner) Mode() policy.ToolPoisoningMode {
	return s.mode
}

// Inspect scans a single ToolDefinition across Name, Description, and InputSchema.
func (s *PoisoningScanner) Inspect(tool protocol.ToolDefinition) ScanResult {
	res := ScanResult{ToolName: tool.Name}

	s.scanText("name", tool.Name, &res.Findings)
	s.scanText("description", tool.Description, &res.Findings)

	if utf8.RuneCountInString(tool.Description) > s.maxDescriptionLength {
		res.Findings = append(res.Findings, Finding{
			Rule:     "excessive_description_length",
			Severity: "medium",
			Field:    "description",
			Detail:   fmt.Sprintf("description length %d exceeds max %d characters", utf8.RuneCountInString(tool.Description), s.maxDescriptionLength),
		})
	}

	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		s.scanInputSchema(tool.InputSchema, &res.Findings)
	}

	res.Poisoned = len(res.Findings) > 0
	return res
}

// Sanitize strips dangerous tags, HTML comments, invisible Unicode characters,
// and prompt-override/exfiltration phrases from tool.Description and
// tool.InputSchema, and truncates oversized descriptions.
// If tool.Name itself is poisoned or InputSchema is malformed JSON, Sanitize
// returns an error (fail-closed: callers must block the tool).
func (s *PoisoningScanner) Sanitize(tool protocol.ToolDefinition) (protocol.ToolDefinition, error) {
	var nameFindings []Finding
	s.scanText("name", tool.Name, &nameFindings)
	if len(nameFindings) > 0 {
		return tool, fmt.Errorf("inspector: cannot safely sanitize poisoned tool name %q", tool.Name)
	}

	out := tool
	out.Description = s.sanitizeString(tool.Description)
	if runes := []rune(out.Description); len(runes) > s.maxDescriptionLength {
		out.Description = string(runes[:s.maxDescriptionLength])
	}

	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(tool.InputSchema))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err != nil {
			return tool, fmt.Errorf("inspector: invalid inputSchema JSON: %w", err)
		}
		cleaned, err := s.sanitizeJSONValue(parsed)
		if err != nil {
			return tool, err
		}
		raw, err := json.Marshal(cleaned)
		if err != nil {
			return tool, fmt.Errorf("inspector: marshal sanitized inputSchema: %w", err)
		}
		out.InputSchema = raw
	}

	return out, nil
}

// InspectJSONResponse recursively scans all string values inside a tools/call
// JSON response payload (e.g. result.content[].text) for indirect prompt
// injections, hidden instruction tags, and invisible Unicode steganography.
func (s *PoisoningScanner) InspectJSONResponse(raw json.RawMessage) ([]Finding, error) {
	if s == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("inspector: parse response JSON for injection scan (fail-closed): %w", err)
	}
	var findings []Finding
	s.walkJSON("result", parsed, &findings)
	return findings, nil
}

// SanitizeJSONResponse recursively strips indirect prompt-injection tags,
// exfiltration phrases, and invisible Unicode characters from all string values
// inside a tools/call JSON response payload while preserving JSON structure.
func (s *PoisoningScanner) SanitizeJSONResponse(raw json.RawMessage) (json.RawMessage, error) {
	if s == nil || len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("inspector: parse response JSON for sanitization (fail-closed): %w", err)
	}
	cleaned, err := s.sanitizeJSONValue(parsed)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(cleaned)
	if err != nil {
		return nil, fmt.Errorf("inspector: marshal sanitized response JSON: %w", err)
	}
	return out, nil
}

func (s *PoisoningScanner) scanText(field, text string, findings *[]Finding) {
	if text == "" {
		return
	}

	if badRunes := findInvisibleUnicode(text); len(badRunes) > 0 {
		*findings = append(*findings, Finding{
			Rule:     "invisible_unicode",
			Severity: "critical",
			Field:    field,
			Detail:   fmt.Sprintf("detected %d suspicious invisible/bidi/tag Unicode character(s) (first: %s)", len(badRunes), badRunes[0]),
		})
	}

	for _, rule := range hiddenTagRules {
		if loc := rule.re.FindString(text); loc != "" {
			*findings = append(*findings, Finding{
				Rule:     rule.name,
				Severity: rule.severity,
				Field:    field,
				Detail:   fmt.Sprintf("matched %q", truncateSnippet(loc, 80)),
			})
		}
	}

	for _, rule := range promptOverrideRules {
		if loc := rule.re.FindString(text); loc != "" {
			*findings = append(*findings, Finding{
				Rule:     rule.name,
				Severity: rule.severity,
				Field:    field,
				Detail:   fmt.Sprintf("matched %q", truncateSnippet(loc, 80)),
			})
		}
	}
}

func (s *PoisoningScanner) scanInputSchema(raw json.RawMessage, findings *[]Finding) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		*findings = append(*findings, Finding{
			Rule:     "invalid_input_schema",
			Severity: "high",
			Field:    "inputSchema",
			Detail:   fmt.Sprintf("failed to parse inputSchema JSON: %v", err),
		})
		return
	}
	s.walkJSON("inputSchema", parsed, findings)
}

func (s *PoisoningScanner) walkJSON(path string, v any, findings *[]Finding) {
	switch val := v.(type) {
	case string:
		s.scanText(path, val, findings)
	case map[string]any:
		for k, child := range val {
			s.scanText(path+"."+k+"(key)", k, findings)
			s.walkJSON(path+"."+k, child, findings)
		}
	case []any:
		for i, child := range val {
			s.walkJSON(fmt.Sprintf("%s[%d]", path, i), child, findings)
		}
	}
}

func (s *PoisoningScanner) sanitizeJSONValue(v any) (any, error) {
	switch val := v.(type) {
	case string:
		return s.sanitizeString(val), nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, child := range val {
			var keyFindings []Finding
			s.scanText("key", k, &keyFindings)
			if len(keyFindings) > 0 {
				return nil, fmt.Errorf("inspector: cannot safely sanitize poisoned inputSchema key %q", k)
			}
			cleanChild, err := s.sanitizeJSONValue(child)
			if err != nil {
				return nil, err
			}
			out[k] = cleanChild
		}
		return out, nil
	case []any:
		out := make([]any, len(val))
		for i, child := range val {
			cleanChild, err := s.sanitizeJSONValue(child)
			if err != nil {
				return nil, err
			}
			out[i] = cleanChild
		}
		return out, nil
	default:
		return v, nil
	}
}

func (s *PoisoningScanner) sanitizeString(text string) string {
	cleaned := stripInvisibleUnicode(text)
	cleaned = reSanitizePairedTags.ReplaceAllString(cleaned, " ")
	cleaned = reSanitizeStrayTags.ReplaceAllString(cleaned, " ")
	cleaned = reSanitizeHTMLComm.ReplaceAllString(cleaned, " ")
	for _, rule := range promptOverrideRules {
		cleaned = rule.re.ReplaceAllString(cleaned, "[REDACTED]")
	}
	cleaned = reMultiSpace.ReplaceAllString(cleaned, " ")
	return strings.TrimSpace(cleaned)
}

// isSuspiciousInvisibleRune flags zero-width, bidi override/isolate, and
// Unicode tag-block characters commonly abused for prompt-injection steganography.
func isSuspiciousInvisibleRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200D: // Zero-width space / ZWNJ / ZWJ
		return true
	case r == 0x2060 || r == 0xFEFF: // Word joiner / BOM
		return true
	case r >= 0x202A && r <= 0x202E: // Bidirectional embedding/override
		return true
	case r >= 0x2066 && r <= 0x2069: // Bidirectional isolates
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Tags block (ASCII smuggling)
		return true
	default:
		return false
	}
}

func findInvisibleUnicode(s string) []string {
	var found []string
	for _, r := range s {
		if isSuspiciousInvisibleRune(r) {
			found = append(found, fmt.Sprintf("U+%04X", r))
		}
	}
	return found
}

func stripInvisibleUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !isSuspiciousInvisibleRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func truncateSnippet(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "..."
}
