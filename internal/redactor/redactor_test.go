package redactor

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactorDetectsAllSecretAndPIICategories(t *testing.T) {
	r, err := New(Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tests := []struct {
		name            string
		input           string
		wantPlaceholder string
		wantCategory    string
		mustNotContain  string
	}{
		{
			name:            "AWS Access Key ID",
			input:           "creds: AKIAIOSFODNN7EXAMPLE",
			wantPlaceholder: "[REDACTED:AWS_KEY]",
			wantCategory:    CategoryAWSKey,
			mustNotContain:  "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:            "AWS Secret Access Key",
			input:           "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			wantPlaceholder: "[REDACTED:AWS_SECRET]",
			wantCategory:    CategoryAWSSecret,
			mustNotContain:  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		},
		{
			name:            "GitHub personal access token (ghp_)",
			input:           "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			wantPlaceholder: "[REDACTED:GITHUB_TOKEN]",
			wantCategory:    CategoryGitHubToken,
			mustNotContain:  "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		},
		{
			name:            "GitHub OAuth token (gho_)",
			input:           "auth=gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			wantPlaceholder: "[REDACTED:GITHUB_TOKEN]",
			wantCategory:    CategoryGitHubToken,
			mustNotContain:  "gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		},
		{
			name:            "GitHub fine-grained PAT (github_pat_)",
			input:           "pat=github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
			wantPlaceholder: "[REDACTED:GITHUB_TOKEN]",
			wantCategory:    CategoryGitHubToken,
			mustNotContain:  "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
		},
		{
			name:            "Stripe live key",
			input:           "stripe=" + "sk_" + "live_" + "51H7xYzAbCdEfGhIjKlMnOpQrStUvWx",
			wantPlaceholder: "[REDACTED:STRIPE_KEY]",
			wantCategory:    CategoryStripeKey,
			mustNotContain:  "sk_" + "live_" + "51H7xYzAbCdEfGhIjKlMnOpQrStUvWx",
		},
		{
			name:            "Stripe restricted key",
			input:           "stripe=" + "rk_" + "live_" + "51H7xYzAbCdEfGhIjKlMnOpQrStUvWx",
			wantPlaceholder: "[REDACTED:STRIPE_KEY]",
			wantCategory:    CategoryStripeKey,
			mustNotContain:  "rk_" + "live_" + "51H7xYzAbCdEfGhIjKlMnOpQrStUvWx",
		},
		{
			name:            "PEM private key block",
			input:           "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestbody12345\n-----END RSA PRIVATE KEY-----\nend",
			wantPlaceholder: "[REDACTED:PRIVATE_KEY]",
			wantCategory:    CategoryPrivateKey,
			mustNotContain:  "MIIEpAIBAAKCAQEAtestbody12345",
		},
		{
			name:            "JWT bearer token",
			input:           "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			wantPlaceholder: "[REDACTED:JWT]",
			wantCategory:    CategoryJWT,
			mustNotContain:  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		},
		{
			name:            "US SSN",
			input:           "employee ssn: 123-45-6789 on file",
			wantPlaceholder: "[REDACTED:SSN]",
			wantCategory:    CategorySSN,
			mustNotContain:  "123-45-6789",
		},
		{
			name:            "Luhn-valid Visa credit card with dashes",
			input:           "card=4111-1111-1111-1111",
			wantPlaceholder: "[REDACTED:CREDIT_CARD]",
			wantCategory:    CategoryCreditCard,
			mustNotContain:  "4111-1111-1111-1111",
		},
		{
			name:            "Luhn-valid Amex 15-digit credit card",
			input:           "amex: 378282246310005",
			wantPlaceholder: "[REDACTED:CREDIT_CARD]",
			wantCategory:    CategoryCreditCard,
			mustNotContain:  "378282246310005",
		},
		{
			name:            "High-entropy secret near keyword",
			input:           "api_key=Kx9mP2vL8qR5wN3zB7cF4hJ6tY0uD1eA",
			wantPlaceholder: "[REDACTED:HIGH_ENTROPY]",
			wantCategory:    CategoryHighEntropy,
			mustNotContain:  "Kx9mP2vL8qR5wN3zB7cF4hJ6tY0uD1eA",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, summary := r.RedactString(tc.input)
			if !strings.Contains(out, tc.wantPlaceholder) {
				t.Fatalf("expected placeholder %q in output %q", tc.wantPlaceholder, out)
			}
			if strings.Contains(out, tc.mustNotContain) {
				t.Fatalf("raw secret %q leaked into output %q", tc.mustNotContain, out)
			}
			if summary.Counts[tc.wantCategory] < 1 || summary.TotalRedactions < 1 {
				t.Fatalf("expected count for %s >= 1, got %+v", tc.wantCategory, summary)
			}
		})
	}
}

func TestRedactorAvoidsFalsePositives(t *testing.T) {
	r, err := New(Config{
		Allowlist: []string{
			"ALLOWLISTED_TOKEN_Zx9mP2vL8qR5wN3zB7cF",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "invalid Luhn 16-digit number not redacted",
			input: "order_ref=4111-1111-1111-1112",
		},
		{
			name:  "standard UUID near token keyword not redacted",
			input: "request_token=550e8400-e29b-41d4-a716-446655440000",
		},
		{
			name:  "low-entropy label near password keyword not redacted",
			input: "password=aaaaaaaaaaaaaaaaaaaa",
		},
		{
			name:  "allowlisted high-entropy value not redacted",
			input: "token=ALLOWLISTED_TOKEN_Zx9mP2vL8qR5wN3zB7cF",
		},
		{
			name:  "plain application JSON output untouched",
			input: `{"rows":[{"id":1,"name":"alice","role":"engineer"}]}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, summary := r.RedactString(tc.input)
			if out != tc.input {
				t.Fatalf("unexpected false-positive redaction:\nin = %q\nout= %q\nsummary=%+v", tc.input, out, summary)
			}
			if summary.TotalRedactions != 0 {
				t.Fatalf("expected 0 redactions, got %+v", summary)
			}
		})
	}
}

func TestRedactJSONRecursiveMCPContent(t *testing.T) {
	r, err := New(Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	raw := json.RawMessage(`{
		"content": [
			{"type": "text", "text": "aws=AKIAIOSFODNN7EXAMPLE ssn=123-45-6789"}
		],
		"meta": {
			"nested": ["card 4111-1111-1111-1111", "uuid 550e8400-e29b-41d4-a716-446655440000"],
			"count": 42
		}
	}`)

	redacted, summary, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}

	got := string(redacted)
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(got, "123-45-6789") || strings.Contains(got, "4111-1111-1111-1111") {
		t.Fatalf("raw secret leaked in redacted JSON: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:AWS_KEY]") || !strings.Contains(got, "[REDACTED:SSN]") || !strings.Contains(got, "[REDACTED:CREDIT_CARD]") {
		t.Fatalf("missing expected placeholders in redacted JSON: %s", got)
	}
	if !strings.Contains(got, "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("UUID should not have been redacted: %s", got)
	}
	if summary.TotalRedactions != 3 {
		t.Fatalf("expected 3 total redactions, got %+v", summary)
	}

	// Ensure summary JSON never leaks raw secrets.
	sumBytes, _ := json.Marshal(summary)
	if strings.Contains(string(sumBytes), "AKIA") || strings.Contains(string(sumBytes), "123-45-6789") {
		t.Fatalf("RedactionSummary leaked raw secret: %s", string(sumBytes))
	}
}
