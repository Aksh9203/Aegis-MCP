package inspector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
	"github.com/Aksh9203/aegis-mcp/internal/protocol"
)

// LockfileVersion is the schema version for tools.lock.json.
const LockfileVersion = "1"

var (
	// ErrRugPullDetected indicates a previously pinned tool's canonical hash changed.
	ErrRugPullDetected = errors.New("inspector: rug-pull detected (tool definition hash mismatch)")
	// ErrUnpinnedTool indicates an unknown tool appeared while in strict pinning mode.
	ErrUnpinnedTool = errors.New("inspector: unpinned tool blocked in strict mode")
)

// PinnedTool stores the canonical digest and metadata for one pinned tool.
type PinnedTool struct {
	SHA256      string `json:"sha256"`
	Description string `json:"description,omitempty"`
	PinnedAt    string `json:"pinned_at"`
}

// Lockfile represents the on-disk tools.lock.json schema.
type Lockfile struct {
	Version     string                           `json:"version"`
	GeneratedAt string                           `json:"generated_at"`
	Servers     map[string]map[string]PinnedTool `json:"servers"`
}

// NewLockfile initializes an empty Lockfile.
func NewLockfile() *Lockfile {
	return &Lockfile{
		Version:     LockfileVersion,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Servers:     make(map[string]map[string]PinnedTool),
	}
}

// LoadLockfile reads and validates a tools.lock.json file from disk.
func LoadLockfile(path string) (*Lockfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("inspector: parse lockfile %q: %w", path, err)
	}
	if lf.Version != LockfileVersion {
		return nil, fmt.Errorf("inspector: unsupported lockfile version %q (expected %q)", lf.Version, LockfileVersion)
	}
	if lf.Servers == nil {
		lf.Servers = make(map[string]map[string]PinnedTool)
	}
	return &lf, nil
}

// SaveLockfile atomically persists the lockfile as pretty-printed JSON.
func SaveLockfile(path string, lf *Lockfile) error {
	if lf == nil {
		return errors.New("inspector: cannot save nil lockfile")
	}
	if lf.Version == "" {
		lf.Version = LockfileVersion
	}
	lf.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	if lf.Servers == nil {
		lf.Servers = make(map[string]map[string]PinnedTool)
	}

	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("inspector: marshal lockfile: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("inspector: create lockfile directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".tools.lock.*.tmp")
	if err != nil {
		return fmt.Errorf("inspector: create temp lockfile: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("inspector: write temp lockfile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("inspector: close temp lockfile: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("inspector: commit lockfile %q: %w", path, err)
	}
	return nil
}

// Get retrieves the PinnedTool entry for (server, toolName).
func (lf *Lockfile) Get(server, toolName string) (PinnedTool, bool) {
	if lf == nil || lf.Servers == nil {
		return PinnedTool{}, false
	}
	srv := normalizeServerName(server)
	tools, ok := lf.Servers[srv]
	if !ok {
		return PinnedTool{}, false
	}
	entry, ok := tools[toolName]
	return entry, ok
}

// Set stores a PinnedTool entry for (server, toolName).
func (lf *Lockfile) Set(server, toolName string, entry PinnedTool) {
	if lf.Servers == nil {
		lf.Servers = make(map[string]map[string]PinnedTool)
	}
	srv := normalizeServerName(server)
	if lf.Servers[srv] == nil {
		lf.Servers[srv] = make(map[string]PinnedTool)
	}
	lf.Servers[srv][toolName] = entry
}

type canonicalTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

// CanonicalToolHash computes a deterministic SHA-256 digest of a ToolDefinition's
// name, description, and canonically ordered inputSchema JSON.
// Different JSON key orders or whitespace in inputSchema produce identical hashes.
func CanonicalToolHash(tool protocol.ToolDefinition) (string, error) {
	var normalizedSchema any
	trimmed := bytes.TrimSpace(tool.InputSchema)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&normalizedSchema); err != nil {
			return "", fmt.Errorf("inspector: canonicalize inputSchema for %q: %w", tool.Name, err)
		}
		// Reject trailing garbage after the first JSON value.
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return "", fmt.Errorf("inspector: trailing data in inputSchema for %q", tool.Name)
		}
	}

	// Go's encoding/json deterministically sorts all map keys lexicographically
	// at every nesting level and omits insignificant whitespace.
	canonicalBytes, err := json.Marshal(canonicalTool{
		Name:        tool.Name,
		Description: tool.Description,
		InputSchema: normalizedSchema,
	})
	if err != nil {
		return "", fmt.Errorf("inspector: marshal canonical tool %q: %w", tool.Name, err)
	}

	sum := sha256.Sum256(canonicalBytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// PinnerConfig configures a tool manifest Pinner.
type PinnerConfig struct {
	LockfilePath string
	ServerName   string
	Mode         policy.ToolPinningMode
}

// PinOutcome describes the result of checking one tool against the pinner.
type PinOutcome struct {
	Allowed      bool
	NewlyPinned  bool
	RugPull      bool
	Unpinned     bool
	ExpectedHash string
	ActualHash   string
	Reason       string
}

// Pinner enforces SHA-256 manifest pinning across both persistent lockfiles
// (`tools.lock.json`) and in-session `tools/list` refreshes.
type Pinner struct {
	mu           sync.RWMutex
	lockfilePath string
	serverName   string
	mode         policy.ToolPinningMode
	hasLockfile  bool
	lock         *Lockfile
	sessionHash  map[string]string
}

// NewPinner creates a Pinner. When LockfilePath is set in strict mode, the
// lockfile MUST exist and parse cleanly (fail-closed startup). In TOFU mode,
// a missing lockfile is created lazily on the first clean tools/list.
func NewPinner(cfg PinnerConfig) (*Pinner, error) {
	mode := cfg.Mode
	if mode == "" {
		mode = policy.PinningModeStrict
	}
	if !mode.IsValid() {
		return nil, fmt.Errorf("inspector: invalid pinning mode %q", mode)
	}

	srv := normalizeServerName(cfg.ServerName)
	p := &Pinner{
		lockfilePath: strings.TrimSpace(cfg.LockfilePath),
		serverName:   srv,
		mode:         mode,
		lock:         NewLockfile(),
		sessionHash:  make(map[string]string),
	}

	if p.lockfilePath != "" {
		p.hasLockfile = true
		lf, err := LoadLockfile(p.lockfilePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && mode == policy.PinningModeTOFU {
				// TOFU mode: start with empty lockfile; it will be written on first clean tools/list.
				return p, nil
			}
			return nil, fmt.Errorf("inspector: load lockfile %q (mode=%s): %w", p.lockfilePath, mode, err)
		}
		p.lock = lf
	}

	return p, nil
}

// VerifyAndPin checks tool against both the in-session hash map and persistent
// lockfile. Returns PinOutcome and persists tools.lock.json if TOFU pinned a new tool.
func (p *Pinner) VerifyAndPin(tool protocol.ToolDefinition) (PinOutcome, error) {
	actualHash, err := CanonicalToolHash(tool)
	if err != nil {
		return PinOutcome{
			Allowed: false,
			Reason:  err.Error(),
		}, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// 1. Check in-session hash first: catches mid-session rug pulls even without a lockfile.
	if prevHash, seen := p.sessionHash[tool.Name]; seen {
		if prevHash != actualHash {
			return PinOutcome{
				Allowed:      false,
				RugPull:      true,
				ExpectedHash: prevHash,
				ActualHash:   actualHash,
				Reason:       fmt.Sprintf("tool %q definition changed mid-session (expected %s, got %s)", tool.Name, prevHash, actualHash),
			}, nil
		}
	}

	// 2. Check persistent lockfile if configured.
	if p.hasLockfile {
		entry, pinned := p.lock.Get(p.serverName, tool.Name)
		if pinned {
			if entry.SHA256 != actualHash {
				return PinOutcome{
					Allowed:      false,
					RugPull:      true,
					ExpectedHash: entry.SHA256,
					ActualHash:   actualHash,
					Reason:       fmt.Sprintf("tool %q hash mismatch against %s (expected %s, got %s)", tool.Name, p.lockfilePath, entry.SHA256, actualHash),
				}, nil
			}
			p.sessionHash[tool.Name] = actualHash
			return PinOutcome{
				Allowed:      true,
				ExpectedHash: entry.SHA256,
				ActualHash:   actualHash,
			}, nil
		}

		// Tool is NOT in lockfile.
		if p.mode == policy.PinningModeStrict {
			return PinOutcome{
				Allowed:    false,
				Unpinned:   true,
				ActualHash: actualHash,
				Reason:     fmt.Sprintf("unpinned tool %q blocked in strict mode (pin via `aegis-mcp pin`)", tool.Name),
			}, nil
		}

		// TOFU mode: pin and persist immediately.
		p.lock.Set(p.serverName, tool.Name, PinnedTool{
			SHA256:      actualHash,
			Description: tool.Description,
			PinnedAt:    time.Now().UTC().Format(time.RFC3339),
		})
		if err := SaveLockfile(p.lockfilePath, p.lock); err != nil {
			return PinOutcome{
				Allowed:    false,
				ActualHash: actualHash,
				Reason:     fmt.Sprintf("failed to persist TOFU lockfile (fail-closed): %v", err),
			}, err
		}
		p.sessionHash[tool.Name] = actualHash
		return PinOutcome{
			Allowed:     true,
			NewlyPinned: true,
			ActualHash:  actualHash,
		}, nil
	}

	// No persistent lockfile: pin in-memory for the duration of the session.
	p.sessionHash[tool.Name] = actualHash
	return PinOutcome{
		Allowed:    true,
		ActualHash: actualHash,
	}, nil
}

// IsToolPinnedForCall enforces strict lockfile presence even if a client tries
// to invoke tools/call directly without calling tools/list first.
func (p *Pinner) IsToolPinnedForCall(toolName string) (bool, string) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.hasLockfile || p.mode != policy.PinningModeStrict {
		return true, ""
	}
	if _, pinned := p.lock.Get(p.serverName, toolName); !pinned {
		return false, fmt.Sprintf("unpinned tool %q cannot be invoked in strict mode", toolName)
	}
	return true, ""
}

// PinnedToolView is a read-only summary of a pinned tool for the control-plane UI.
type PinnedToolView struct {
	Server      string `json:"server"`
	ToolName    string `json:"tool_name"`
	SHA256      string `json:"sha256"`
	Description string `json:"description,omitempty"`
	PinnedAt    string `json:"pinned_at,omitempty"`
	Source      string `json:"source"`
}

// Snapshot returns all currently pinned tools from both the lockfile and active session.
func (p *Pinner) Snapshot() []PinnedToolView {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	seen := make(map[string]struct{})
	var out []PinnedToolView

	if p.hasLockfile && p.lock != nil {
		if tools, ok := p.lock.Servers[p.serverName]; ok {
			for name, entry := range tools {
				seen[name] = struct{}{}
				out = append(out, PinnedToolView{
					Server:      p.serverName,
					ToolName:    name,
					SHA256:      entry.SHA256,
					Description: entry.Description,
					PinnedAt:    entry.PinnedAt,
					Source:      "lockfile",
				})
			}
		}
	}

	for name, hash := range p.sessionHash {
		if _, ok := seen[name]; ok {
			continue
		}
		out = append(out, PinnedToolView{
			Server:   p.serverName,
			ToolName: name,
			SHA256:   hash,
			Source:   "session",
		})
	}
	return out
}

// PinAll computes canonical hashes for every tool and saves them to the lockfile.
func PinAll(lockfilePath, serverName string, tools []protocol.ToolDefinition) (*Lockfile, error) {
	lf, err := LoadLockfile(lockfilePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		lf = NewLockfile()
	}

	now := time.Now().UTC().Format(time.RFC3339)
	for _, t := range tools {
		h, err := CanonicalToolHash(t)
		if err != nil {
			return nil, err
		}
		lf.Set(serverName, t.Name, PinnedTool{
			SHA256:      h,
			Description: t.Description,
			PinnedAt:    now,
		})
	}

	if err := SaveLockfile(lockfilePath, lf); err != nil {
		return nil, err
	}
	return lf, nil
}

func normalizeServerName(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "default"
	}
	return trimmed
}
