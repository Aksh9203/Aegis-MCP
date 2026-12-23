package inspector

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Aksh9203/aegis-mcp/internal/policy"
)

// DefaultPathArgKeys are inspected in order when extracting filesystem paths from tool arguments.
var DefaultPathArgKeys = []string{"path", "file_path", "filepath", "file", "dir", "directory", "target"}

// PathReport summarizes canonical path-traversal jail inspection.
type PathReport struct {
	Allowed      bool     `json:"allowed"`
	OriginalPath string   `json:"original_path"`
	ResolvedPath string   `json:"resolved_path,omitempty"`
	Violations   []string `json:"violations,omitempty"`
}

// PathInspector validates filesystem arguments against a canonical root jail,
// defeating .. traversal, URL-encoded escapes, Windows UNC/ADS tricks, dotfiles,
// blocked globs, and symlink escapes.
type PathInspector struct{}

// NewPathInspector constructs a pure-Go PathInspector.
func NewPathInspector() *PathInspector {
	return &PathInspector{}
}

// ExtractPath finds the first non-empty string path argument matching keys.
func ExtractPath(args map[string]any, keys []string) (string, string, bool) {
	if len(keys) == 0 {
		keys = DefaultPathArgKeys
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

// Inspect checks rawPath against cfg and fails closed on any violation or ambiguity.
func (p *PathInspector) Inspect(rawPath string, cfg policy.PathGuardConfig) PathReport {
	report := PathReport{
		Allowed:      true,
		OriginalPath: rawPath,
	}

	if strings.TrimSpace(rawPath) == "" {
		return PathReport{
			Allowed:    false,
			Violations: []string{"empty path denied (fail-closed)"},
		}
	}

	// 1. Reject null bytes and ASCII control characters.
	for _, r := range rawPath {
		if r == 0 || (r > 0 && r < 0x20) {
			report.Violations = append(report.Violations, "path contains null byte or control character")
			break
		}
	}

	// 2. Reject URL-encoded traversal attempts (%2e%2e, %2f, %5c, %00).
	if unescaped, err := url.PathUnescape(rawPath); err == nil && unescaped != rawPath {
		lower := strings.ToLower(rawPath)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			report.Violations = append(report.Violations, "URL-encoded path traversal sequence rejected")
		}
	}

	// 3. Reject Windows UNC paths (\\server\share or //server/share) and NTFS Alternate Data Streams.
	if strings.HasPrefix(rawPath, `\\`) || strings.HasPrefix(rawPath, `//`) {
		report.Violations = append(report.Violations, "UNC / network share path is forbidden")
	}
	if hasAlternateDataStream(rawPath) {
		report.Violations = append(report.Violations, "NTFS alternate data stream path is forbidden")
	}

	// 4. Reject explicit ".." path segments before normalization (catches workspace/../../etc/passwd even if inside root).
	slashPath := strings.ReplaceAll(rawPath, `\`, `/`)
	for _, seg := range strings.Split(slashPath, "/") {
		if seg == ".." {
			report.Violations = append(report.Violations, "parent directory traversal ('..') segment is forbidden")
			break
		}
	}

	// 5. Reject hidden dotfiles/dotdirs (e.g. .ssh, .env, .git, .aws) unless explicitly permitted.
	if !cfg.AllowHidden {
		for _, seg := range strings.Split(slashPath, "/") {
			if len(seg) > 1 && strings.HasPrefix(seg, ".") && seg != ".." {
				report.Violations = append(report.Violations, fmt.Sprintf("hidden dotfile/dotdir %q is blocked (allow_hidden=false)", seg))
				break
			}
		}
	}

	// 6. Check blocked globs against both raw normalized path and basename.
	cleanSlash := path.Clean(slashPath)
	baseName := path.Base(cleanSlash)
	for _, glob := range cfg.BlockedGlobs {
		if matchPathGlob(cleanSlash, baseName, glob) {
			report.Violations = append(report.Violations, fmt.Sprintf("path %q matched blocked glob %q", rawPath, glob))
		}
	}

	// Short-circuit BEFORE touching the OS filesystem (os.Lstat / EvalSymlinks) if any
	// lexical/UNC/ADS/traversal/dotfile/glob check failed. Critically, this prevents Windows
	// from initiating outbound SMB/NTLM handshakes when inspecting rejected \\server\share paths.
	if len(report.Violations) > 0 {
		report.Allowed = false
		return report
	}

	// 7. Enforce canonical AllowedRoots jail (including symlink resolution on existing ancestors).
	if len(cfg.AllowedRoots) == 0 {
		report.Violations = append(report.Violations, "path_guard has no allowed_roots configured (fail-closed)")
	} else {
		resolvedTarget, err := resolveCanonicalPath(rawPath)
		if err != nil {
			report.Violations = append(report.Violations, fmt.Sprintf("failed to canonicalize path (fail-closed): %v", err))
		} else {
			report.ResolvedPath = resolvedTarget
			var matchedRoot string
			for _, root := range cfg.AllowedRoots {
				resolvedRoot, rErr := resolveCanonicalPath(root)
				if rErr != nil {
					continue
				}
				if isWithinRoot(resolvedRoot, resolvedTarget) {
					matchedRoot = resolvedRoot
					break
				}
			}
			if matchedRoot == "" {
				report.Violations = append(report.Violations,
					fmt.Sprintf("resolved path %q escapes configured allowed_roots %v", resolvedTarget, cfg.AllowedRoots))
			} else {
				// Re-check AllowHidden and BlockedGlobs on the canonical resolved path
				// so in-jail symlinks (e.g. public.txt -> .env or secrets/tls.key) cannot bypass them.
				if !cfg.AllowHidden {
					if rel, rErr := filepath.Rel(matchedRoot, resolvedTarget); rErr == nil {
						relSlash := filepath.ToSlash(rel)
						if relSlash != "." {
							for _, seg := range strings.Split(relSlash, "/") {
								if len(seg) > 1 && strings.HasPrefix(seg, ".") && seg != ".." {
									report.Violations = append(report.Violations,
										fmt.Sprintf("resolved path %q targets hidden dotfile/dotdir %q (allow_hidden=false)", resolvedTarget, seg))
									break
								}
							}
						}
					}
				}
				resolvedSlash := path.Clean(filepath.ToSlash(resolvedTarget))
				resolvedBase := path.Base(resolvedSlash)
				for _, glob := range cfg.BlockedGlobs {
					if matchPathGlob(resolvedSlash, resolvedBase, glob) {
						report.Violations = append(report.Violations,
							fmt.Sprintf("resolved path %q matched blocked glob %q", resolvedTarget, glob))
					}
				}
			}
		}
	}

	if len(report.Violations) > 0 {
		report.Allowed = false
	}
	return report
}

// NewPathGuardFunc adapts PathInspector into policy.PathGuardFunc.
// Inspects every present key from cfg.ArgKeys (or DefaultPathArgKeys) and fails
// closed if no key is present or any present key is non-string/empty/invalid.
func NewPathGuardFunc(insp *PathInspector) policy.PathGuardFunc {
	if insp == nil {
		insp = NewPathInspector()
	}
	return func(args map[string]any, cfg policy.PathGuardConfig) (bool, []string, error) {
		keys := cfg.ArgKeys
		if len(keys) == 0 {
			keys = DefaultPathArgKeys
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
				violations = append(violations, fmt.Sprintf("path_guard key %q must be a non-empty string (fail-closed)", k))
				continue
			}
			report := insp.Inspect(s, cfg)
			if !report.Allowed {
				violations = append(violations, report.Violations...)
			}
		}
		if found == 0 {
			return false, []string{
				fmt.Sprintf("path_guard enabled but no non-empty path argument found in keys %v (fail-closed)", keys),
			}, nil
		}
		return len(violations) == 0, violations, nil
	}
}

// resolveCanonicalPath returns an absolute cleaned path with symlinks resolved
// for the path itself or its deepest existing ancestor directory.
// Fails closed on dangling symlinks, symlink loops, or unexpected stat errors.
func resolveCanonicalPath(raw string) (string, error) {
	cleaned := filepath.Clean(raw)
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", err
	}

	// If the path exists and resolves cleanly, return its canonical target.
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		return filepath.Clean(resolved), nil
	} else {
		// Fail closed if abs itself exists (e.g., dangling symlink) or Lstat fails with a non-NotExist error.
		if _, lErr := os.Lstat(abs); lErr == nil {
			return "", fmt.Errorf("cannot resolve symlink target %q: %w", abs, evalErr)
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return "", fmt.Errorf("cannot inspect path %q: %w", abs, lErr)
		}
	}

	// Otherwise walk upward to the nearest existing ancestor to catch symlinked parent dirs.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		_, lErr := os.Lstat(cur)
		if lErr == nil {
			resolvedAncestor, sErr := filepath.EvalSymlinks(cur)
			if sErr != nil {
				return "", fmt.Errorf("cannot resolve ancestor symlink %q: %w", cur, sErr)
			}
			parts := append([]string{resolvedAncestor}, tail...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
		if !errors.Is(lErr, os.ErrNotExist) {
			return "", fmt.Errorf("cannot inspect ancestor %q: %w", cur, lErr)
		}
	}
}

func isWithinRoot(rootAbs, targetAbs string) bool {
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func hasAlternateDataStream(raw string) bool {
	// On Windows, a drive prefix like "C:\foo" has ':' only at index 1.
	// Any ':' after index 1 (e.g., "notes.txt:secret" or "/tmp/a:b") is flagged.
	idx := strings.IndexByte(raw, ':')
	if idx < 0 {
		return false
	}
	if idx == 1 && len(raw) >= 2 && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) {
		return strings.ContainsRune(raw[2:], ':')
	}
	return true
}

func matchPathGlob(cleanSlash, baseName, glob string) bool {
	g := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(glob, `\`, `/`)))
	if g == "" {
		return false
	}
	lowerPath := strings.ToLower(cleanSlash)
	lowerBase := strings.ToLower(baseName)

	// Support **/foo patterns by matching against basename and any suffix segment.
	if strings.HasPrefix(g, "**/") {
		sub := strings.TrimPrefix(g, "**/")
		if strings.HasSuffix(sub, "/**") {
			dirMarker := strings.TrimSuffix(sub, "/**")
			for _, seg := range strings.Split(lowerPath, "/") {
				if ok, _ := path.Match(dirMarker, seg); ok {
					return true
				}
			}
			return false
		}
		if ok, _ := path.Match(sub, lowerBase); ok {
			return true
		}
		trimmed := strings.TrimPrefix(lowerPath, "/")
		segs := strings.Split(trimmed, "/")
		for i := range segs {
			if ok, _ := path.Match(sub, strings.Join(segs[i:], "/")); ok {
				return true
			}
		}
		return false
	}

	if ok, _ := path.Match(g, lowerPath); ok {
		return true
	}
	if ok, _ := path.Match(g, lowerBase); ok {
		return true
	}
	return false
}
