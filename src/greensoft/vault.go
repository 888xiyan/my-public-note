package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const encExt = ".enc"

type LockStats struct {
	Encrypted     int
	Skipped       int
	NewFiles      []string
	ModifiedFiles []string
	SkippedFiles  []string
}

type UnlockStats struct {
	Decrypted      int
	DecryptedFiles []string
}

func formatProgressBar(current, total, width int) string {
	if total <= 0 {
		return "[" + strings.Repeat("-", width) + "] 100%"
	}
	pct := (current * 100) / total
	filled := (current * width) / total
	if filled > width {
		filled = width
	}
	return fmt.Sprintf("[%s%s] %3d%% (%d/%d)",
		strings.Repeat("#", filled),
		strings.Repeat("-", width-filled),
		pct, current, total)
}

// LockDir incrementally encrypts files from srcDir into vaultDir.
// Unchanged files (matching decrypted SHA-256) are skipped to keep old salt/nonce and avoid noisy git diffs.
func LockDir(srcDir, vaultDir, passphrase string, cleanSrc bool, progressOut io.Writer) (LockStats, error) {
	var stats LockStats

	if _, err := os.Stat(srcDir); err != nil {
		return stats, fmt.Errorf("source dir %q: %w", srcDir, err)
	}
	if err := os.MkdirAll(vaultDir, 0o755); err != nil {
		return stats, fmt.Errorf("create vault dir: %w", err)
	}

	var files []string
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return stats, err
	}

	total := len(files)
	for i, path := range files {
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return stats, err
		}

		plain, err := os.ReadFile(path)
		if err != nil {
			return stats, fmt.Errorf("read %s: %w", rel, err)
		}

		targetPath := filepath.Join(vaultDir, rel+encExt)
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return stats, err
		}

		bar := formatProgressBar(i+1, total, 20)
		existingBlob, readErr := os.ReadFile(targetPath)
		if readErr == nil {
			if oldPlain, decErr := Decrypt(existingBlob, passphrase); decErr == nil {
				if ContentHash(oldPlain) == ContentHash(plain) {
					stats.Skipped++
					stats.SkippedFiles = append(stats.SkippedFiles, rel)
					if progressOut != nil {
						fmt.Fprintf(progressOut, "%s SKIP (unchanged) : %s\n", bar, rel)
					}
					continue
				}
			}
		}

		blob, err := Encrypt(plain, passphrase)
		if err != nil {
			return stats, fmt.Errorf("encrypt %s: %w", rel, err)
		}
		if err := os.WriteFile(targetPath, blob, 0o644); err != nil {
			return stats, fmt.Errorf("write %s: %w", targetPath, err)
		}

		stats.Encrypted++
		if readErr != nil {
			stats.NewFiles = append(stats.NewFiles, rel)
			if progressOut != nil {
				fmt.Fprintf(progressOut, "%s ENCRYPT (new)    : %s -> %s\n", bar, rel, rel+encExt)
			}
		} else {
			stats.ModifiedFiles = append(stats.ModifiedFiles, rel)
			if progressOut != nil {
				fmt.Fprintf(progressOut, "%s ENCRYPT (changed): %s -> %s\n", bar, rel, rel+encExt)
			}
		}
	}

	if cleanSrc {
		if err := cleanDirContents(srcDir); err != nil {
			return stats, fmt.Errorf("clean workspace: %w", err)
		}
	}
	return stats, nil
}

// UnlockDir decrypts all .enc files from vaultDir into dstDir.
func UnlockDir(vaultDir, dstDir, passphrase string, progressOut io.Writer) (UnlockStats, error) {
	var stats UnlockStats

	if _, err := os.Stat(vaultDir); err != nil {
		return stats, fmt.Errorf("vault dir %q: %w", vaultDir, err)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return stats, fmt.Errorf("create dst dir: %w", err)
	}

	var encFiles []string
	err := filepath.WalkDir(vaultDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), encExt) {
			encFiles = append(encFiles, path)
		}
		return nil
	})
	if err != nil {
		return stats, err
	}

	total := len(encFiles)
	for i, path := range encFiles {
		rel, err := filepath.Rel(vaultDir, path)
		if err != nil {
			return stats, err
		}

		blob, err := os.ReadFile(path)
		if err != nil {
			return stats, fmt.Errorf("read %s: %w", rel, err)
		}

		plain, err := Decrypt(blob, passphrase)
		if err != nil {
			return stats, fmt.Errorf("decrypt %s: %w", rel, err)
		}

		outRel := strings.TrimSuffix(rel, encExt)
		outPath := filepath.Join(dstDir, outRel)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return stats, err
		}
		if err := os.WriteFile(outPath, plain, 0o600); err != nil {
			return stats, fmt.Errorf("write %s: %w", outPath, err)
		}

		stats.Decrypted++
		stats.DecryptedFiles = append(stats.DecryptedFiles, outRel)
		if progressOut != nil {
			bar := formatProgressBar(i+1, total, 20)
			fmt.Fprintf(progressOut, "%s DECRYPT          : %s -> %s\n", bar, rel, outRel)
		}
	}
	return stats, nil
}

// DedupMarkdown removes duplicate content lines while preserving order, blank lines,
// markdown headings (# ...), and horizontal rules (---).
func DedupMarkdown(input []byte) ([]byte, int) {
	lines := strings.Split(strings.ReplaceAll(string(input), "\r\n", "\n"), "\n")
	seen := make(map[string]struct{}, len(lines))
	out := make([]string, 0, len(lines))
	removed := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		// Preserve structural separators and empty lines.
		if trimmed == "" || trimmed == "---" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if _, exists := seen[trimmed]; exists {
			removed++
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, line)
	}

	result := strings.Join(out, "\n")
	if bytes.HasSuffix(input, []byte("\n")) && !strings.HasSuffix(result, "\n") {
		result += "\n"
	}
	return []byte(result), removed
}

// FindDuplicateVaultFiles decrypts all .enc files in vaultDir and groups identical files by SHA-256.
func FindDuplicateVaultFiles(vaultDir, passphrase string) ([][]string, error) {
	byHash := make(map[[32]byte][]string)

	err := filepath.WalkDir(vaultDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), encExt) {
			return nil
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		plain, err := Decrypt(blob, passphrase)
		if err != nil {
			return fmt.Errorf("decrypt %s: %w", path, err)
		}
		rel, _ := filepath.Rel(vaultDir, path)
		sum := sha256.Sum256(plain)
		byHash[sum] = append(byHash[sum], rel)
		return nil
	})
	if err != nil {
		return nil, err
	}

	var groups [][]string
	for _, paths := range byHash {
		if len(paths) > 1 {
			groups = append(groups, paths)
		}
	}
	return groups, nil
}

func cleanDirContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
