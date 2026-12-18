package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	pass := "correct-horse-battery-staple"
	plain := []byte("# Task Board\n- [ ] Buy milk\n- [x] Setup hub\n")

	blob1, err := Encrypt(plain, pass)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	blob2, err := Encrypt(plain, pass)
	if err != nil {
		t.Fatalf("Encrypt 2 failed: %v", err)
	}

	if bytes.Equal(blob1, blob2) {
		t.Fatal("expected different ciphertexts due to random salt and nonce")
	}

	got, err := Decrypt(blob1, pass)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plain)
	}

	if _, err := Decrypt(blob1, "wrong-pass"); err == nil {
		t.Fatal("expected error with wrong passphrase")
	}

	tampered := append([]byte(nil), blob1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := Decrypt(tampered, pass); err == nil {
		t.Fatal("expected error on tampered ciphertext")
	}
}

func TestIncrementalLockAndUnlock(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	vault := filepath.Join(tmp, "vault")
	pass := "my-secret-pass"

	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "board.md"), []byte("- [ ] task 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "notes.md"), []byte("memo 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// First lock: both files encrypted.
	st1, err := LockDir(ws, vault, pass, false, nil)
	if err != nil {
		t.Fatalf("first LockDir: %v", err)
	}
	if st1.Encrypted != 2 || st1.Skipped != 0 || len(st1.NewFiles) != 2 {
		t.Fatalf("unexpected first lock stats: %+v", st1)
	}

	notesEncBefore, err := os.ReadFile(filepath.Join(vault, "notes.md.enc"))
	if err != nil {
		t.Fatal(err)
	}

	// Modify only board.md.
	if err := os.WriteFile(filepath.Join(ws, "board.md"), []byte("- [x] task 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st2, err := LockDir(ws, vault, pass, false, nil)
	if err != nil {
		t.Fatalf("second LockDir: %v", err)
	}
	if st2.Encrypted != 1 || st2.Skipped != 1 || len(st2.ModifiedFiles) != 1 || len(st2.SkippedFiles) != 1 {
		t.Fatalf("unexpected second lock stats: %+v", st2)
	}

	notesEncAfter, err := os.ReadFile(filepath.Join(vault, "notes.md.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(notesEncBefore, notesEncAfter) {
		t.Fatal("unchanged notes.md.enc was modified instead of skipped")
	}

	// Unlock into a fresh dir and verify.
	ws2 := filepath.Join(tmp, "workspace2")
	ust, err := UnlockDir(vault, ws2, pass, nil)
	if err != nil {
		t.Fatalf("UnlockDir: %v", err)
	}
	if ust.Decrypted != 2 {
		t.Fatalf("unexpected unlock stats: %+v", ust)
	}
	gotBoard, err := os.ReadFile(filepath.Join(ws2, "board.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBoard) != "- [x] task 1\n" {
		t.Fatalf("unexpected board content: %q", gotBoard)
	}
}

func TestDedupMarkdown(t *testing.T) {
	in := []byte("# Todo\n\n- [ ] Task A\n- [ ] Task B\n- [ ] Task A  \n---\n# Todo\n- [ ] Task B\n")
	out, removed := DedupMarkdown(in)
	if removed != 2 {
		t.Fatalf("expected 2 removed lines, got %d", removed)
	}
	want := "# Todo\n\n- [ ] Task A\n- [ ] Task B\n---\n# Todo\n"
	if string(out) != want {
		t.Fatalf("got:\n%q\nwant:\n%q", string(out), want)
	}
}

func TestArmorRoundTrip(t *testing.T) {
	pass := "correct-horse-battery-staple"
	plain := []byte("# Notes\n- armor test\n")

	blob, err := Encrypt(plain, pass)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	armored := ArmorEncode(blob)
	decoded, err := ArmorDecode(armored)
	if err != nil {
		t.Fatalf("ArmorDecode failed: %v", err)
	}
	if !bytes.Equal(decoded, blob) {
		t.Fatal("armor round trip changed ciphertext bytes")
	}
	got, err := Decrypt(decoded, pass)
	if err != nil {
		t.Fatalf("Decrypt after armor failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plain)
	}
	// Old binary .enc still decodes through the same helper untouched.
	raw, err := DecodeMaybeArmor("notes.md.enc", blob)
	if err != nil || !bytes.Equal(raw, blob) {
		t.Fatalf("DecodeMaybeArmor(.enc) = %v, %v", raw, err)
	}
}

func TestArmorLockUnlock(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	vault := filepath.Join(tmp, "vault")
	pass := "my-secret-pass"
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "notes.md"), []byte("memo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LockDirArmor(ws, vault, pass, false, nil)
	if err != nil {
		t.Fatalf("LockDirArmor: %v", err)
	}
	if st.Encrypted != 1 {
		t.Fatalf("unexpected armor lock stats: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(vault, "notes.md.enc.b64")); err != nil {
		t.Fatalf("expected notes.md.enc.b64: %v", err)
	}
	// Second lock must skip (incremental across armor container).
	st2, err := LockDirArmor(ws, vault, pass, false, nil)
	if err != nil {
		t.Fatalf("second LockDirArmor: %v", err)
	}
	if st2.Skipped != 1 || st2.Encrypted != 0 {
		t.Fatalf("expected skip on second armor lock: %+v", st2)
	}
	ws2 := filepath.Join(tmp, "workspace2")
	ust, err := UnlockDir(vault, ws2, pass, nil)
	if err != nil {
		t.Fatalf("UnlockDir armor: %v", err)
	}
	if ust.Decrypted != 1 {
		t.Fatalf("unexpected unlock stats: %+v", ust)
	}
	got, err := os.ReadFile(filepath.Join(ws2, "notes.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "memo\n" {
		t.Fatalf("unexpected notes content: %q", got)
	}
}
