package main

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Armor container: the HUB1 ciphertext bytes wrapped in base64 text
// (<name>.enc.b64). The encryption format is unchanged; armor only makes
// the ciphertext a UTF-8 text file so it can travel through text-only
// channels (e.g. agent PRs) and produce readable git diffs.

const armorExt = ".enc.b64"

// ArmorEncode wraps ciphertext bytes as base64 text, wrapped at 76 columns
// with a trailing newline.
func ArmorEncode(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	b.WriteString(enc)
	b.WriteByte('\n')
	return []byte(b.String())
}

// ArmorDecode unwraps base64 armor text back to the original ciphertext bytes.
func ArmorDecode(data []byte) ([]byte, error) {
	compact := strings.Join(strings.Fields(string(data)), "")
	blob, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decode armor: %w", err)
	}
	return blob, nil
}

// DecodeMaybeArmor returns the ciphertext bytes for a vault file, decoding
// base64 armor first when the filename carries the armor extension.
func DecodeMaybeArmor(name string, data []byte) ([]byte, error) {
	if strings.HasSuffix(name, armorExt) {
		return ArmorDecode(data)
	}
	return data, nil
}

// vaultExt returns the vault filename extension for the given mode.
func vaultExt(armor bool) string {
	if armor {
		return armorExt
	}
	return encExt
}

// stripVaultExt removes .enc.b64 or .enc from a vault-relative path and
// reports whether it was a vault file at all.
func stripVaultExt(rel string) (string, bool) {
	if strings.HasSuffix(rel, armorExt) {
		return strings.TrimSuffix(rel, armorExt), true
	}
	if strings.HasSuffix(rel, encExt) {
		return strings.TrimSuffix(rel, encExt), true
	}
	return rel, false
}
