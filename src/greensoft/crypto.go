package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

const (
	// Magic identifies the HUB1 encrypted file format.
	// Layout: [4B Magic "HUB1"] [16B Salt] [12B Nonce] [AES-256-GCM Ciphertext+Tag]
	Magic      = "HUB1"
	SaltSize   = 16
	NonceSize  = 12
	KeySize    = 32
	HeaderSize = len(Magic) + SaltSize + NonceSize
	PBKDF2Iter = 600000
)

var (
	ErrInvalidFormat = errors.New("invalid encrypted file format")
	ErrAuthFailed    = errors.New("decryption failed: wrong passphrase or corrupted data")
)

// deriveKey derives a 256-bit AES key from passphrase and salt using PBKDF2-HMAC-SHA256.
func deriveKey(passphrase string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, passphrase, salt, PBKDF2Iter, KeySize)
}

// Encrypt encrypts plaintext using a fresh random salt and nonce in HUB1 format.
func Encrypt(plaintext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}

	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	out := make([]byte, 0, HeaderSize+len(ciphertext))
	out = append(out, Magic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// Decrypt parses a HUB1 blob and decrypts it with passphrase.
func Decrypt(blob []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}
	if len(blob) < HeaderSize+16 {
		return nil, ErrInvalidFormat
	}
	if string(blob[:len(Magic)]) != Magic {
		return nil, ErrInvalidFormat
	}

	salt := blob[len(Magic) : len(Magic)+SaltSize]
	nonce := blob[len(Magic)+SaltSize : HeaderSize]
	ciphertext := blob[HeaderSize:]

	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plaintext, nil
}

// ContentHash returns the SHA-256 digest of data.
func ContentHash(data []byte) [32]byte {
	return sha256.Sum256(data)
}
