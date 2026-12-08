package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestGenerateSelfSignedCert(t *testing.T) {
	t.Parallel()
	// Create temporary files for testing
	certPath := filepath.Join(galleryDir, "test_cert.pem")
	keyPath := filepath.Join(galleryDir, "test_key.pem")

	// Clean up afterwards
	defer os.Remove(certPath)
	defer os.Remove(keyPath)

	// Generate the certificate
	err := generateSelfSignedCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("Failed to generate self-signed certificate: %v", err)
	}

	// Verify that the files were created
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		t.Errorf("Certificate file was not created at %s", certPath)
	}

	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		t.Errorf("Key file was not created at %s", keyPath)
	}

	// Verify the certificate contains the expected PEM header
	certData, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("Failed to read certificate file: %v", err)
	}

	if !bytes.Contains(certData, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Error("Certificate file does not contain the expected PEM header")
	}

	// Verify the key contains the expected PEM header
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("Failed to read key file: %v", err)
	}

	if !bytes.Contains(keyData, []byte("-----BEGIN RSA PRIVATE KEY-----")) {
		t.Error("Key file does not contain the expected PEM header")
	}
}

func TestHashPasswordAlgorithm(t *testing.T) {
	t.Parallel()
	// Test the internal implementation of hashPassword to ensure it uses Argon2id
	password := "test_password"

	// Compute hash directly using Argon2id
	key := argon2.IDKey([]byte(password), saltBytes, 3, 64*1024, 4, 32)
	directHash := hex.EncodeToString(key)

	// Compare with the function's result
	funcHash := hashPassword(password)

	if directHash != funcHash {
		t.Errorf("Hash algorithm mismatch.\nDirect: %s\nFunction: %s", directHash, funcHash)
	}
}

func TestEncryptionIdempotence(t *testing.T) {
	t.Parallel()
	// Test to ensure that consecutive encryptions with the same password produce different ciphertexts
	// (due to random IV), but decryption still works correctly

	password := "test_password"
	passwordHash := hashPassword(password)
	data := []byte("Test data for encryption idempotence test")

	// First encryption
	encrypted1, err := encryptData(data, passwordHash)
	if err != nil {
		t.Fatalf("First encryption failed: %v", err)
	}

	// Second encryption
	encrypted2, err := encryptData(data, passwordHash)
	if err != nil {
		t.Fatalf("Second encryption failed: %v", err)
	}

	// Ciphertexts should be different (due to random IV)
	if bytes.Equal(encrypted1, encrypted2) {
		t.Error("Two consecutive encryptions produced identical ciphertexts")
	}

	// But both should decrypt to the original data
	decrypted1, err := decryptData(encrypted1, passwordHash)
	if err != nil {
		t.Fatalf("Decryption of first ciphertext failed: %v", err)
	}

	decrypted2, err := decryptData(encrypted2, passwordHash)
	if err != nil {
		t.Fatalf("Decryption of second ciphertext failed: %v", err)
	}

	if !bytes.Equal(data, decrypted1) {
		t.Error("First decryption does not match original data")
	}

	if !bytes.Equal(data, decrypted2) {
		t.Error("Second decryption does not match original data")
	}
}

// encryptData encrypts data with the real v2 file format and returns the file bytes.
func encryptData(data []byte, passwordHash string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "go_gal_crypto")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "data.enc")
	if err := encryptAndSaveFile(data, path, passwordHash); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// decryptData decrypts bytes in the v2 file format with the real decryptFile.
func decryptData(data []byte, passwordHash string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "go_gal_crypto")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "data.enc")
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, err
	}
	return decryptFile(path, passwordHash)
}

// Benchmark tests for performance-critical crypto operations

func BenchmarkHashPassword(b *testing.B) {
	password := "testpassword123"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hashPassword(password)
	}
}

func BenchmarkEncryptDecryptData(b *testing.B) {
	testData := []byte("This is a test string for encryption benchmarking. It should be reasonably long to get meaningful performance numbers.")
	passwordHash := hashPassword("testpassword123")

	b.Run("Encrypt", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := encryptData(testData, passwordHash)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	// Pre-encrypt data for decrypt benchmark
	encryptedData, err := encryptData(testData, passwordHash)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("Decrypt", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := decryptData(encryptedData, passwordHash)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkEncryptDecryptFileName(b *testing.B) {
	filename := "test_file_with_long_name_for_benchmarking.jpg"
	passwordHash := hashPassword("testpassword123")

	b.Run("EncryptFileName", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := encryptFileName(filename, passwordHash)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	// Pre-encrypt filename for decrypt benchmark
	encryptedName, err := encryptFileName(filename, passwordHash)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("DecryptFileName", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := decryptFileName(encryptedName, passwordHash)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

// v1 data (anything without the v2 magic byte) is no longer supported and
// must be rejected with errUnsupportedFormat rather than decrypted.
func TestV1FormatRejected(t *testing.T) {
	t.Parallel()
	passwordHash := hashPassword("test_password")

	// v1 file layout: 16-byte IV + 8-byte MAC size + MAC + ciphertext.
	v1 := make([]byte, 16+8+32+10)
	v1[0] = 0x01 // anything but fileFormatV2Magic
	path := filepath.Join(t.TempDir(), "old.enc")
	if err := os.WriteFile(path, v1, 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := decryptFile(path, passwordHash); !errors.Is(err, errUnsupportedFormat) {
		t.Errorf("decryptFile: want errUnsupportedFormat, got %v", err)
	}
	if err := streamDecryptedFile(io.Discard, path, passwordHash, 0, 1); !errors.Is(err, errUnsupportedFormat) {
		t.Errorf("streamDecryptedFile: want errUnsupportedFormat, got %v", err)
	}
	if _, err := getDecryptedFileSize(path, passwordHash); !errors.Is(err, errUnsupportedFormat) {
		t.Errorf("getDecryptedFileSize: want errUnsupportedFormat, got %v", err)
	}

	// v1 filename: hex(IV + ciphertext + 4-byte tag), first byte not 0x02.
	v1Name := hex.EncodeToString(append([]byte{0x01}, make([]byte, 24)...))
	if _, err := decryptFileName(v1Name, passwordHash); !errors.Is(err, errUnsupportedFormat) {
		t.Errorf("decryptFileName: want errUnsupportedFormat, got %v", err)
	}
}
