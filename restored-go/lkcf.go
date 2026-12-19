package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/crc32"

	"github.com/klauspost/compress/zstd"
)

// LKCF v2 is the official Lucky configuration container format.
//
// Header (24 bytes):
//   0..3   "LKCF"
//   4      version (2)
//   5      crypto flag (1 = AES-256-GCM payload)
//   6      compression flag (1 = zstd-compressed plaintext)
//   7      reserved (0)
//   8..11  payload length (big endian)
//   12..15 plaintext length (big endian)
//   16..17 CRC16/XMODEM of header bytes 0..15 (big endian)
//   18..21 CRC32/IEEE of payload (big endian)
//   22..23 reserved (0)
// Payload: 32-byte random AES key || 12-byte nonce || ciphertext || 16-byte GCM tag.
// Trailer: 256-byte backup of the first 256 bytes of the file (zero padded).
const (
	lkcfMagic       = "LKCF"
	lkcfHeaderSize  = 24
	lkcfBackupSize  = 256
	lkcfKeySize     = 32
	lkcfNonceSize   = 12
	lkcfTagSize     = 16
	lkcfMinPayload  = lkcfKeySize + lkcfNonceSize + lkcfTagSize
	lkcfCompressMin = 0x4000
)

func lkcfCRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func lkcfEncryptPayload(plain []byte) ([]byte, error) {
	key := make([]byte, lkcfKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	nonce := make([]byte, lkcfNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, nil)
	out := make([]byte, 0, len(key)+len(nonce)+len(sealed))
	out = append(out, key...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

func lkcfDecryptPayload(payload []byte) ([]byte, error) {
	if len(payload) < lkcfMinPayload {
		return nil, fmt.Errorf("lkcf payload too short: %d", len(payload))
	}
	key := payload[:lkcfKeySize]
	nonce := payload[lkcfKeySize : lkcfKeySize+lkcfNonceSize]
	sealed := payload[lkcfKeySize+lkcfNonceSize:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("lkcf aes-gcm decrypt: %w", err)
	}
	return plain, nil
}

func lkcfZstdCompress(in []byte) ([]byte, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(in, nil), nil
}

func lkcfZstdDecompress(in []byte) ([]byte, error) {
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	return dec.DecodeAll(in, nil)
}

// encodeLKCF builds an LKCF v2 container accepted by the official binary.
func encodeLKCF(plain []byte) ([]byte, error) {
	body := plain
	compressed := false
	if len(plain) > lkcfCompressMin {
		if comp, err := lkcfZstdCompress(plain); err == nil && len(comp) > 0 {
			// Official uses compression only when it saves at least ~10%.
			if len(plain)-len(comp) > len(plain)/10 {
				body = comp
				compressed = true
			}
		}
	}
	payload, err := lkcfEncryptPayload(body)
	if err != nil {
		return nil, err
	}
	header := make([]byte, lkcfHeaderSize)
	copy(header[0:4], lkcfMagic)
	header[4] = 2
	header[5] = 1
	if compressed {
		header[6] = 1
	}
	binary.BigEndian.PutUint32(header[8:12], uint32(len(payload)))
	binary.BigEndian.PutUint32(header[12:16], uint32(len(body)))
	binary.BigEndian.PutUint16(header[16:18], lkcfCRC16(header[:16]))
	binary.BigEndian.PutUint32(header[18:22], crc32.ChecksumIEEE(payload))
	out := make([]byte, 0, lkcfHeaderSize+len(payload)+lkcfBackupSize)
	out = append(out, header...)
	out = append(out, payload...)
	backup := make([]byte, lkcfBackupSize)
	copy(backup, out[:min(len(out), lkcfBackupSize)])
	out = append(out, backup...)
	return out, nil
}

func lkcfHeaderValid(h []byte) bool {
	if len(h) < lkcfHeaderSize {
		return false
	}
	if string(h[:4]) != lkcfMagic {
		return false
	}
	if h[4] != 2 || h[5] != 1 {
		return false
	}
	if binary.BigEndian.Uint16(h[16:18]) != lkcfCRC16(h[:16]) {
		return false
	}
	return true
}

// decodeLKCF decrypts (and decompresses) an LKCF v2 file.
func decodeLKCF(data []byte) ([]byte, error) {
	if len(data) < lkcfHeaderSize+lkcfMinPayload {
		return nil, fmt.Errorf("lkcf file too short: %d", len(data))
	}
	header := data[:lkcfHeaderSize]
	if !lkcfHeaderValid(header) {
		// Recover header from the 256-byte backup trailer when the main header is damaged.
		if len(data) >= lkcfBackupSize {
			bak := data[len(data)-lkcfBackupSize:]
			if lkcfHeaderValid(bak) {
				header = bak[:lkcfHeaderSize]
			}
		}
	}
	if string(header[:4]) != lkcfMagic {
		return nil, fmt.Errorf("lkcf bad magic")
	}
	if header[4] != 2 {
		return nil, fmt.Errorf("lkcf unsupported version %d", header[4])
	}
	if binary.BigEndian.Uint16(header[16:18]) != lkcfCRC16(header[:16]) {
		return nil, fmt.Errorf("lkcf header crc16 mismatch")
	}
	payloadLen := int(binary.BigEndian.Uint32(header[8:12]))
	if payloadLen < lkcfMinPayload || lkcfHeaderSize+payloadLen > len(data) {
		return nil, fmt.Errorf("lkcf invalid payload length %d (file %d)", payloadLen, len(data))
	}
	payload := data[lkcfHeaderSize : lkcfHeaderSize+payloadLen]
	if binary.BigEndian.Uint32(header[18:22]) != crc32.ChecksumIEEE(payload) {
		return nil, fmt.Errorf("lkcf payload crc32 mismatch")
	}
	body, err := lkcfDecryptPayload(payload)
	if err != nil {
		return nil, err
	}
	if header[6]&1 != 0 {
		plain, err := lkcfZstdDecompress(body)
		if err != nil {
			return nil, fmt.Errorf("lkcf zstd decompress: %w", err)
		}
		return plain, nil
	}
	return body, nil
}

func isLKCF(data []byte) bool {
	return len(data) >= 4 && bytes.Equal(data[:4], []byte(lkcfMagic))
}

func writeLKCFFile(path string, plain []byte) error {
	enc, err := encodeLKCF(plain)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeFileMode0600(tmp, enc); err != nil {
		return err
	}
	return renameFile(tmp, path)
}
