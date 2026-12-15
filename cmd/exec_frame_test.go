//
// Copyright IBM Corp. 2025 - 2026
// SPDX-License-Identifier: Apache-2.0
//

package cmd

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"strings"
	"testing"

	"ccop/util"
)

func testAEAD(t *testing.T) cipher.AEAD {
	t.Helper()
	aead, err := util.AESGcmBlock(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// testFrame builds an agent -> client frame the way AesGcmProcessor::process_output() does.
func testFrame(aead cipher.AEAD, seq uint32, data []byte) []byte {
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(aead.NonceSize()+len(data)+aead.Overhead()))
	binary.BigEndian.PutUint32(hdr[4:], seq)

	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint32(nonce[8:], seq)

	frame := append([]byte{}, hdr[:]...)
	frame = append(frame, nonce...)
	return append(frame, aead.Seal(nil, nonce, data, hdr[:])...)
}

func TestReadFrame(t *testing.T) {
	aead := testAEAD(t)

	r := bytes.NewReader(append(testFrame(aead, 1, []byte("one")), testFrame(aead, 2, []byte("two"))...))

	got, seq, err := readFrame(r, aead, 0)
	if err != nil || seq != 1 || string(got) != "one" {
		t.Fatalf("frame 1: got %q seq=%d err=%v", got, seq, err)
	}
	got, seq, err = readFrame(r, aead, seq)
	if err != nil || seq != 2 || string(got) != "two" {
		t.Fatalf("frame 2: got %q seq=%d err=%v", got, seq, err)
	}
}

func TestReadFrameRejects(t *testing.T) {
	aead := testAEAD(t)
	good := testFrame(aead, 1, []byte("secret"))

	tampered := append([]byte{}, good...)
	tampered[len(tampered)-1] ^= 0x01

	header := func(length, seq uint32) []byte {
		h := make([]byte, 8)
		binary.BigEndian.PutUint32(h[:4], length)
		binary.BigEndian.PutUint32(h[4:], seq)
		return h
	}

	// wantErr is a substring of the expected error. The length cases must be rejected
	// by the length check itself, before any allocation; without the substring they would
	// also pass by failing the later payload read.
	tests := []struct {
		name    string
		wire    []byte
		lastSeq uint32
		wantErr string
	}{
		{"plaintext", []byte("injected plaintext line\n"), 0, ""},
		{"tampered", tampered, 0, ""},
		{"replay", good, 1, "replay/reorder"},
		{"truncated header", good[:5], 0, ""},
		{"truncated payload", good[:len(good)-1], 0, ""},
		{"length below minimum", header(minFrameLen-1, 1), 0, "invalid frame length"},
		{"length above maximum", header(maxFrameLen+1, 1), 0, "invalid frame length"},
		{"length 4 GiB", header(0xFFFFFFFF, 1), 0, "invalid frame length"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readFrame(bytes.NewReader(tc.wire), aead, tc.lastSeq)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestReadFrameNonceSeqMismatch(t *testing.T) {
	aead := testAEAD(t)
	wire := testFrame(aead, 1, []byte("x"))
	binary.BigEndian.PutUint32(wire[8+8:], 2) // nonce seq no longer matches header seq

	if _, _, err := readFrame(bytes.NewReader(wire), aead, 0); err == nil {
		t.Fatal("expected a nonce/seq mismatch error")
	}
}
