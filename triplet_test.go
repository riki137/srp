package srp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestTriplet(t *testing.T) {
	tp, err := NewTriplet(string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertEqualBytes(t, "username", I, []byte(tp.Username()))
	assertEqualBytes(t, "salt", salt.Bytes(), tp.Salt())
	assertEqualBytes(t, "verifier", v.Bytes(), tp.Verifier())
}

func TestTripletMarshalJSON(t *testing.T) {
	tp, err := NewTriplet(string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	b, err := tp.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}

	wanted := fmt.Sprintf(`{"salt":%q,"username":%q}`, base64.StdEncoding.EncodeToString(salt.Bytes()), string(I))
	if !bytes.Equal(b, []byte(wanted)) {
		t.Fatalf("Wanted: %s. Got: %s", wanted, string(b))
	}
}

func TestNewTripletErrors(t *testing.T) {
	longUsername := make([]byte, 256)
	for i := range longUsername {
		longUsername[i] = 'a'
	}
	longSalt := make([]byte, 256)

	t.Run("username too long", func(t *testing.T) {
		_, err := NewTriplet(string(longUsername), salt.Bytes(), v.Bytes())
		if err == nil {
			t.Fatal("expected error for long username")
		}
	})

	t.Run("salt too long", func(t *testing.T) {
		_, err := NewTriplet(string(I), longSalt, v.Bytes())
		if err == nil {
			t.Fatal("expected error for long salt")
		}
	})
}

func TestTripletMalformed(t *testing.T) {
	testCases := []struct {
		name     string
		triplet  Triplet
		wantUser string
		wantSalt []byte
		wantVer  []byte
	}{
		{
			name:     "empty triplet",
			triplet:  Triplet{},
			wantUser: "",
			wantSalt: nil,
			wantVer:  nil,
		},
		{
			name:     "too short for username",
			triplet:  Triplet{10}, // claims 10 bytes username but has none
			wantUser: "",
			wantSalt: nil,
			wantVer:  nil,
		},
		{
			name:     "too short for salt",
			triplet:  Triplet{5, 'a', 'l', 'i', 'c', 'e', 10}, // username ok, but claims 10 byte salt
			wantUser: "alice",
			wantSalt: nil,
			wantVer:  nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.triplet.Username(); got != tc.wantUser {
				t.Errorf("Username() = %q, want %q", got, tc.wantUser)
			}
			if got := tc.triplet.Salt(); !bytes.Equal(got, tc.wantSalt) {
				t.Errorf("Salt() = %v, want %v", got, tc.wantSalt)
			}
			if got := tc.triplet.Verifier(); !bytes.Equal(got, tc.wantVer) {
				t.Errorf("Verifier() = %v, want %v", got, tc.wantVer)
			}
		})
	}
}
