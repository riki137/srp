package srp

import (
	"encoding/json"
	"math/big"
	"testing"
)

func TestRestoreServerJSON(t *testing.T) {
	server, err := NewServer(params, string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	if err := server.SetA(A.Bytes()); err != nil {
		t.Fatal(err)
	}

	state, err := server.Save()
	if err != nil {
		t.Fatal(err)
	}

	restored, err := RestoreServer(params, state)
	if err != nil {
		t.Fatal(err)
	}

	assertEqualBytes(t, "triplet", server.triplet, restored.triplet)
	assertEqualBytes(t, "b", server.b.Bytes(), restored.b.Bytes())
	assertEqualBytes(t, "B", server.xB.Bytes(), restored.xB.Bytes())
	assertEqualBytes(t, "A", server.xA.Bytes(), restored.xA.Bytes())
	assertEqualBytes(t, "S", server.xS.Bytes(), restored.xS.Bytes())
	assertEqualBytes(t, "K", server.xK, restored.xK)
}

// buildState returns a marshaled serverState for testing RestoreServer
// against tampered inputs. The triplet bytes are taken verbatim and not
// validated by this helper.
func buildState(t *testing.T, triplet []byte, b, B []byte) []byte {
	t.Helper()
	state := serverState{
		Triplet: triplet,
		LittleB: b,
		BigB:    B,
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	return data
}

// validTriplet returns a valid triplet (username "alice", a real salt
// and the test fixture verifier) that buildState can wrap.
func validTriplet(t *testing.T) []byte {
	t.Helper()
	tp, err := NewTriplet("alice", salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatalf("new triplet: %v", err)
	}
	return tp
}

// validBAndb returns a (b, B) pair consistent with params for tests
// that need everything to look legitimate except the field they're
// stressing.
func validBAndb(t *testing.T) (bBytes, BBytes []byte) {
	t.Helper()
	srv, err := NewServer(params, "alice", salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return srv.b.Bytes(), srv.xB.Bytes()
}

func TestRestoreServerRejectsEmptyVerifier(t *testing.T) {
	// Triplet with username "alice" and zero-length salt, but no
	// verifier bytes at all. Triplet.Verifier() returns an empty slice;
	// without validation, the restored server treats v = 0.
	malformed := []byte{5, 'a', 'l', 'i', 'c', 'e', 0}
	b, B := validBAndb(t)
	state := buildState(t, malformed, b, B)

	if _, err := RestoreServer(params, state); err == nil {
		t.Fatal("expected RestoreServer to reject empty verifier, got nil error")
	}
}

func TestRestoreServerRejectsOutOfRangeVerifier(t *testing.T) {
	b, B := validBAndb(t)

	cases := []struct {
		name     string
		verifier []byte
	}{
		{"zero", []byte{0}},
		{"one", []byte{1}},
		{"equal to N", params.Group.N.Bytes()},
		{"greater than N", new(big.Int).Add(params.Group.N, bigOne).Bytes()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp, err := NewTriplet("alice", salt.Bytes(), tc.verifier)
			if err != nil {
				t.Fatalf("new triplet: %v", err)
			}
			state := buildState(t, tp, b, B)
			if _, err := RestoreServer(params, state); err == nil {
				t.Fatalf("expected RestoreServer to reject verifier %s", tc.name)
			}
		})
	}
}

func TestRestoreServerRejectsZeroB(t *testing.T) {
	b, _ := validBAndb(t)
	state := buildState(t, validTriplet(t), b, []byte{0})

	if _, err := RestoreServer(params, state); err == nil {
		t.Fatal("expected RestoreServer to reject zero B")
	}
}

func TestRestoreServerRejectsZeroLittleB(t *testing.T) {
	_, B := validBAndb(t)
	state := buildState(t, validTriplet(t), []byte{0}, B)

	if _, err := RestoreServer(params, state); err == nil {
		t.Fatal("expected RestoreServer to reject zero b")
	}
}

func TestRestoreServerHappyPath(t *testing.T) {
	// Sanity-check: a legitimate Save/Restore round-trip is not broken
	// by the new validation.
	srv, err := NewServer(params, string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	state, err := srv.Save()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreServer(params, state); err != nil {
		t.Fatalf("RestoreServer rejected legitimate state: %v", err)
	}
}

func TestServerSetARejectsInvalidLength(t *testing.T) {
	srv, err := NewServer(params, string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.SetA(nil); err == nil {
		t.Fatal("expected SetA to reject nil input")
	}
	if err := srv.SetA([]byte{}); err == nil {
		t.Fatal("expected SetA to reject empty input")
	}
	// A 2 MiB payload would force a 2 MiB big.Int allocation if the
	// length check were missing.
	if err := srv.SetA(make([]byte, 2*1024*1024)); err == nil {
		t.Fatal("expected SetA to reject oversized input")
	}
}

func TestServerReset(t *testing.T) {
	s, err := NewServer(params, string(I), salt.Bytes(), v.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetA(A.Bytes()); err != nil {
		t.Fatal(err)
	}

	M1, err := computeM1(params, I, salt.Bytes(), A, s.xB, s.xK)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CheckM1(M1.Bytes()); !ok {
		t.Fatalf("M1 not verified: %v", err)
	}

	if !s.verifiedM1 {
		t.Fatal("expected M1 to be verified")
	}

	if err := s.Reset(params, string(I), salt.Bytes(), v.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckM1(M1.Bytes()); err != ErrServerNotReady {
		t.Fatal("expected server to not be ready")
	}
	if s.verifiedM1 {
		t.Fatal("expected M1 to not be verified")
	}
}
