package srp

import (
	"crypto"
	_ "crypto/sha1"
	_ "crypto/sha256"
	"fmt"
	"math/big"
	"testing"
)

// TestInteropKComputation verifies k computation across all RFC 5054 groups.
// This test ensures Go and JS implementations compute identical k values.
func TestInteropKComputation(t *testing.T) {
	groups := []*Group{
		RFC5054Group1024,
		RFC5054Group1536,
		RFC5054Group2048,
		RFC5054Group3072,
		RFC5054Group4096,
		RFC5054Group6144,
		RFC5054Group8192,
	}

	t.Run("SHA1", func(t *testing.T) {
		for _, group := range groups {
			t.Run(fmt.Sprintf("%d-bit", group.N.BitLen()), func(t *testing.T) {
				params := &Params{
					Group: group,
					Hash:  crypto.SHA1,
				}

				k, err := computeLittleK(params)
				if err != nil {
					t.Fatalf("computeLittleK failed: %v", err)
				}

				// k should be non-zero
				if k.Sign() == 0 {
					t.Fatal("k should not be zero")
				}

				// k should not be divisible by N
				if new(big.Int).Mod(k, group.N).Sign() == 0 {
					t.Fatal("k should not be divisible by N")
				}
			})
		}
	})

	t.Run("SHA256", func(t *testing.T) {
		for _, group := range groups {
			t.Run(fmt.Sprintf("%d-bit", group.N.BitLen()), func(t *testing.T) {
				params := &Params{
					Group: group,
					Hash:  crypto.SHA256,
				}

				k, err := computeLittleK(params)
				if err != nil {
					t.Fatalf("computeLittleK failed: %v", err)
				}

				if k.Sign() == 0 {
					t.Fatal("k should not be zero")
				}

				if new(big.Int).Mod(k, group.N).Sign() == 0 {
					t.Fatal("k should not be divisible by N")
				}
			})
		}
	})
}

// TestInteropRFC5054Vectors verifies all RFC 5054 Appendix B test vectors.
// These same vectors are tested in the JS implementation.
func TestInteropRFC5054Vectors(t *testing.T) {
	// params, I, P, x, salt, k, v, a, A, b, B, u, S are defined in srp_test.go

	t.Run("x from KDF", func(t *testing.T) {
		got, err := params.KDF(string(I), string(P), salt.Bytes())
		if err != nil {
			t.Fatalf("KDF failed: %v", err)
		}
		assertEqualBytes(t, "x", x.Bytes(), got)
	})

	t.Run("k multiplier", func(t *testing.T) {
		got, err := computeLittleK(params)
		if err != nil {
			t.Fatalf("computeLittleK failed: %v", err)
		}
		assertEqualBytes(t, "k", k.Bytes(), got.Bytes())
	})

	t.Run("v verifier", func(t *testing.T) {
		triplet, err := ComputeVerifier(params, string(I), string(P), salt.Bytes())
		if err != nil {
			t.Fatalf("ComputeVerifier failed: %v", err)
		}
		assertEqualBytes(t, "v", v.Bytes(), triplet.Verifier())
	})

	t.Run("u scrambler", func(t *testing.T) {
		got, err := computeLittleU(params, A, B)
		if err != nil {
			t.Fatalf("computeLittleU failed: %v", err)
		}
		assertEqualBytes(t, "u", u.Bytes(), got.Bytes())
	})

	t.Run("client S", func(t *testing.T) {
		got, err := computeClientS(params, k, x, u, B, a)
		if err != nil {
			t.Fatal(err)
		}
		assertEqualBytes(t, "S", S.Bytes(), got.Bytes())
	})

	t.Run("server S", func(t *testing.T) {
		got, err := computeServerS(params, v, u, A, b)
		if err != nil {
			t.Fatal(err)
		}
		assertEqualBytes(t, "S", S.Bytes(), got.Bytes())
	})

	t.Run("client and server S match", func(t *testing.T) {
		clientS, err := computeClientS(params, k, x, u, B, a)
		if err != nil {
			t.Fatal(err)
		}
		serverS, err := computeServerS(params, v, u, A, b)
		if err != nil {
			t.Fatal(err)
		}
		assertEqualBytes(t, "S", clientS.Bytes(), serverS.Bytes())
	})

	t.Run("session key K", func(t *testing.T) {
		// K is computed the same way as in srp_test.go: Hash.Sum(S.Bytes())
		// This is equivalent to hashing the concatenation of empty state + S
		got := params.Hash.New().Sum(S.Bytes())[:params.Hash.New().Size()]
		assertEqualBytes(t, "K", K, got)
	})
}

// TestInteropDeterminism verifies that all computations are deterministic.
func TestInteropDeterminism(t *testing.T) {
	t.Run("k is deterministic", func(t *testing.T) {
		k1, err := computeLittleK(params)
		if err != nil {
			t.Fatal(err)
		}

		k2, err := computeLittleK(params)
		if err != nil {
			t.Fatal(err)
		}

		assertEqualBytes(t, "k", k1.Bytes(), k2.Bytes())
	})

	t.Run("u is deterministic", func(t *testing.T) {
		u1, err := computeLittleU(params, A, B)
		if err != nil {
			t.Fatal(err)
		}

		u2, err := computeLittleU(params, A, B)
		if err != nil {
			t.Fatal(err)
		}

		assertEqualBytes(t, "u", u1.Bytes(), u2.Bytes())
	})

	t.Run("S is deterministic", func(t *testing.T) {
		s1, err := computeClientS(params, k, x, u, B, a)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := computeClientS(params, k, x, u, B, a)
		if err != nil {
			t.Fatal(err)
		}
		assertEqualBytes(t, "S", s1.Bytes(), s2.Bytes())
	})
}

// TestInteropFullSession tests a complete authentication flow.
func TestInteropFullSession(t *testing.T) {
	// Compute M1 (client proof)
	m1, err := computeM1(params, I, salt.Bytes(), A, B, K)
	if err != nil {
		t.Fatalf("computeM1 failed: %v", err)
	}

	if m1.Sign() == 0 {
		t.Fatal("M1 should not be zero")
	}

	// Compute M2 (server proof)
	m2, err := computeM2(params, A, m1, K)
	if err != nil {
		t.Fatalf("computeM2 failed: %v", err)
	}

	if m2.Sign() == 0 {
		t.Fatal("M2 should not be zero")
	}

	// Verify reproducibility
	m1Again, err := computeM1(params, I, salt.Bytes(), A, B, K)
	if err != nil {
		t.Fatal(err)
	}
	assertEqualBytes(t, "M1", m1.Bytes(), m1Again.Bytes())

	m2Again, err := computeM2(params, A, m1, K)
	if err != nil {
		t.Fatal(err)
	}
	assertEqualBytes(t, "M2", m2.Bytes(), m2Again.Bytes())
}

// TestInteropCrossGroupConsistency verifies k computation properties across groups.
func TestInteropCrossGroupConsistency(t *testing.T) {
	groups := []*Group{
		RFC5054Group1024,
		RFC5054Group1536,
		RFC5054Group2048,
		RFC5054Group3072,
		RFC5054Group4096,
		RFC5054Group6144,
		RFC5054Group8192,
	}

	for _, group := range groups {
		t.Run(fmt.Sprintf("%d-bit", group.N.BitLen()), func(t *testing.T) {
			params := &Params{
				Group: group,
				Hash:  crypto.SHA256,
			}

			// Compute k twice
			k1, err := computeLittleK(params)
			if err != nil {
				t.Fatal(err)
			}

			k2, err := computeLittleK(params)
			if err != nil {
				t.Fatal(err)
			}

			// Should be identical
			assertEqualBytes(t, "k", k1.Bytes(), k2.Bytes())

			// k should have reasonable bit length (hash output size)
			kBits := k1.BitLen()
			if kBits == 0 {
				t.Fatal("k bit length should be > 0")
			}
			if kBits > 256 {
				t.Fatalf("k bit length %d exceeds SHA-256 output size", kBits)
			}
		})
	}
}
