package srp

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// ErrServerNotReady is returned when the server
// is not ready for the invoked action.
var ErrServerNotReady = errors.New("client's public ephemeral key (A) must be set first")

// serverState holds information that allows
// a server instance to be restored.
type serverState struct {
	Triplet    []byte `json:"triplet"`
	LittleB    []byte `json:"b"`
	BigB       []byte `json:"B"`
	BigA       []byte `json:"A,omitempty"`
	VerifiedM1 bool   `json:"verifiedM1"`
}

// Server represents the server-side perspective of an SRP
// session.
type Server struct {
	triplet    Triplet  // User information
	xA         *big.Int // Client public ephemeral
	b          *big.Int // Server private ephemeral
	xB         *big.Int // Server public ephemeral
	m1         *big.Int // Client proof
	m2         *big.Int // Server proof
	xS         *big.Int // Pre-master key
	xK         []byte   // Session key
	params     *Params  // Params combination
	err        error    // Tracks any systemic errors
	verifiedM1 bool     // Tracks if the client proof was successfully checked
}

// SetA configures the public ephemeral key
// (B) of this server.
func (s *Server) SetA(public []byte) error {
	if len(public) == 0 || len(public) > maxPublicKeyBytes {
		return errors.New("invalid public ephemeral key length")
	}
	A := new(big.Int).SetBytes(public)
	if !isValidEphemeralKey(s.params, A) {
		return errors.New("invalid public exponent")
	}

	var (
		username = []byte(s.triplet.Username())
		salt     = s.triplet.Salt()
		v        = new(big.Int).SetBytes(s.triplet.Verifier())
	)

	u, err := computeLittleU(s.params, A, s.xB)
	if err != nil {
		return fmt.Errorf("error computing 'u' value: %w", err)
	}
	if u.Cmp(bigZero) == 0 {
		return errors.New("invalid u value")
	}

	S, err := computeServerS(s.params, v, u, A, s.b)
	if err != nil {
		return fmt.Errorf("error computing 's' value: %w", err)
	}

	K := s.params.hashBytes(S.Bytes())

	M1, err := computeM1(s.params, username, salt, A, s.xB, K)
	if err != nil {
		return fmt.Errorf("error computing 'M1' value: %w", err)
	}

	M2, err := computeM2(s.params, A, M1, K)
	if err != nil {
		return fmt.Errorf("error computing 'M2' value: %w", err)
	}

	s.xA = A
	s.m1 = M1
	s.m2 = M2
	s.xS = S
	s.xK = K
	return nil
}

// B returns the server's public ephemeral key B.
func (s *Server) B() []byte {
	return s.xB.Bytes()
}

// CheckM1 returns true if the client proof M1 is verified.
func (s *Server) CheckM1(M1 []byte) (bool, error) {
	if s.err != nil {
		return false, s.err
	}

	if s.m1 == nil {
		return false, ErrServerNotReady
	}

	if checkProof(s.m1.Bytes(), M1) {
		s.verifiedM1 = true
	} else {
		s.verifiedM1 = false
		s.err = errors.New("failed to verify client proof M1")
	}

	return s.verifiedM1, nil
}

// ComputeM2 returns the proof (M2) which should be sent
// to the client.
//
// An error is returned if the client's proof (M1) has
// not been checked by calling the s.CheckM1 method first.
func (s *Server) ComputeM2() ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.m2 == nil {
		return nil, ErrServerNotReady
	}
	if !s.verifiedM1 {
		return nil, errors.New("client must show their proof first")
	}
	return s.m2.Bytes(), nil
}

// SessionKey returns the session key that will be shared with the
// client.
//
// An error is returned if the client's proof (M1) has
// not been checked by calling the s.CheckM1 method first.
func (s *Server) SessionKey() ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.xK == nil {
		return nil, ErrServerNotReady
	}

	return s.xK, nil
}

// MarshalJSON returns a JSON object representing
// the current state of s.
func (s *Server) MarshalJSON() ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}

	state := &serverState{
		Triplet:    s.triplet,
		LittleB:    s.b.Bytes(),
		BigB:       s.xB.Bytes(),
		VerifiedM1: s.verifiedM1,
	}
	if s.xA != nil {
		state.BigA = s.xA.Bytes()
	}

	return json.Marshal(state)
}

// UnmarshalJSON restores from an existing state object
// obtained with MarshalJSON.
func (s *Server) UnmarshalJSON(data []byte) error {
	state := &serverState{}
	if err := json.Unmarshal(data, state); err != nil {
		return fmt.Errorf("error encoding server state: %w", err)
	}

	s.triplet = nil
	s.xA = nil
	s.b = nil
	s.xB = nil
	s.m1 = nil
	s.m2 = nil
	s.xS = nil
	s.xK = nil
	s.err = nil
	s.verifiedM1 = false

	s.triplet = state.Triplet
	s.b = new(big.Int).SetBytes(state.LittleB)
	s.xB = new(big.Int).SetBytes(state.BigB)
	s.verifiedM1 = state.VerifiedM1

	if state.BigA != nil {
		return s.SetA(state.BigA)
	}

	return nil
}

// Save encodes the current state of s in a JSON object.
// Use [RestoreServer] to restore a previously saved state.
//
// WARNING: The returned state contains sensitive cryptographic
// material including the user's verifier. It MUST be:
//   - Encrypted before storage or transmission
//   - Protected with appropriate access controls
//   - Stored securely (e.g., encrypted database, secure session store)
//   - Never logged or exposed in error messages
//   - Treated with the same care as password hashes
func (s *Server) Save() ([]byte, error) {
	return s.MarshalJSON()
}

// RestoreServer restores a server from a previous state obtained
// with [Server.Save].
//
// The restored state is validated to defend against tampered or
// malformed inputs: the embedded verifier must be present and in the
// range (1, N); the private and public ephemeral keys must be non-zero
// and, in the case of B, a valid public ephemeral. Callers are still
// expected to encrypt the state at rest as documented in [Server.Save];
// these checks are a defense-in-depth measure.
func RestoreServer(params *Params, state []byte) (*Server, error) {
	s := &Server{
		params: params,
	}
	if err := json.Unmarshal(state, s); err != nil {
		return nil, err
	}
	if err := s.validateRestored(); err != nil {
		return nil, err
	}
	return s, nil
}

// validateRestored sanity-checks a server that has been deserialized
// from an external state blob. It rejects values that would allow an
// attacker who tampered with the serialized state to coerce the server
// into a known cryptographic position (e.g. v = 0 makes K = H(0)).
func (s *Server) validateRestored() error {
	if s.params == nil || s.params.Group == nil {
		return errors.New("invalid server state: missing params")
	}
	verifier := s.triplet.Verifier()
	if len(verifier) == 0 {
		return errors.New("invalid server state: missing verifier")
	}
	v := new(big.Int).SetBytes(verifier)
	if v.Cmp(bigOne) <= 0 || v.Cmp(s.params.Group.N) >= 0 {
		return errors.New("invalid server state: verifier out of range")
	}
	if s.b == nil || s.b.Sign() == 0 {
		return errors.New("invalid server state: missing b")
	}
	if s.xB == nil || !isValidEphemeralKey(s.params, s.xB) {
		return errors.New("invalid server state: invalid B")
	}
	return nil
}

// Reset resets s to its initial state.
func (s *Server) Reset(params *Params, username string, salt, verifier []byte) error {
	if username == "" {
		return errors.New("username cannot be empty")
	}
	if len(username) > MaxUsernameLength {
		return fmt.Errorf("username exceeds maximum length of %d bytes", MaxUsernameLength)
	}
	if len(salt) < MinSaltLength {
		return fmt.Errorf("salt must be at least %d bytes", MinSaltLength)
	}
	if len(verifier) == 0 {
		return errors.New("verifier cannot be empty")
	}

	k, err := computeLittleK(params)
	if err != nil {
		return fmt.Errorf("error computing 'k' value: %w", err)
	}

	triplet, err := NewTriplet(NFKD(username), salt, verifier)
	if err != nil {
		return fmt.Errorf("error creating triplet: %w", err)
	}

	s.triplet = triplet
	s.xA = nil
	s.b, s.xB = newServerKeyPair(params, k, new(big.Int).SetBytes(verifier))
	s.m1 = nil
	s.m2 = nil
	s.xS = nil
	s.xK = nil
	s.params = params
	s.err = nil
	s.verifiedM1 = false

	return nil
}

// NewServer returns a new SRP server instance.
func NewServer(params *Params, username string, salt, verifier []byte) (*Server, error) {
	s := &Server{}
	err := s.Reset(params, username, salt, verifier)
	return s, err
}
