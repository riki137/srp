package srp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
)

// Triplet holds the parameters the server
// should store in a single byte array.
//
// A triplet is structured as following:
//
//	+------------------------+
//	| usernameLen (1)        |
//	+------------------------+
//	| username (usernameLen) |
//	+------------------------+
//	| saltLen (1)            |
//	+------------------------+
//	| salt (saltLen)         |
//	+------------------------+
//	| verifier               |
//	+------------------------+
type Triplet []byte

// Username returns the username string in p, or an empty
// string if p is mis-formatted.
func (t Triplet) Username() string {
	if len(t) < 1 {
		return ""
	}
	usernameLen := int(t[0])
	if len(t) < 1+usernameLen {
		return ""
	}
	return string(t[1 : 1+usernameLen])
}

// Salt returns the Salt in p, or nil
// if p is mis-formatted.
func (t Triplet) Salt() []byte {
	if len(t) < 1 {
		return nil
	}
	usernameLen := int(t[0])
	if len(t) < usernameLen+2 {
		return nil
	}
	saltLen := int(t[usernameLen+1])
	if len(t) < usernameLen+2+saltLen {
		return nil
	}
	return t[usernameLen+2 : usernameLen+2+saltLen]
}

// Verifier returns the verifier in p, or nil
// if p is mis-formatted.
func (t Triplet) Verifier() []byte {
	if len(t) < 1 {
		return nil
	}
	usernameLen := int(t[0])
	if len(t) < usernameLen+2 {
		return nil
	}
	saltLen := int(t[usernameLen+1])
	if len(t) < usernameLen+saltLen+2 {
		return nil
	}
	return t[usernameLen+saltLen+2:]
}

// MarshalJSON returns a JSON representation
// of t that includes the username and the salt,
// but not the verifier.
//
//	{
//	   "username": "alice",
//	   "salt": "EzDH8afmICl6Xxsv",
//	}
func (t Triplet) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"username": t.Username(),
		"salt":     t.Salt(),
	}
	return json.Marshal(m)
}

// LogValue implements slog.LogValuer to prevent accidentally
// logging the sensitive verifier value.
func (t Triplet) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("username", t.Username()),
		slog.String("salt", base64.StdEncoding.EncodeToString(t.Salt())),
		slog.String("verifier", "****"),
	)
}

// NewTriplet returns a new Triplet instance from the given
// username, verifier and salt.
//
// An error is returned if the length of username or salt exceeds
// math.MaxUint8 (255 bytes).
func NewTriplet(username string, salt, verifier []byte) (Triplet, error) {
	if len(username) > math.MaxUint8 {
		return nil, fmt.Errorf("username length exceeds %d bytes", math.MaxUint8)
	}
	if len(salt) > math.MaxUint8 {
		return nil, fmt.Errorf("salt length exceeds %d bytes", math.MaxUint8)
	}

	var b bytes.Buffer
	b.Grow(1 + len(username) + 1 + len(salt) + len(verifier))
	b.WriteByte(byte(len(username)))
	b.WriteString(username)
	b.WriteByte(byte(len(salt)))
	b.Write(salt)
	b.Write(verifier)
	return b.Bytes(), nil
}
