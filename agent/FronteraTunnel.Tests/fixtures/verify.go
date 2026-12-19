// The pure synthetic vectors use the layouts from managed/proof.go and
// managed/tunnel_registration.go. Verify mode reconstructs those transcripts
// independently and checks the actual Windows CNG signatures.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

const (
	viewer   = "https://viewer.frontera.test"
	host     = "https://frontera-host.invalid"
	socket   = "wss://relay.frontera.test:8443"
	bearer   = "synthetic-frontera-stage-one-only"
	staff    = 23
	tenant   = 7
	client   = 19
	agent    = 42
	now      = 1797264000000
	register = now + 12000
	hard     = now + 30000
)

type vector struct {
	Bearer                 string `json:"bearer"`
	PublicKey              string `json:"public_key"`
	Generation             uint64 `json:"generation"`
	Staff                  int    `json:"staff"`
	Tenant                 int    `json:"tenant"`
	Client                 int    `json:"client"`
	Agent                  int    `json:"agent"`
	Attempt                string `json:"attempt"`
	Session                string `json:"session"`
	BareSession            string `json:"raw_session"`
	Launch                 string `json:"launch"`
	Renew                  string `json:"renew"`
	Authority              string `json:"authority"`
	RegistrationNonce      string `json:"registration_nonce"`
	Binding                string `json:"binding"`
	RegistrationTranscript string `json:"registration_transcript"`
	KX                     string `json:"kx"`
	Sign                   string `json:"sign"`
	Now                    int64  `json:"now"`
	RegisterBy             int64  `json:"register_by"`
	HardExpiry             int64  `json:"hard_expiry"`
	Viewer                 string `json:"viewer"`
	Host                   string `json:"host"`
	Socket                 string `json:"socket"`
	Control                string `json:"control"`
	Media                  string `json:"media"`
}

func sequence(first byte, n int) []byte {
	result := make([]byte, n)
	for i := range result {
		result[i] = first + byte(i)
	}
	return result
}

func challenge(op byte, identity, fingerprint, session, nonce []byte) []byte {
	buf := append([]byte("frontera-managed-device-proof-v1\x00"), op)
	buf = append(buf, identity...)
	buf = append(buf, fingerprint...)
	buf = append(buf, session...)
	return append(buf, nonce...)
}

func build(point []byte) vector {
	fingerprint := sha256.Sum256(point)
	tokenHash := sha256.Sum256([]byte(bearer))
	generationPreimage := fmt.Sprintf("milepost-frontera-generation-v1\n%d\n%d\n%d\n%x", tenant, client, agent, tokenHash)
	generationHash := sha256.Sum256([]byte(generationPreimage))
	generation := (binary.BigEndian.Uint64(generationHash[:8]) >> 4) + 1
	var identity []byte
	for _, id := range []uint64{staff, tenant, client, agent, generation} {
		identity = binary.BigEndian.AppendUint64(identity, id)
	}
	attempt := sequence(0x10, 16)
	session := sequence(0x20, 16)
	launchNonce := sequence(0x30, 32)
	renewNonce := sequence(0x50, 32)
	registrationNonce := sequence(0x70, 32)
	authority := ed25519.NewKeyFromSeed(sequence(0x90, 32)).Public().(ed25519.PublicKey)
	sign := ed25519.NewKeyFromSeed(sequence(0xb0, 32)).Public().(ed25519.PublicKey)
	xPrivate, err := ecdh.X25519().NewPrivateKey(sequence(0xd0, 32))
	if err != nil {
		panic(err)
	}
	kx := xPrivate.PublicKey().Bytes()

	scope := append([]byte("frontera-staff-scope-v2\x00"), identity...)
	scope = append(scope, 2)
	for _, part := range [][]byte{fingerprint[:], attempt, session, launchNonce, authority} {
		scope = append(scope, part...)
	}
	scope = binary.BigEndian.AppendUint64(scope, hard)
	for _, target := range []string{viewer, host, socket} {
		scope = binary.BigEndian.AppendUint16(scope, uint16(len(target)))
		scope = append(scope, target...)
	}
	binding := sha256.Sum256(scope)

	registration := append([]byte("frontera-staff-host-registration-v2\x00"), binding[:]...)
	registration = append(registration, registrationNonce...)
	registration = binary.BigEndian.AppendUint64(registration, register)
	registration = append(registration, kx...)
	registration = append(registration, sign...)

	raw := base64.RawURLEncoding.EncodeToString
	lower := hex.EncodeToString
	return vector{
		Bearer: bearer, PublicKey: lower(point), Generation: generation, Staff: staff, Tenant: tenant, Client: client, Agent: agent,
		Attempt: lower(attempt), Session: raw(session), BareSession: lower(session),
		Launch:    lower(challenge(1, identity, fingerprint[:], make([]byte, 16), launchNonce)),
		Renew:     lower(challenge(2, identity, fingerprint[:], session, renewNonce)),
		Authority: raw(authority), RegistrationNonce: raw(registrationNonce), Binding: raw(binding[:]),
		RegistrationTranscript: lower(registration), KX: raw(kx), Sign: raw(sign), Now: now, RegisterBy: register,
		HardExpiry: hard, Viewer: viewer, Host: host, Socket: socket, Control: raw(sequence(1, 32)), Media: raw(sequence(2, 32)),
	}
}

func decode(value string) []byte {
	raw, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func verify() {
	var signed struct {
		Key          string `json:"public_key"`
		Launch       string `json:"launch"`
		Registration string `json:"registration"`
		Renewal      string `json:"renewal"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&signed); err != nil {
		panic(err)
	}
	point := decode(signed.Key)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		panic(err)
	}
	f := build(point)
	for _, proof := range []struct{ label, transcript, signature string }{
		{"launch", f.Launch, signed.Launch},
		{"registration", f.RegistrationTranscript, signed.Registration},
		{"renewal", f.Renew, signed.Renewal},
	} {
		sig := decode(proof.signature)
		digest := sha256.Sum256(decode(proof.transcript))
		if len(sig) != 64 || !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			panic(proof.label + " signature did not verify")
		}
	}
	fmt.Println("Go independently verified all three ephemeral CNG proofs")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "verify" {
		verify()
		return
	}
	// The deterministic fixture uses the standard P-256 generator point, with no imported private key.
	p := elliptic.P256().Params()
	fixture := build(elliptic.Marshal(elliptic.P256(), p.Gx, p.Gy))
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(fixture); err != nil {
		panic(err)
	}
}
