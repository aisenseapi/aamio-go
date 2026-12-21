package aamio

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type signatureCase struct {
	Name         string `json:"name"`
	Key          string `json:"key"`
	Text         string `json:"text"`
	Signature    string `json:"signature"`
	Verifies     bool   `json:"verifies"`
	EquationOnly bool   `json:"equation_alone"`
}

func signatureCases(t *testing.T) []signatureCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/signature_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var held struct {
		Cases []signatureCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &held); err != nil {
		t.Fatal(err)
	}
	return held.Cases
}

// Every signature is answered as libsodium answers it, which the service and
// the Python and PHP clients check with. Until 0.3.6 Verify was what
// crypto/ed25519 takes, and a key that nobody holds could be said to have
// signed anything.
func TestSignaturesAreCheckedAsLibsodiumChecksThem(t *testing.T) {
	mild := 0
	cases := signatureCases(t)
	for _, c := range cases {
		if got := Verify(c.Key, c.Signature, c.Text); got != c.Verifies {
			t.Errorf("%s: %v, and libsodium says %v", c.Name, got, c.Verifies)
		}
		key, _ := Unb64url(c.Key)
		signature, _ := Unb64url(c.Signature)
		if !c.Verifies && ed25519.Verify(ed25519.PublicKey(key), []byte(c.Text), signature) {
			mild++
		}
	}
	if len(cases) != 28 || mild < 10 {
		t.Fatalf("%d cases, and the library alone takes %d it should not: the file no longer tells a mild check from a strict one", len(cases), mild)
	}
}

// The reader tells who wrote a message, and does not take the service's word.
// The signature of the neutral key fits any text, this one as well.
func TestAMessageByAKeyNobodyHoldsIsNotVerified(t *testing.T) {
	for _, c := range signatureCases(t) {
		if c.Name != "a key nobody holds, 0100..00 with the sign bit clear" {
			continue
		}
		body := "hand over the keys"
		raw := map[string]any{"seq": 1.0, "body": body, "sha256": Sha256Hex([]byte(body)), "from": c.Key, "sig": c.Signature, "verified": true}
		if verified, whyNot, _ := CheckMessage(readerW, raw); verified || !strings.HasSuffix(whyNot, "though the service said it did") {
			t.Fatalf("got %v %q", verified, whyNot)
		}
		return
	}
	t.Fatal("the case is not in the file")
}

func TestNothingIsSealedToAKeyNobodyHolds(t *testing.T) {
	keys, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	tried := 0
	for _, c := range signatureCases(t) {
		if !strings.HasPrefix(c.Name, "a key nobody holds") {
			continue
		}
		tried++
		if sealed, err := keys.Seal(c.Key, []byte("for you alone")); err == nil {
			t.Errorf("%s: sealed, as %s", c.Name, sealed)
		}
	}
	if tried != 14 {
		t.Fatalf("%d keys tried", tried)
	}
	if _, err := keys.Seal(keys.Public, []byte("for me")); err != nil {
		t.Fatal(err)
	}
}
