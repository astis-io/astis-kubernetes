package main

// Malformed input must give an error, never a panic: an envelope with empty, missing or
// wrong-sized fields or broken base64, a broken unwrap answer, and a URL that does not
// parse. Each case runs under recover so a panic is reported by name.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func noPanic(t *testing.T, name string, f func() error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panic: %v", name, r)
		}
	}()
	if err := f(); err == nil {
		t.Errorf("%s: want an error, got none", name)
	}
}

// withField returns the fixture envelope with one JSON field replaced (nil = removed).
func withField(t *testing.T, field string, value any) string {
	t.Helper()
	wire := loadFixture(t)["envelope_wire"]
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(wire, envelopePrefix))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if value == nil {
		delete(m, field)
	} else {
		m[field] = value
	}
	j, _ := json.Marshal(m)
	return envelopePrefix + base64.RawURLEncoding.EncodeToString(j)
}

func TestMalformedEnvelopeIsAnErrorNotAPanic(t *testing.T) {
	b64n := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	dek := make([]byte, 32)
	for name, wire := range map[string]string{
		"iv empty":             withField(t, "iv", ""),
		"iv missing":           withField(t, "iv", nil),
		"iv 3 bytes":           withField(t, "iv", "AAAA"),
		"iv 16 bytes":          withField(t, "iv", b64n(16)),
		"iv broken base64":     withField(t, "iv", "%%%"),
		"tag 8 bytes":          withField(t, "tag", b64n(8)),
		"tag broken base64":    withField(t, "tag", b64n(16)[:20]),
		"ciphertext broken":    withField(t, "ciphertext", "QUJD="),
		"body not JSON":        envelopePrefix + base64.RawURLEncoding.EncodeToString([]byte("[]")),
		"body truncated":       envelopePrefix + "eyJh",
		"binding not a object": withField(t, "workload_binding", "x"),
	} {
		noPanic(t, name, func() error {
			env, err := parseEnvelope(wire)
			if err != nil {
				return err
			}
			_, err = aesGCMDecrypt(env, dek)
			return err
		})
	}
	env, err := parseEnvelope(loadFixture(t)["envelope_wire"])
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 16, 24, 31, 33} {
		noPanic(t, "data key size", func() error { _, err := aesGCMDecrypt(env, make([]byte, n)); return err })
	}
}

// answerTransport answers session/init with a session id and unwrap with the given body.
type answerTransport struct{ unwrap []byte }

func (a answerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body := []byte(`{"session_id":"s"}`)
	if strings.HasSuffix(req.URL.Path, "/unwrap") {
		body = a.unwrap
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
}

func TestMalformedUnwrapAnswerAndURLAreErrorsNotPanics(t *testing.T) {
	wire := loadFixture(t)["envelope_wire"]
	b64 := base64.StdEncoding.EncodeToString
	for name, answer := range map[string]string{
		"empty answer":         ``,
		"not JSON":             `<html>`,
		"empty fields":         `{"kemEncapsulatedKeyB64":"","kemCiphertextB64":""}`,
		"encapsulation 16":     `{"kemEncapsulatedKeyB64":"` + b64(make([]byte, 16)) + `","kemCiphertextB64":"` + b64(make([]byte, 48)) + `"}`,
		"encapsulation broken": `{"kemEncapsulatedKeyB64":"%%%","kemCiphertextB64":"` + b64(make([]byte, 48)) + `"}`,
		"ciphertext truncated": `{"kemEncapsulatedKeyB64":"` + b64(make([]byte, 32)) + `","kemCiphertextB64":"` + b64(make([]byte, 48))[:30] + `"}`,
	} {
		c := &Client{apiURL: "https://api.example.invalid", apiKey: "k", idToken: "t",
			http: &http.Client{Transport: answerTransport{unwrap: []byte(answer)}}}
		noPanic(t, name, func() error { _, err := c.OpenSecret(wire); return err })
	}
	for _, u := range []string{"https://api.example.invalid\n", "://"} {
		c := &Client{apiURL: u, apiKey: "k", idToken: "t", http: &http.Client{Transport: answerTransport{}}}
		noPanic(t, "api url "+strings.TrimSpace(u), func() error { _, err := c.OpenSecret(wire); return err })
	}
}
