package main

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/lib/pq"
)

// Every credential must reach the driver as one value, byte for byte, whatever it contains.
func TestDSNKeepsEachCredentialOneValue(t *testing.T) {
	for _, cred := range []string{"pa ss-word", `it's`, `back\slash`, "a=b c", "plain", ""} {
		c, err := pq.NewConnector(dsn("db.example.com", "5432", "postgres", cred, cred, "disable"))
		if err != nil {
			t.Fatalf("%q: %v", cred, err)
		}
		opts := reflect.ValueOf(c).Elem().FieldByName("opts") // lib/pq's parsed key/value map
		for _, k := range []string{"user", "password"} {
			if got := opts.MapIndex(reflect.ValueOf(k)).String(); got != cred {
				t.Fatalf("%s parsed as %q, want %q", k, got, cred)
			}
		}
	}
}

// A refused login names the database user in the server's message; the log line must not.
func TestDBErrorDoesNotRepeatTheServerOrDriverText(t *testing.T) {
	auth := &pq.Error{Severity: "FATAL", Code: "28P01", Message: `password authentication failed for user "app-user"`}
	for _, err := range []error{auth, fmt.Errorf("query: %w", auth),
		errors.New(`missing "=" after "ss-word" in connection info string"`)} {
		msg := dbError(err)
		if strings.Contains(msg, "app-user") || strings.Contains(msg, "ss-word") {
			t.Fatalf("dbError(%v) = %q", err, msg)
		}
	}
	if msg := dbError(auth); !strings.Contains(msg, "28P01") {
		t.Fatalf("want the SQLSTATE, got %q", msg)
	}
}
