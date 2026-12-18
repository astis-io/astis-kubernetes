// Demo app: decrypt the PostgreSQL credentials from ASTIS at startup, then open a real
// connection and read something basic — mirroring the Java/Spring Boot example.
//
// The plaintext exists only in this process's RAM. By default nothing derived from the
// credentials is printed, only which envelopes were opened; printing the plaintext is an
// opt-in for a local smoke test and fail-closed (see plaintextPrintAllowed).
package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// plaintextPrintAllowed is fail-closed: the secret is printed only when the operator
// opts in AND declares a non-production environment. A deployed pod leaves ASTIS_ENV at
// its default ("production"), so the secret can never reach the logs there.
func plaintextPrintAllowed() bool {
	e := env("ASTIS_ENV", "production")
	return os.Getenv("ASTIS_DEMO_PRINT_SECRET") == "true" && e != "production" && e != "prod" && e != ""
}

// envelopeFormat is the prefix of a sealed value, e.g. "ASTIS:v2"; never any of the value.
func envelopeFormat(wire string) string {
	parts := strings.SplitN(wire, ":", 3)
	if len(parts) < 3 {
		return "unknown"
	}
	return parts[0] + ":" + parts[1]
}

func main() {
	apiURL := env("ASTIS_API_URL", "https://api.astis.io")

	// No declared identity: the gateway derives it from the API-key
	// binding + the verified SA JWT read from the standard pod mounts.
	log.Printf("[astis] ASTIS Workload Secrets (Go) — api=%s", apiURL)

	client, err := FromKubernetes(apiURL)
	if err != nil {
		log.Fatalf("[astis] init failed: %v", err)
	}

	user := decrypt(client, env("ASTIS_DB_USER_ENVELOPE", "/etc/astis-sealed/db-user"))
	pass := decrypt(client, env("ASTIS_DB_PASS_ENVELOPE", "/etc/astis-sealed/db-password"))
	log.Printf("[astis] credentials opened in this pod's RAM — edge saw only HPKE-sealed blobs")
	if plaintextPrintAllowed() {
		fmt.Printf("  DB_USER=%s DB_PASSWORD=%s\n", user, pass)
	}

	// Connect with the ASTIS-decrypted credentials and read something basic.
	db, err := sql.Open("postgres", dsn(env("DB_HOST", "db.example.com"), env("DB_PORT", "5432"),
		env("DB_NAME", "postgres"), string(user), string(pass),
		env("DB_SSLMODE", "disable"))) // lib/pq: require|disable|verify-* (no "prefer")
	if err != nil {
		log.Fatalf("[astis] open: %s", dbError(err))
	}
	defer db.Close()

	// The database user is one of the opened secrets, so it is not logged.
	var version, dbname string
	if err := db.QueryRow("select version()").Scan(&version); err != nil {
		log.Fatalf("[astis] PostgreSQL query failed: %s", dbError(err))
	}
	db.QueryRow("select current_database()").Scan(&dbname)
	log.Printf("[astis] PostgreSQL login ok with the ASTIS-decrypted credentials — db=%s (%s)",
		dbname, version)

	log.Printf("[astis] done — sleeping to keep the demo pod alive")
	for {
		time.Sleep(time.Hour)
	}
}

// dsn builds a lib/pq connection string with every value single-quoted and escaped, so a
// credential with a space, a quote or a backslash stays one value (unquoted, the driver
// would fail and quote part of it in its error).
func dsn(host, port, dbname, user, password, sslmode string) string {
	q := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	v := func(s string) string { return "'" + q.Replace(s) + "'" }
	return fmt.Sprintf("host=%s port=%s dbname=%s user=%s password=%s sslmode=%s connect_timeout=5",
		v(host), v(port), v(dbname), v(user), v(password), v(sslmode))
}

// dbError describes a database error without repeating the server's or the driver's text,
// which can name the database user or quote the connection string (both hold opened
// secrets): the SQLSTATE for a server error, a network error as is, otherwise its type only.
func dbError(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return fmt.Sprintf("SQLSTATE %s (%s)", pe.Code, pe.Code.Name())
	}
	var ne *net.OpError
	if errors.As(err, &ne) {
		return ne.Error()
	}
	return fmt.Sprintf("%T", err)
}

func decrypt(c *Client, path string) []byte {
	wire, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("[astis] read %s: %v", path, err)
	}
	w := trim(string(wire))
	secret, err := c.OpenSecret(w)
	if err != nil {
		log.Fatalf("[astis] unwrap %s failed: %v", path, err)
	}
	// Which envelope was opened, and its format; nothing derived from the secret.
	log.Printf("[astis] opened %s (%s envelope)", path, envelopeFormat(w))
	return secret
}

func trim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}
