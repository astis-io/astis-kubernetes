// Demo app: decrypt the PostgreSQL credentials from ASTIS at startup, then open a real
// connection and read something basic — mirroring the Java/Go examples.
//
// The plaintext exists only in this process's RAM. By default nothing derived from the
// credentials is printed, only which envelopes were opened; printing the plaintext is an
// opt-in for a local smoke test and fail-closed (see plaintextPrintAllowed).

import fs from "node:fs";
import pg from "pg";
import { fromKubernetes } from "./astis-workload.js";

const env = (k, def) => process.env[k] || def;

// Fail-closed: print the plaintext only if the operator opts in AND declares a
// non-production environment. A deployed pod leaves ASTIS_ENV at "production".
function plaintextPrintAllowed() {
  const e = env("ASTIS_ENV", "production");
  return process.env.ASTIS_DEMO_PRINT_SECRET === "true" && !["production", "prod", ""].includes(e);
}
// The prefix of a sealed value, e.g. "ASTIS:v2"; never any of the value.
const envelopeFormat = (wire) => wire.split(":", 2).join(":");

// Opens one sealed file and says which one was opened; nothing derived from the secret.
async function open(client, path) {
  const wire = fs.readFileSync(path, "utf8").trim();
  const secret = await client.openSecret(wire);
  console.log(`[astis] opened ${path} (${envelopeFormat(wire)} envelope)`);
  return secret;
}

async function main() {
  const apiUrl = env("ASTIS_API_URL", "https://api.astis.io");
  // No declared identity: the gateway derives it from the API-key
  // binding + the verified SA JWT read from the standard pod mounts.
  console.log(`[astis] ASTIS Workload Secrets (Node.js) — api=${apiUrl}`);

  const client = fromKubernetes(apiUrl);

  const user = await open(client, env("ASTIS_DB_USER_ENVELOPE", "/etc/astis-sealed/db-user"));
  const pass = await open(client, env("ASTIS_DB_PASS_ENVELOPE", "/etc/astis-sealed/db-password"));
  console.log("[astis] credentials opened in this pod's RAM — edge saw only HPKE-sealed blobs");
  if (plaintextPrintAllowed()) console.log(`  DB_USER=${user} DB_PASSWORD=${pass}`);

  // Connect with the ASTIS-decrypted credentials and read something basic.
  const pool = new pg.Pool({
    host: env("DB_HOST", "db.example.com"),
    port: Number(env("DB_PORT", "5432")),
    database: env("DB_NAME", "postgres"),
    user: user.toString(),
    password: pass.toString(),
    ssl: env("DB_SSLMODE", "prefer") === "disable" ? false : { rejectUnauthorized: false },
    connectionTimeoutMillis: 5000,
  });
  try {
    // The database user is one of the opened secrets, so it is not logged.
    const r = await pool.query("select version() as v, current_database() as d");
    console.log(`[astis] PostgreSQL login ok with the ASTIS-decrypted credentials — db=${r.rows[0].d} (${r.rows[0].v})`);
  } catch (e) {
    // The code only (SQLSTATE such as 28P01, or ECONNREFUSED): the server's message can name
    // the database user, which is one of the opened secrets.
    console.error(`[astis] PostgreSQL connection failed: ${e.code || e.name}`);
    process.exitCode = 1;
  }

  console.log("[astis] done — keeping the demo process alive");
  setInterval(() => {}, 1 << 30);
}

main().catch((e) => { console.error(`[astis] FAILED: ${e.message}`); process.exit(1); });
