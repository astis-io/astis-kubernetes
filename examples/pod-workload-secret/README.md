# Decrypt a secret inside a Kubernetes pod (ASTIS Workload Secrets, pod-side unseal)

ASTIS is a cryptographic trust layer: it protects your business data and proves it is
authentic — without storing it or reading it. This is a complete, runnable example of
[ASTIS Workload Secrets](https://astis.io/workload-secrets): an app that boots inside a
Kubernetes pod and recovers its database password **in pod memory only**. Ciphertext is all that lives
in the cluster; the plaintext is reconstructed inside the running container and
never crosses the ASTIS edge.

The Python, Go, and Node.js examples are **self-contained** — each ships its own copy of
the pod client and depends on nothing outside this repository. The Java / Spring Boot
example instead consumes **`astis-spring-boot-starter`** (from the astis-sdk
repo) as a Maven dependency — the productized integration: add a dependency, map a few
properties, ship no ASTIS code. All implementations conform to the ASTIS `ASTIS:v2` wire
contract and are verified by a cross-language known-answer test against the Python
reference, so any language opens what any other (and CVS) sealed.

These pod clients read `ASTIS:v2` envelopes and send the projected service-account token.
For `ASTIS:v3` envelopes, or for an organization on ASTIS HYOK CVS, which checks the pod's
own TokenRequest token, use the Go SDK or `astis-exec` 0.4.0 from
[astis-io/astis-sdk](https://github.com/astis-io/astis-sdk) and give the pod RBAC to
request a token for its own service account.

> For the reusable, importable client (to integrate ASTIS into your own code), see
> the **astis-sdk** repository. This repo answers "how do I run it in a cluster?";
> astis-sdk answers "how do I program against ASTIS?".

## Languages

| Language | Crypto | What it shows | Directory |
|---|---|---|---|
| Python | inline RFC 9180 (`cryptography`) | A pod boots, decrypts `DB_PASSWORD` in RAM, logs only that it opened it. | [`python/`](./python/) |
| Java / Spring Boot | BouncyCastle HPKE (via `astis-spring-boot-starter`) | Adds the starter dependency; its `EnvironmentPostProcessor` decrypts credentials at startup and injects them as Spring properties, so the **DataSource connection factory** consumes them with no code change. App ships no ASTIS code. Connects to real Postgres. | [`java-springboot/`](./java-springboot/) |
| Go | Cloudflare CIRCL HPKE | Self-contained client; decrypts DB creds, connects to Postgres, `select version()`. | [`go/`](./go/) |
| Node.js | inline RFC 9180 (Node `crypto`) | Self-contained client; decrypts DB creds, connects to Postgres, `select version()`. | [`nodejs/`](./nodejs/) |

How the Go, Node.js and Java examples connect to their database as shipped:

- **Go:** no TLS at all (`DB_SSLMODE=disable` by default).
- **Java:** `sslmode=prefer` in `DB_URL`: TLS if the server offers it, an unencrypted
  connection if not, and the server certificate is not checked.
- **Node.js:** TLS without checking the server certificate (`rejectUnauthorized: false`); a
  server that does not offer TLS is refused. With `DB_SSLMODE=disable`, no TLS.

In none of them is the database server authenticated, so a machine on the network path could
pose as it. The Go (lib/pq), Java (pgjdbc) and Node.js (pg) drivers send the password in clear
text to a server that asks for it that way. For a real database, verify the server:

- **Go:** `DB_SSLMODE=verify-full`, with the server's CA trusted in the image.
- **Java:** `DB_URL=jdbc:postgresql://<host>:5432/<db>?sslmode=verify-full&sslrootcert=<CA file>`.
- **Node.js:** `ssl: { ca: <CA certificate>, rejectUnauthorized: true }` in `main.js`; there
  is no setting for it, so this is a code change.

All four implement the **same `ASTIS:v2` wire contract** and are cross-checked by a
known-answer test: the Python reference seals `kat-fixture.json`, and every language opens
it — so any language decrypts what any other (and CVS) sealed. The Kubernetes wiring in
[`base/`](./base/) is **language-agnostic** — only the container image differs per language.

---

## What it protects — be precise

**Protects against** passive cluster read access, GitOps/Git leaks, and `etcd`
backups: all of these see **ciphertext only**. The data-encryption key is rewrapped
by CVS to the pod's ephemeral key and opened in RAM; the ASTIS edge sees only
HPKE-sealed blobs.

**Does NOT protect** the plaintext after it has been revealed inside an authorized
workload, and does not claim:

- memory access to the application process or the node after the client decrypts the
  secret (`kubectl exec`, node root);
- a combined compromise of the cluster's active service-account signing key and of the
  Kubernetes live-pod view;
- with legacy `ASTIS:v2` envelopes, an attested pod of one service opening another
  service's v2 envelope from the same organization and environment, while the key
  service still accepts that format (`ASTIS:v3` binds the envelope to cluster, namespace
  and service account; `astis-cli` 0.7.0 and later write v3 by default).

Mitigate with distroless images, restricted `exec` and ephemeral-container RBAC, admission
policy and image signing; for node-level threats, confidential-computing nodes.

So the honest one-liner is: **passive infrastructure access yields ciphertext;
active workload compromise is out of scope.** It separates *data trust* from
*passive infrastructure trust* — not from a live attacker already inside the pod.

---

## How it works

```
 pod (your app)                         api.astis.io                 CVS
 ──────────────                         ────────────                 ───
 1. read api-key + SA-JWT + envelope
 2. gen ephemeral Ed25519 + X25519  ──▶ POST /v1/workload/session/init
                                        ├─ verify API-key binding   (Layer 1)
                                        ├─ verify SA-JWT via JWKS    (Layer 2)
                                        ├─ pin 1 credential/pod UID  (Layer 3)
                                        └─ k8s API: live pod+digest  (Layer 4)
 3. send wrapped-DEK + DPoP proof   ──▶ POST /v1/workload/unwrap  ──▶ HPKE-decap DEK,
    (ciphertext NEVER sent)                                          re-seal to pod pubkey
 4. HPKE-open DEK with ephemeral X25519 privkey  (RAM only)  ◀────────┘
 5. AES-256-GCM decrypt ciphertext locally
 6. use secret, drop the reference
```

The API key is the entry credential (Layer 1), but it is one of four enforcement
layers. The request must come from the bound pod (cluster + namespace + service
account) running an **approved image digest**, read directly from your k8s API.

Crypto is RFC 9180 HPKE base mode (DHKEM-X25519-HKDF-SHA256 + ChaCha20-Poly1305)
plus AES-256-GCM with an AAD that binds the workload identity to the ciphertext.

---

## What the pod consumes

| Mount | Source | Purpose |
|---|---|---|
| `/etc/astis/api-key` | Secret `astis-api-key` | bound API key (Layer 1) |
| `/var/run/secrets/astis-audience/token` | projected SA token, `audience=astis.io` | identity proof (Layer 2) |
| `/etc/astis-sealed/envelope` | Secret `astis-sealed-db-password` | sealed envelope (**ciphertext**) |

See [`base/`](./base/) for the exact manifests.

---

## Run it

### 1. Provision (one-time, in the portal)
- Register your cluster (k8s API URL + read-only token) so ASTIS can verify image digests.
- Create a **bound API key**: cluster + namespace + service account + approved image digest(s).
- Scope: `workload:session.init` + `workload:cvs.unwrap`. Environment: `live`.

### 2. Seal the secret (encrypt side, SecOps)
The sealed envelope is produced with your **org public key**, bound to the workload, by
`astis-cli`. All four examples read `ASTIS:v2`, and `astis-cli` writes `ASTIS:v3` by default,
so seal with `--envelope-format v2` (`--yes` because the command runs in a pipeline):
```bash
vault kv get -field=pwd secret/hr-portal | astis-cli encrypt --yes --envelope-format v2 --secret-id db-password > db-password.sealed
```
This example covers the **decrypt** (pod) side.

### 3. Build the image and deploy
```bash
cd python && docker build -t registry.example.com/hr-portal:1.0 . && docker push registry.example.com/hr-portal:1.0
# (or: cd java-springboot && docker build ...)
# approve the resulting @sha256:... digest in the portal (Layer 4)

kubectl apply -f base/00-namespace.yaml
kubectl apply -f base/10-rbac.yaml
# create the two secrets (see base/20-secrets.example.yaml header for commands)
kubectl apply -f base/30-deployment.yaml
kubectl -n hr-portal-demo logs -f deploy/hr-portal
```

Expected tail (neither the plaintext nor anything derived from it is logged):
```
[astis] secret opened                    DB_PASSWORD from /etc/astis-sealed/envelope
[astis] edge saw                         only HPKE-sealed blobs — plaintext never left this pod
```

### 4. Prove the boundary
Redeploy with an **unapproved** image (same namespace, SA, API key, sealed secret —
only the image changes). The session is refused: `POST /v1/workload/session/init`
returns **HTTP 403** (no approved image digest) and the secret is never recovered.

---

## Test (no cluster needed)
```bash
cd python && pip install -r requirements.txt pytest && python -m pytest -q test_astis_workload.py
# Java: cd java-springboot && mvn test   (runs the cross-language KAT)
```
Verifies the RFC 9180 HPKE open path, the empty-AAD wire contract, AES-GCM with the
identity-binding AAD, envelope parsing, and the fail-closed plaintext-print guard.
