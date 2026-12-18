# ASTIS for Kubernetes — ASTIS Workload Secrets examples and Helm chart

ASTIS is a cryptographic trust layer: it protects your business data and proves it is
authentic — without storing it or reading it. This repository holds runnable examples and
a Helm chart for [ASTIS Workload Secrets](https://astis.io/workload-secrets) on a vanilla
Kubernetes cluster: your pod decrypts its secret **in its own RAM**, after four-layer
workload attestation, while everything stored in the cluster (Kubernetes Secrets, etcd,
backups, Git) stays **ciphertext**.

**Start here →** [`examples/pod-workload-secret`](./examples/pod-workload-secret/): base
manifests plus the same app in **Python / Go / Node.js / Java + Spring Boot**. Each one
boots and opens its database password in pod memory only; the Go, Node.js and Java apps
then connect to PostgreSQL with it, and the Python app stops there. `kubectl get secret`
and an etcd backup show only sealed `ASTIS:v2:…` blobs; the repository contains
placeholders, never real credentials.

- ASTIS Workload Secrets: <https://astis.io/workload-secrets>
- 10-minute quickstart, no code changes (`astis-exec` wraps an unmodified app):
  <https://astis.io/workload-secrets/quickstart>
- SDKs & API guide: <https://astis.io/docs/sdks>
- Compared with Vault, External Secrets and SOPS: <https://astis.io/compare/workload-secrets>
- Pricing: <https://astis.io/pricing/workload>
- Importable client libraries and the envelope contracts: [astis-io/astis-sdk](https://github.com/astis-io/astis-sdk)
- Signed binaries (`astis-cli`, `astis-exec`): [astis-io/releases](https://github.com/astis-io/releases)

## What is ASTIS Workload Secrets?

Kubernetes secret protection in which infrastructure access does not mean data access. A
secret is stored as a sealed envelope, and only the application inside an approved, live
pod can decrypt it, in RAM, when it needs it. Stored Secrets, manifests, read-only Secret
API access and etcd backups contain ciphertext only.

## How does a pod get its secret without the cluster admin reading it?

The pod holds a bound API key, a projected service-account token and the sealed envelope.
Its client generates ephemeral keys in RAM and opens one session; ASTIS checks four gates
first:

1. the API key is bound to cluster + namespace + service account;
2. the pod's service-account JWT is verified against your cluster's signing keys;
3. one credential is pinned per live pod UID, and every unwrap is signed by the pod's
   ephemeral key;
4. in strict mode (the default), ASTIS reads your Kubernetes API with a read-only token
   and checks the live pod and an approved image digest for every running container.

The pod then sends only the wrapped data key and the workload binding. The key service
(CVS) re-seals the data key to the pod's ephemeral key, and the pod decrypts the secret
locally. Neither the secret's ciphertext nor its plaintext crosses to ASTIS. An
administrator with read access to Secrets, a leaked etcd backup, or an AI agent with
cluster-read access gets ciphertext.

## What does it not protect?

- Memory access to the application process or the node after the secret is decrypted
  (`kubectl exec`, node root).
- A combined compromise of the cluster's active service-account signing key and of the
  Kubernetes live-pod view.
- With legacy `ASTIS:v2` envelopes: an attested pod of one service opening another
  service's v2 envelope from the same organization and environment, while the key service
  still accepts that format. `ASTIS:v3` binds the envelope to cluster, namespace and
  service account; `astis-cli` 0.7.0 and later write v3 by default.

## Which envelope formats and clients do the examples use?

The examples carry their own copy of the pod client so that each one is self-contained.
These copies read `ASTIS:v2` and send the projected service-account token. `astis-cli`
writes `ASTIS:v3` by default, so seal secrets for the examples with
`astis-cli encrypt --envelope-format v2`. For `ASTIS:v3`
envelopes, or for an organization on ASTIS HYOK CVS, which checks the pod's own
TokenRequest token, use the Go SDK or `astis-exec` 0.4.0 from
[astis-io/astis-sdk](https://github.com/astis-io/astis-sdk); the pod then also needs RBAC
to request a token for its own service account
([details](https://github.com/astis-io/astis-sdk/blob/main/sdks/go/README.md#pod-proof-tokenrequest)).
The Helm chart does not create that Role.

## Examples

| Example | Status | What it shows |
|---|---|---|
| [pod-workload-secret](./examples/pod-workload-secret/) | ✅ ready | An app inside a pod decrypts its secret in pod RAM. Passive cluster, Git and etcd access sees ciphertext only. Self-contained; proven by a live round trip. |

## Charts

| Chart | Status | What it deploys |
|---|---|---|
| [astis-workload-secrets](./charts/astis-workload-secrets/) | ✅ ready | Your workload wired for ASTIS: bound API key + projected SA token + sealed envelopes, both integration paths (SDK in code, or `astis-exec` for unmodified apps). Same wiring as the example, templated. |

Examples are self-contained and runnable. Each conforms to the `ASTIS:v2` wire contract;
correctness is proven against the live `api.astis.io`, not by importing the SDK.

## Where is ASTIS hosted, and where are the keys?

Hosted in the EU by default; other regions by agreement. Key custody has two models:
ASTIS-Managed CVS, where ASTIS holds the organization's Workload key and uses it
transiently to re-seal data keys, and [ASTIS HYOK CVS](https://astis.io/docs/hyok-cvs),
where the CryptoVault Service runs in your infrastructure and the key stays there.

## What's next

More delivery modes are planned — per-environment GitOps overlays,
ESO / CSI integrations. Need one sooner?
[Open an issue](https://github.com/astis-io/astis-kubernetes/issues) — real demand
moves things up the list.

## Conventions

- Never commit plaintext or API keys. Synthetic ciphertext for demos may be committed
  intentionally (it is safe to version).
- Security properties differ per delivery mode — do not conflate pod-side unseal with
  ESO or native Kubernetes Secrets.

## License and contact

Apache-2.0 — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE). Questions:
support@astis.io · security reports: security@astis.io · <https://astis.io/contact>
