#!/usr/bin/env python3
"""Reference app: opens the DB password an HR portal needs at boot. This demo only opens
it; it does not connect to a database.

This is the part you adapt into your own service. The integration is three lines —
construct the client, open the secret, use it, drop the reference:

    client = WorkloadSecretClient()
    db_password = client.open_secret().decode()
    ...                      # open your DB connection
    del db_password          # keep plaintext lifetime short

The client declares NO identity: the gateway derives cluster from
the API-key binding and namespace/serviceaccount/pod from the verified SA JWT.

The secret only ever exists in this pod's RAM; the ASTIS edge sees HPKE-sealed
blobs. This app never prints the plaintext — `kubectl logs` are read by
DevOps and shipped to Loki/ELK/CloudWatch/Datadog and backups, so printing the
secret there would break the "plaintext only in pod RAM" guarantee. It logs only
that the secret was opened, and from which file — nothing derived from it (no hash,
no length).
"""

import os
import sys

from astis_workload import WorkloadConfig, WorkloadSecretClient, WorkloadSecretError

# The bound API key + projected SA token are read from the standard k8s mounts; the
# client declares no identity — the binding lives on the API key.
API_URL = os.environ.get("ASTIS_API_URL", "https://api.astis.io")


def log(step: str, detail: str = "") -> None:
    print(f"[astis] {step:<32} {detail}", flush=True)


def main() -> int:
    log("ASTIS Workload Secrets", "pod start")
    log("api", API_URL)

    client = WorkloadSecretClient(WorkloadConfig(api_url=API_URL))

    try:
        secret = client.open_secret().decode()
    except WorkloadSecretError as exc:
        log("FAILED", str(exc))
        # A denied layer (e.g. unapproved image digest) lands here as an HTTP 403.
        return 1

    # Default: say that the secret was opened, WITHOUT logging anything derived from it.
    log("secret opened", f"DB_PASSWORD from {client.config.envelope_path}")
    log("edge saw", "only HPKE-sealed blobs — plaintext never left this pod")

    # In a real app you would now open your database connection and discard the
    # plaintext. We keep the pod alive so the demo stays observable.
    del secret
    log("done", "sleeping to keep the demo pod alive…")
    try:
        import time

        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
