# Fob on Kubernetes, with DigitalOcean

This installs Fob with its Helm chart in DigitalOcean Kubernetes, on a managed Postgres. On another cluster, only the
database's addresses and the load balancer's annotations differ. You need `helm`, `kubectl` for the cluster (1.33 or newer),
`psql`, and `fob` on your own machine, checked as in [linux.md](linux.md#install-the-release).

The chart starts two servers on different nodes. They keep nothing: there is no persistent volume.

## Database

Create a managed Postgres, version 17 or newer, in the VPC of the cluster, and add the cluster to its trusted sources. Give
Fob a database server of its own: `fob doctor` says why if it holds something else too.

Download its CA certificate as `ca.crt`. As `doadmin`, make the two roles and the database. The servers' role cannot change
the audit log.

```text
umask 077
openssl rand -hex 24 > owner-password
openssl rand -hex 24 > server-password
psql "host=HOST port=25060 user=doadmin dbname=defaultdb sslmode=verify-full sslrootcert=ca.crt" <<SQL
CREATE ROLE fob LOGIN PASSWORD '$(cat owner-password)';
CREATE ROLE fob_server LOGIN PASSWORD '$(cat server-password)';
GRANT fob TO doadmin;
CREATE DATABASE fob OWNER fob;
SQL
```

Connect to Postgres itself and not to a connection pool of DigitalOcean's: Fob has its own.

Each server opens up to four connections besides its pool. Two servers, a third one during a rollout, and the chart's
`database.pool: 5` need (2 + 1) × (5 + 4) = 27. The smallest plan allows 22: take a larger one, or set `pool: 3`, which needs
21. `fob doctor` checks this.

## Secrets

The chart reads four secrets and creates none. Make them from files, so that no value is in your shell's history:

```text
kubectl create namespace fob
kubectl config set-context --current --namespace fob

openssl rand 32 > root.key
kubectl create secret generic fob-root-key --from-file root.key

tail='@PRIVATE-HOST:25060/fob?sslmode=verify-full&sslrootcert=/run/fob/database/ca.crt'
printf 'postgres://fob:%s%s' "$(cat owner-password)" "$tail" > owner-url
printf 'postgres://fob_server:%s%s' "$(cat server-password)" "$tail" > server-url
kubectl create secret generic fob-owner-database --from-file url=owner-url --from-file ca.crt
kubectl create secret generic fob-database --from-file url=server-url --from-file ca.crt

kubectl create secret tls fob-tls --cert fullchain.pem --key privkey.pem
```

cert-manager can write `fob-tls` instead, with a DNS challenge. Fob reads a renewed certificate without a restart.

**Anyone who may read secrets in this namespace, or run a pod in it, has the root key.** Use the namespace for Fob alone.

Make two [recovery keys](recovery.md#set-up) on your own machine with `fob keys recovery`, and keep them offline. Once
the first backup exists, delete `root.key`, the passwords and the URLs from your machine: a backup has the root key inside.

## Install

Write `values.yaml`, and **keep it in a Git repository**. It has no secrets, and you need it to
[start from nothing](from-nothing.md).

```yaml
service:
  type: LoadBalancer
  annotations:
    service.beta.kubernetes.io/do-loadbalancer-name: fob
    service.beta.kubernetes.io/do-loadbalancer-enable-proxy-protocol: "true"   # the address of each client
networkPolicy:
  metrics:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
config:
  proxy_protocol: [10.0.0.0/8]   # the networks of the VPC and the cluster, where the load balancer connects from
  recovery_recipients: [age1pq1..., age1pq1...]
  backup:
    bucket: {endpoint: https://nyc3.digitaloceanspaces.com, name: example-fob-backup, secret: fob/backup/main}
  issuers:
    cluster: {kubernetes: in-cluster, audience: https://fob.example.com}
  roles:
    administrators: {people: [sam], accounts: true}
    operators:
      people: [sam]
      allow: [{project: "*", shape: full}, {project: "*", env: [dev, staging, prod, main], can: write}]
```

`config` is the server config of [server.md](server.md). The chart adds the addresses and paths itself.

```text
gh attestation verify oci://ghcr.io/autobutler-org/charts/fob:0.1.0 --repo autobutler-org/fob
helm install fob oci://ghcr.io/autobutler-org/charts/fob --version 0.1.0 --values values.yaml --wait
helm test fob --logs
kubectl exec deploy/fob -- fob admin bootstrap sam
```

Before anything else, a job migrates the database and creates the store. If it fails, `kubectl logs job/fob-migrate
--all-containers` says why. A released chart names its image by digest.

Point `fob.example.com` at the load balancer's address. TLS ends inside Fob: do not turn on TLS or HTTP at the load balancer.
Then store the bucket's credentials and make the first backup, as in [recovery.md](recovery.md#set-up).

## Changes

- **Upgrade:** `helm upgrade` with the new `--version`. The job migrates the database first, while the old servers go on.
  New servers start before old ones stop, and an old one finishes its requests, so clients notice nothing.
- **Config:** `helm upgrade` with the changed values restarts the servers one at a time.
- **More servers:** raise `replicas`, and check `(replicas + 1) × (pool + 4)` against the plan. `fob doctor` does it too.
- **Root key:** put both files in `fob-root-key` and list the old one first in `rootKeys`, then follow
  [keys.md](keys.md#change-the-root-key).
- **Check:** `kubectl exec deploy/fob -- fob doctor --config /etc/fob/config.yaml`.

[observability.md](observability.md) has the dashboard, the alerts and the outside probe.
