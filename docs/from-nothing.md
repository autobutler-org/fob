# Start from nothing

This brings Fob back when its machine, its database and its root key are gone. You need only:

- GitHub: the [release](https://github.com/autobutler-org/fob/releases), and your repository with `config.yaml`
- an empty Postgres
- a Fob backup
- one recovery key

Nothing here asks another service of yours for a secret, so it also works when that service keeps its own secrets in
Fob. A test runs the commands on this page on a new virtual machine.

**Stop every server on the old store first**, if any still runs.

## On a Linux machine

Use a new machine, as root, in one shell. Do these parts of [linux.md](linux.md), and no others:

1. [Settings](linux.md#settings)
2. [Install the release](linux.md#install-the-release), of the version that made the backup or a later one
3. [Set up Postgres](linux.md#set-up-postgres)
4. [Store the credentials](linux.md#store-the-credentials), with a certificate that you have issued again

### Restore

Put the config from your repository at `/etc/fob/config.yaml`, the backup at `/dev/shm/backup.age`, and the line of the
recovery key that starts with `AGE-SECRET-KEY-PQ-1` at `/dev/shm/recovery.txt`. `/dev/shm` is memory, so neither key is
written to the disk.

```sh
chmod 644 /etc/fob/config.yaml   # the service's user has to read it, and it has no secrets
umask 077
FOB_DATABASE_URL="postgres://fob:$owner_password@127.0.0.1/fob?sslmode=disable" \
  fob restore --identity /dev/shm/recovery.txt --root-key-file /dev/shm/root.key /dev/shm/backup.age
seal root.key < /dev/shm/root.key
shred --remove /dev/shm/root.key /dev/shm/recovery.txt
```

### Start again

```sh
systemctl start fob-migrate.service
systemctl enable --now fob.service
for _ in $(seq 30); do ss --listening --tcp --numeric | grep --quiet ':8443 ' && break; sleep 1; done
fob doctor --config /etc/fob/config.yaml
fob audit --verify --config /etc/fob/config.yaml
```

Point the DNS name at the new machine. People log in with the passwords they had. Continue with step 7 of
[recovery.md](recovery.md#restore), which also says what is different after a restore.

## On Kubernetes

1. Download `fob` for your own machine and check it, as in [linux.md](linux.md#install-the-release).
2. Make an empty Postgres with the two roles, as in [digitalocean.md](digitalocean.md#database).
3. On your machine, with the owner's URL in `FOB_DATABASE_URL`:

   ```text
   umask 077
   fob restore --identity recovery.txt --root-key-file root.key backup.age
   ```

4. Go on with [Secrets](digitalocean.md#secrets) and [Install](digitalocean.md#install), with this `root.key` in place of
   a new one and the values file from your repository. Its migration finds the store and changes nothing.
5. Delete `root.key` and the recovery key from your machine.
