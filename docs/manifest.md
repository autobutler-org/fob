# fob.yaml

`fob.yaml` declares the secrets a repo needs and how the application receives them. It has no values in it, so commit it.
It does show the names of the secrets.

The `environments` and `secrets` blocks are the project's **shape**: the same secrets, fields and types everywhere, with
values of their own in each environment. `fob shape apply` uploads the shape, and the server refuses writes that do not
follow it.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/autobutler-org/fob/main/schema/fob.schema.json
version: 1
project: quark
server: https://fob.example.com
default_env: dev

environments:
  dev: {}
  prod: {protected: true}         # cannot be the default

secrets:
  db:
    about: Primary Postgres
    owner: platform
    rotate: 30d                   # or hours, such as 12h
    fields: {url: url, username: string, password: string}
  sentry:
    fields: {dsn: url}
    not_applicable: {dev: errors are not reported from laptops}
  session-key:                    # without fields: one string, named value
    generate: random              # a fresh value in each preview environment
  mailer:
    renamed_from: mail            # goes on reading as mail too
    same_value_ok: one sandbox account for everyone   # no warning when prod has a value of dev
  play-store:
    expiry: required              # a value needs an expiry date
    required: false               # the application copes without it
    fields: {key: pem}

env:
  DATABASE_URL: db#url
  SENTRY_DSN: sentry#dsn
  SESSION_KEY: session-key
  MAILER_TOKEN: mailer
  PAYMENTS_KEY: shared/payments#key   # another project's secret
  LOG_LEVEL: {value: info}            # a literal, not a secret
  PUBLIC_URL:
    value: {dev: http://localhost:3000, prod: https://example.com}

dotenv: .env

files:
  .fob/play-store.pem: {secret: play-store#key, mode: "0600", env: PLAY_STORE_KEY_FILE}
  .fob/app.toml: {template: config/app.toml.tmpl}

render:
  kubernetes: deploy/{env}/external-secret.yaml
  systemd: deploy/{env}/fob.conf
```

[`schema/fob.schema.json`](../schema/fob.schema.json) gives editors completion and checks most of this as you type. The
first line of the example turns it on in editors that use the YAML language server.

`fob run` and `fob export` use `env` and `files`, `fob sync` uses `dotenv` as well, and
[`fob render`](#deployment-files) uses `render`. `rotate` makes a value show as `stale` when it is older than that. The
server config says who replaces it then, see [rotation.md](rotation.md). Before that date, and before a value expires, the
servers can [send a message](observability.md#messages-about-secrets) that names the `owner`.

## Starting from a .env file

```sh
fob init                        # declares the names in .env.example, if there is one
fob init --from .env            # declares the names in .env, and stores the values on the server
```

`fob init --from .env` writes `fob.yaml`, asks you to approve it, registers the shape and stores each value in `dev`. No
value gets into `fob.yaml`. After that, `fob run` sets the same variables, and you can delete `.env`.

- **Every variable becomes a secret**, because Fob cannot tell which ones are. For one that is not, write a literal:
  `LOG_LEVEL: {value: info}`.
- A name that only `.env.example` has gets `required: false`, since the application did without it.
- **If git has `.env`, now or in its history, Fob warns.** Everyone who has the repo can read those values, so replace
  them at the services they are for. Importing them does not make them safe again.
- Tools read some lines differently, such as `KEY=a$b` or `KEY=a#b`. Fob refuses those by name. Single quotes make most of
  them clear.
- Variables that `fob.yaml` may not set, such as `NODE_OPTIONS`, are left out with a warning.
- A value that the server has already is never replaced, and a project that has other secrets is refused. If the command
  stops partway, run it again.

## Rules

Every mistake is reported with its file and line.

- Unknown keys, duplicate keys, lists and aliases are errors. So is any plain word that some YAML readers take for
  something else, such as `NO`, `on`, `3000` or a date. Write it in quotes.
- Field types are `string`, `url` (`scheme://...`), `pem`, `json` and `base64`.
- A reference is `SECRET#FIELD`, or `PROJECT/SECRET#FIELD`. `#FIELD` can be left out for the field `value`. A reference
  never names an environment, so no environment can be wired differently from another.
- A reference to a secret or field that is not declared is an error. A secret that nothing uses is a warning.
- A literal is one text for all environments, or one for each of them, with none left out.
- No environment is named `previews` or `preview-...`: those are [temporary](#preview-environments).
- `not_applicable` is the only way for an environment to differ. It needs a reason, and writing a value there is refused.
- Files and paths stay inside the directory of `fob.yaml`. Only the owner can get access through `mode`. `format: json`
  writes a whole secret, and `decode: base64` the bytes of a `base64` field.
- Variables that change which code a program loads, or where `fob` keeps its login, are refused in `env` and `files`:
  `PATH`, `HOME`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHONPATH`, and everything that starts with `LD_`, `DYLD_`, `GIT_`,
  `NPM_CONFIG_` or `FOB_`, among others.

## Running a command

```sh
fob run -- npm start            # the default environment
fob run --env staging -- npm start
```

`fob run` reads the secrets that `env` and `files` use, starts the command with them, passes signals on to it, and
returns its exit code (128 and the signal's number if a signal ended it). If anything required is missing, nothing is
started, and everything that is missing is listed with the `fob set` commands for it.

- **Environment.** `--env`, then `FOB_ENV`, then `default_env`. A protected environment needs `--env`, and on a terminal
  a person has to confirm it. The registered shape of every project the file reads from counts too, so leaving out
  `protected` changes nothing.
- **What goes first.** A variable that is already set goes before a literal: `LOG_LEVEL=debug fob run -- npm start`. It
  does not go before a secret, and Fob warns if the two differ.
- **No value.** The variable of a secret that is `not_applicable`, or unset with `required: false`, is left out, even if
  the shell has it. Its file is not written.
- **Files.** They go into a private temporary directory, which is removed when the command ends. Give each an `env`
  variable: that is how the command finds it. If `fob` itself is killed with SIGKILL, the directory stays.
- **Templates** have `{{ .NAME }}` for the names in `env`, and nothing else. A variable that is left out becomes nothing.
- **GitHub Actions.** Every value is masked in the job's log before the command starts.

`eval "$(fob export)"` sets the variables in the shell you are in, or in an `.envrc` for direnv. It writes no files. A
literal that an earlier export set counts as already set, so start a new shell to change environments. A few names, such
as `USERNAME`, `UID` and `SECONDS`, mean something to a shell itself. `fob export` refuses those, and `fob run` does not.

## Writing files

Some tools need a real file. `fob sync` writes the variables to the file that `dotenv` names, and each entry of `files` to
its path. `fob run` needs neither.

```sh
fob sync --dry-run              # what it would do
fob sync
fob sync --clean                # deletes every file it wrote here, without a login
```

- **Where.** Only below the directory of `fob.yaml`, never through a symbolic link, and never in `.git` or `.github`. In a
  git repo, git has to ignore the file and must not track it. If one file is refused, none is written.
- **How.** Only you can read them: the mode is `0600`, unless `mode` says less. Each file is replaced in one step, so an
  interruption leaves the old one or the new one. What it leaves in `.fob-sync`, git ignores and the next sync removes.
- **Files that are not Fob's.** Fob keeps a record of what it wrote, beside your login. It does not replace a file that it
  did not write, or that was changed since, without `--adopt`.
- **Entries that are gone.** Their files are deleted on the next sync. One that was changed is reported and stays. The
  same goes for the file of a secret that has no value in this environment.
- **Protected environments** are refused. Use `fob run --env prod`.
- **Your shell** changes nothing here. A literal is written as `fob.yaml` has it.
- **The dotenv file** also has the `env` variables of `files`, with full paths. bash, Node, python-dotenv and Docker Compose
  read it alike. A few values have no form that all of them do, such as one with both `'` and `$`. Fob refuses those by
  name: use an entry of `files`, or `fob run`.

## Approving a file

A `fob.yaml` from a cloned repo could ask for any secret you can read. Before your login is used with one, Fob shows the
server, project, default environment, secrets, variables and files in it and asks. If any of that changes, it shows the
difference and asks again. Comments, descriptions and the text of templates do not count. `fob trust` asks ahead of time.
Without a terminal, a file that is not approved is an error. A file that uses no secret needs approval too, because it
sets variables for what you run.

An approval is for one directory and one server, and is kept beside the login. `FOB_TOKEN` counts as a person's login. A
job or a pod that logs in with `fob login --role` needs no approval, because its role limits it.

`server` only selects a server that you have logged in to. The login never goes to another one.

## Changing the shape

`fob shape apply` uses the nearest `fob.yaml` up to the top of the git repo.

| | `shape: add`, for everyone | `shape: full`, for CI on main |
| --- | --- | --- |
| New secret | Added as `proposed` | Added as `active` |
| Declared differently than registered | Refused | Replaced, if every current value fits |
| Renamed with `renamed_from` | The new name reads the old value, and only the old one can be written | The new name gets the values, and the old one reads the same |
| Not in `fob.yaml` | Stays as it is | An `active` secret is `retired`; a `proposed` one belongs to another branch and stays |
| Retired | Stays retired | Active again |

A new secret is unset in every environment. A retired one can be read and not written.

**Add a secret before the code that needs it, and remove it after the code that used it.** To remove a field, first write
values without it, using `fob set --json`. To change a type that current values do not have, declare a new secret.

**To rename a secret,** declare it by its new name only, with `renamed_from: old-name`. When main applies that, every
environment's current value moves in one transaction. From then on both names read the same value, also after a new
version, and writes to the old one are refused. So old and new instances can run side by side. A rename is refused where
both names have a value. Take `renamed_from` out again once the old name is pruned. Going back works the same way: the
old name gets the values that the new one has by then.

A rename decides which value a name reads, so **a role with `shape: full` can give a name's readers the value of another
secret**. A rename proposed with `shape: add` cannot: until main applies it, reading the new name takes access to the old
one as well.

**To delete retired secrets and old names,** run `fob shape prune`, with `shape: full`. It deletes those that nobody has
read for 7 days, erases their values, and names the last reader of each one it keeps. Reads are recorded to the minute.
Then revoke the credential at the service it was for.

To take back a proposal that is wrong, main has to declare the name once: that replaces it, and the next apply without it
retires it.

## Status

`fob status` prints every secret by environment, as far as your role may see. It needs only `check`, and nothing it gets
from the server holds a value or tells anything about one.

| | |
| --- | --- |
| `set` | Every declared field has a value |
| `unset` | There is no value. `(optional)` when `required` is `false` |
| `incomplete` | Some declared fields have no value |
| `expires in 9d`, `expired 2d ago` | `expires_at` is less than 30 days away, or past. In JSON: `expiring` |
| `stale` | The current value is older than `rotate` |
| `n/a` | `not_applicable`, with the reason below the table |

## Checking before a deployment

```sh
fob check --env prod            # exits 1 if a deployment to prod would lack something
fob check --all-envs            # a table for a pull request
fob check --all --env prod      # every fob.yaml that git tracks in this repo
```

`fob check --env` asks about the secrets that this `fob.yaml` declares or uses, and about no others. So a secret that
another branch registered does not fail it. It needs only `check`, and the answer holds no value. Each problem is listed
with the variables that need it, its owner and the commands that fix it:

- It is unset or incomplete, or the registered shape does not have it.
- It has expired, or will within 3 days. `--within 12h` or `--within 14d` changes that.
- A workload may not read it. The roles that count are those in the [server config](server.md#roles) that are for an
  issuer's tokens and read anything of this project in that environment. **Every one of them has to be allowed every
  required secret**, also those of other projects. If there is no such role, it prints a note.

A problem with a secret that has `required: false` is a warning, and so is an overdue rotation. A line in
`.github/workflows` that reads `secrets.NAME` for a variable of `env` is one too: that is a second copy, which goes out
of date.

`--all-envs` exits 1 for mistakes in `fob.yaml`, or if it cannot ask the server, and not for what is unset. `--json`
prints the same as JSON.

```yaml
# In a pull request, as quark/pull-request
- run: fob check --all-envs && fob render --check
# On main, before the deployment, as quark/main
- run: fob shape apply && fob check --env prod
```

## Deployment files

`fob render` writes a file for each environment to the paths under `render`. Commit them. They name secrets and hold no
value, and it needs no server and no login. `fob render --check` exits 1 if a file is not what `fob.yaml` stands for: any
change of `fob.yaml` or of a template needs a new render. It never replaces a file that it did not write.

### Kubernetes

`kubernetes` is a file for the [External Secrets](https://external-secrets.io) operator, version 3, which reads Fob
through its Vault provider. [server.md](server.md#external-secrets) has the `SecretStore` named `fob` that it needs. It
makes up to two Secrets, named after the project:

- `quark-env` has the variables, literals included.
- `quark-files` has the files, each under the last part of its path. Mount it at `/run/fob-files`: a file's `env`
  variable points there. `mode` does not apply, so set `defaultMode` on the volume.

```yaml
volumes: [{name: fob-files, secret: {secretName: quark-files, defaultMode: 0400}}]
containers:
  - name: quark
    volumeMounts: [{name: fob-files, mountPath: /run/fob-files, readOnly: true}]
    env:
      - {name: DATABASE_URL, valueFrom: {secretKeyRef: {name: quark-env, key: DATABASE_URL}}}
      - {name: SENTRY_DSN, valueFrom: {secretKeyRef: {name: quark-env, key: SENTRY_DSN, optional: true}}}
```

**Name each required variable with `secretKeyRef`.** Then a pod that needs a secret which is not there does not start,
and the old pod keeps running. With `envFrom` it starts without the variable, because a Secret from before the change
still exists.

The operator reads again every 5 minutes. If something required is missing, it changes nothing and says so in the
status of the `ExternalSecret`. A pod sees new files a little later, and new variables only after a restart.

- An optional secret without a value has no key in the Secret. The variable that points to its file is set all the same.
- `shared/payments#key` is always taken to be required, because this `fob.yaml` does not say.

### systemd

`systemd` is a drop-in that starts a service through `fob run`. Install it as
`/etc/systemd/system/quark.service.d/fob.conf`. The unit says what to run and where `fob.yaml` is, and logs the
[host](server.md#linux-hosts) in:

```ini
[Service]
WorkingDirectory=/srv/quark
Environment="FOB_EXEC=/usr/local/bin/quark serve"
RuntimeDirectory=quark
Environment=XDG_CONFIG_HOME=/run/quark
ExecStartPre=fob login --role quark-web1 --issuer web1 --host-key-file /etc/fob/host.key
```

`FOB_EXEC` is split at spaces and is not read by a shell. `fob` has to be in `/usr/local/bin` or another directory that
systemd searches, and the service's user has to own the host key. A service with `Type=notify` also needs
`NotifyAccess=all`, because `fob` is its main process. A changed value needs a restart of the service. If anything
required is missing, the new process does not start.

## Deploy order

**To add a secret:**

1. Declare it in `fob.yaml`, run `fob shape apply` and `fob render`, and commit both. The branch only proposes it, which
   changes nothing for what runs now.
2. Set it in each environment. `fob check --env prod` says what is left.
3. Merge. CI on main runs `fob shape apply`, then `fob check --env prod`, and stops there if anything is missing.
4. Apply the rendered file, and then the code that needs it. The other order works too, but the new pods wait until the
   operator has read again.

**To remove one:**

1. Deploy code that no longer uses it, with it still declared and nothing under `env` or `files` that names it. Fob warns
   that nothing uses it.
2. When no old pod or process is left, and nobody would roll back that far, take it out of `secrets`. `fob shape apply`
   on main retires it: it can still be read.
3. After 7 days without a read, `fob shape prune` deletes it. Then revoke the credential at the service it was for.

## Preview environments

```sh
fob env create preview-482 --from dev --ttl 7d
fob env ls
fob env rm preview-482
```

This makes an environment with every secret of the shape, for as long as `--ttl` says, up to 30 days. Then it is deleted
with its values, within about a minute. A permanent environment is a line in `fob.yaml`.

- A secret with `generate: random` gets a fresh value. With `expiry: required` as well, that expires with the environment.
- The others are unset. `--copy` copies the values of `--from`. That takes `read` there, and a protected environment is
  refused.
- `not_applicable` is as in `--from`.
- Its name starts with `preview-`, and all of them form the group `previews` in the [server config](server.md#roles). No
  rule that names environments covers one, so a role for `dev` has no access to it. Making and deleting one takes `write`
  on `previews`.
- `fob run` and `fob export` take only the environments of `fob.yaml` so far. Read a preview's values with `fob get`.

## The same value in two environments

Sharing a value between production and development defeats their separation. When a value is written to a protected
environment, the server compares it, field by field, with the unprotected ones, and warns whoever wrote it. It also looks
once a day and logs how many protected values are shared. It names them to the
[webhook for alerts](observability.md#messages-about-secrets), if there is one, without the other environment. `fob status`
says everything, to those who may write the protected environment. With another protected environment it compares only for someone who may write both.

**A write to any other environment is never compared, and its answer never differs.** Otherwise someone who may write
`dev` could guess at the values of `prod`. Whoever reads the server's log or those messages can still try one guess a day, which matters
only for weak values. The comparison is made in memory, and no hash of a value is stored.

If they are meant to be the same, give the reason as `same_value_ok`.
