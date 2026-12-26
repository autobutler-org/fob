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
    generate: random
  play-store:
    expiry: required              # a value needs an expiry date
    required: false               # the application copes without it
    fields: {key: pem}

env:
  DATABASE_URL: db#url
  SENTRY_DSN: sentry#dsn
  SESSION_KEY: session-key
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

So far `fob` acts only on the shape. It checks `rotate`, `generate`, `env`, `dotenv`, `files` and `render`, and nothing
uses them yet.

## Rules

Every mistake is reported with its file and line.

- Unknown keys, duplicate keys, lists and aliases are errors. So is any plain word that some YAML readers take for
  something else, such as `NO`, `on`, `3000` or a date. Write it in quotes.
- Field types are `string`, `url` (`scheme://...`), `pem`, `json` and `base64`.
- A reference is `SECRET#FIELD`, or `PROJECT/SECRET#FIELD`. `#FIELD` can be left out for the field `value`. A reference
  never names an environment, so no environment can be wired differently from another.
- A reference to a secret or field that is not declared is an error. A secret that nothing uses is a warning.
- A literal is one text for all environments, or one for each of them, with none left out.
- `not_applicable` is the only way for an environment to differ. It needs a reason, and writing a value there is refused.
- Files and paths stay inside the directory of `fob.yaml`. Only the owner can get access through `mode`. `format: json`
  writes a whole secret, and `decode: base64` the bytes of a `base64` field.

## Changing the shape

`fob shape apply` uses the nearest `fob.yaml` up to the top of the git repo.

| | `shape: add`, for everyone | `shape: full`, for CI on main |
| --- | --- | --- |
| New secret | Added as `proposed` | Added as `active` |
| Declared differently than registered | Refused | Replaced, if every current value fits |
| Not in `fob.yaml` | Stays as it is | An `active` secret is `retired`; a `proposed` one belongs to another branch and stays |
| Retired | Stays retired | Active again |

A new secret is unset in every environment. A retired one can be read and not written.

**Add a secret before the code that needs it, and remove it after the code that used it.** To remove a field, first write
values without it, using `fob set --json`. To change a type that current values do not have, declare a new secret.

To take back a proposal that is wrong, main has to declare the name once: that replaces it, and the next apply without it
retires it.
