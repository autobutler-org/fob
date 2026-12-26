package manifest_test

const example = `version: 1
project: quark
server: https://fob.example.com
default_env: dev

environments:
  dev: {}
  staging: {}
  prod: {protected: true}

secrets:
  db:
    about: Primary Postgres
    owner: platform
    rotate: 30d
    fields: {url: url, username: string, password: string}
  sentry:
    fields: {dsn: url}
    not_applicable: {dev: errors are not reported from laptops}
  session-key:
    generate: random
  tls:
    fields: {key: pem, cert: pem, keystore: base64}
  play-store:
    owner: mobile
    expiry: required
    required: false
    fields: {client_email: string, private_key: pem}

env:
  DATABASE_URL: db#url
  SENTRY_DSN: sentry#dsn
  SESSION_KEY: session-key
  PAYMENTS_KEY: shared/payments#key
  LOG_LEVEL: {value: info}
  PUBLIC_URL:
    value:
      dev: http://localhost:3000
      staging: https://staging.example.com
      prod: https://example.com

dotenv: .env

files:
  .fob/tls.key:
    secret: tls#key
    mode: "0600"
    env: TLS_KEY_FILE
  .fob/keystore:
    secret: tls#keystore
    decode: base64
  .fob/app.toml:
    template: config/app.toml.tmpl
  .fob/service-account.json:
    secret: play-store
    format: json

render:
  kubernetes: deploy/{env}/external-secret.yaml
  systemd: deploy/{env}/fob.conf
`
