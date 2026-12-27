# The image has the fob binary, certificate authorities, and nothing else: no
# shell, no package manager. `make build/image` builds the binary first.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY build/fob-linux-${TARGETARCH} /usr/local/bin/fob
USER 65532:65532
ENTRYPOINT ["fob"]
CMD ["serve"]
