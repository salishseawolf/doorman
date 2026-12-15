# Packages the static binaries built by `mise run build` (cargo-zigbuild cross-compiles every
# arch on one host, so no qemu is needed). Distroless: CA certificates, no shell, non-root.
# The 1Password CLI (static Go binary) comes from 1Password's official image for the same
# platform; keep its version in step with "aqua:1password/cli" in mise.toml.
FROM docker.io/1password/op:2.43.0 AS op

FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
COPY --from=op /usr/local/bin/op /usr/local/bin/op
COPY dist/linux-${TARGETARCH}/doorman /usr/local/bin/doorman
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/doorman"]
CMD ["serve"]
