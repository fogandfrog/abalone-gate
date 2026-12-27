# Release image. The binary is built and checked by .github/workflows/release.yml before this runs;
# the image only adds a non-root, shell-less runtime around it.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/fogandfrog/abalone-gate"
COPY LICENSE /usr/share/doc/abalone/LICENSE
COPY THIRD-PARTY-NOTICES.txt /usr/share/doc/abalone/THIRD-PARTY-NOTICES.txt
COPY --chmod=0555 abalone /usr/local/bin/abalone
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/abalone"]
