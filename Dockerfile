# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder

WORKDIR /src

RUN version="$(GOTOOLCHAIN=local go env GOVERSION)" && \
    echo "$version" | grep -Eq '^go[0-9]+[.][0-9]+[.][0-9]+$' && \
    dpkg --compare-versions "${version#go}" ge 1.27.5

COPY go.mod go.sum ./
RUN go mod download

RUN mkdir -p -m 0700 /quickstart/data

COPY notes.go CHANGELOG.md ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/ ./web/

COPY scripts/notices.sh ./scripts/
# Declare TARGETOS/TARGETARCH/TARGETVARIANT without defaults: BuildKit fills
# them from the requested target platform for every --platform entry, so each
# image in a multi-platform build gets a correctly cross-compiled binary. A
# default value here (e.g. ARG TARGETARCH=amd64) silently overrides the
# per-platform value and ships amd64 binaries under every architecture label.
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=0.1.1-dev

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X github.com/mackiefamilyco/upyard/internal/version.Version=${VERSION}" -o /out/upyard ./cmd/upyard

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} bash scripts/notices.sh > /out/THIRD_PARTY_NOTICES.txt

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG VERSION=0.1.1-dev

LABEL org.opencontainers.image.title="Upyard, by SteadyHarden" \
      org.opencontainers.image.description="Read-only central dashboard for Uptime Kuma" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.url="https://steadyharden.com/upyard/" \
      org.opencontainers.image.vendor="Mackie Family Co. LLC" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/upyard /usr/local/bin/upyard
COPY LICENSE /usr/share/doc/upyard/
COPY --from=builder /out/THIRD_PARTY_NOTICES.txt /usr/share/doc/upyard/

COPY --from=builder --chown=65532:65532 /quickstart /quickstart

USER nonroot:nonroot

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/upyard"]
CMD ["serve"]
