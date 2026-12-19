# The demo sandbox: pqc-netgate and a TLS peer that offers a hybrid
# post-quantum key exchange, in one image.
FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY demo/tlsdemo ./demo/tlsdemo

RUN CGO_ENABLED=0 go build -tags mcp -trimpath -ldflags "-s -w" -o /out/pqc-netgate ./cmd/pqc-netgate
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/tlsdemo ./demo/tlsdemo

COPY demo/quicdemo ./demo/quicdemo
RUN cd demo/quicdemo && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/quicdemo .

COPY demo/protodemo ./demo/protodemo
RUN cd demo/protodemo && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/protodemo .

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 ca-certificates curl openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/pqc-netgate /usr/local/bin/pqc-netgate
COPY --from=build /out/tlsdemo /usr/local/bin/tlsdemo
COPY --from=build /out/quicdemo /usr/local/bin/quicdemo
COPY --from=build /out/protodemo /usr/local/bin/protodemo
COPY rules /usr/share/pqc-netgate/rules
COPY .rules.lock /usr/share/pqc-netgate/.rules.lock
COPY .mcp-schema-lock .mcp-safety-annotations-lock /usr/share/pqc-netgate/

RUN mkdir -p /var/lib/pqc-netgate /run/pqc-netgate

ENTRYPOINT ["/usr/local/bin/pqc-netgate"]
CMD ["daemon", "run", "--config", "/etc/pqc-netgate/policy.toml", "--state-dir", "/var/lib/pqc-netgate", "--control-socket", "/run/pqc-netgate/control.sock"]
