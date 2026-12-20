FROM golang:1.23-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.5 \
    && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1

WORKDIR /src

# Copy proto contract and generate Go stubs
COPY proto/peer_v1.proto /src/proto/peer_v1.proto
RUN mkdir -p /src/control-plane/coordinator-go/gen/peer/v1 \
    && protoc \
        --go_out=/src/control-plane/coordinator-go/gen/peer/v1 \
        --go_opt=paths=source_relative \
        --go-grpc_out=/src/control-plane/coordinator-go/gen/peer/v1 \
        --go-grpc_opt=paths=source_relative \
        -I /src/proto \
        /src/proto/peer_v1.proto

# Copy Go module source, resolve deps, test, and build static binary
COPY control-plane/coordinator-go /src/control-plane/coordinator-go
WORKDIR /src/control-plane/coordinator-go
RUN go mod tidy \
    && go test -v ./... \
    && CGO_ENABLED=0 GOOS=linux go build -o /usr/local/bin/coordinator ./cmd/coordinator

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/coordinator /usr/local/bin/coordinator

EXPOSE 9443 18000 8090
ENTRYPOINT ["/usr/local/bin/coordinator"]
