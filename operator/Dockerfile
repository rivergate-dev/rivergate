FROM golang:1.27.4-alpine3.24 AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
COPY sdk ./sdk
COPY operator/go.mod ./operator/go.mod
WORKDIR /src/operator
RUN go mod download
COPY operator ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rivergate-operator ./cmd/rivergate-operator

FROM alpine:3.24
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rivergate
COPY --from=build /out/rivergate-operator /usr/local/bin/rivergate-operator
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rivergate-operator"]
