FROM golang:1.27.4-alpine3.24 AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates git
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY api ./api
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rivergate-api ./cmd/api \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rivergate-worker ./cmd/worker \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rivergate-migrate ./cmd/migrate \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rivergate-platform-restore ./cmd/platform-restore

FROM alpine:3.24
RUN apk add --no-cache ca-certificates wget postgresql18-client \
 && addgroup -S -g 10001 rivergate \
 && adduser -S -D -H -u 10001 -G rivergate rivergate
WORKDIR /app
COPY --from=build --chown=10001:10001 /out/ /app/
USER 10001:10001
EXPOSE 8080 8081 9464 9465
CMD ["/app/rivergate-api"]
