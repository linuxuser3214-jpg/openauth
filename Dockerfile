FROM golang:1.25-alpine AS builder
WORKDIR /app
RUN apk add --no-cache gcc musl-dev
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -ldflags="-s -w" -o openauth ./cmd/server/main.go

FROM alpine:latest
WORKDIR /app
RUN apk add --no-cache ca-certificates sqlite
COPY --from=builder /app/openauth /app/openauth
COPY --from=builder /app/static /app/static
EXPOSE 5070
ENV PORT=5070 DB_PATH=/app/data/openauth.db
VOLUME ["/app/data"]
CMD ["/app/openauth"]
