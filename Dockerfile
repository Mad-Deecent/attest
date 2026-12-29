FROM golang:1.25-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/attest ./cmd/attest

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/attest /usr/local/bin/attest

USER 65532:65532
EXPOSE 8420

ENTRYPOINT ["/usr/local/bin/attest"]
CMD ["-listen", ":8420", "-data", "/var/lib/attest/attest.json"]
