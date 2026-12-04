FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /netarmor .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /netarmor /netarmor
EXPOSE 8080
ENTRYPOINT ["/netarmor"]
