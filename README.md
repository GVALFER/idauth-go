# @gauts/idauth-go

Native Go authentication with password hashing, database sessions, net/http middleware and optional social sign-in. Shares the default session format with [@gauts/idauth-js](https://gauts.dev/idauth-js).

## Use from a checkout

Requires Go 1.26 or newer. The module path is `github.com/GVALFER/idauth-go`. Until a public release is available, import it from a local checkout. In the consuming module, run:

```sh
go mod edit -replace=github.com/GVALFER/idauth-go=/absolute/path/to/idauth-go
go get github.com/GVALFER/idauth-go
```

Import the module as `idauth`. The library needs no Node.js runtime. Use [the MySQL schema](mysql/schema.sql) as a reference and configure the application SQL driver for UTC with `parseTime=true`. The application owns migrations, password lookup and authorization.

- [HTTP example](examples/http.go) shows login, protected requests, SSR renewal and logout.
- [Social example](examples/social.go) adds Google login. GitHub and X use the same provider configuration.
- [Configuration and API](https://gauts.dev/idauth-go)
- [Security and deployment](SECURITY.md)

## Development

```sh
go test -race ./...
go vet ./...
go test -bench=. -benchmem -run='^$' .
```

The optional integration test uses a disposable database initialized with `mysql/schema.sql`. Set `IDAUTH_TEST_DSN` to a TCP DSN with `parseTime=true&loc=UTC`. Tests create their own accounts and remove them on completion.

For the optional [interoperability tests](https://github.com/GVALFER/idauth-js/tree/main/specs), check out `idauth-js` next to `idauth-go`. With Node.js 22+ installed, run `npm ci` and `npm run build` in `idauth-js`, then `go test -tags=interop -count=1 ./...` in `idauth-go`.
