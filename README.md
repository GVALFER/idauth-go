# @gauts/idauth-go

Native Go authentication with password hashing, database sessions, net/http middleware and optional social sign-in. Shares the default session format with [@gauts/idauth-js](https://gauts.dev/idauth-js).

## Use from a checkout

Requires Go 1.26 or newer. The module path is `github.com/GVALFER/idauth-go`. Until a public release is available, import it from a local checkout. In the consuming module, run:

```sh
go mod edit -replace=github.com/GVALFER/idauth-go=/absolute/path/to/idauth-go
go get github.com/GVALFER/idauth-go
```

Import the module as `idauth`. The library needs no Node.js runtime. The application owns the database connection, migrations, password lookup and authorization.

## Database adapters

- [MySQL and MariaDB](mysql/schema.sql) use `mysql.New(db)` with UTC and `parseTime=true`.
- [SQLite](sqlite/schema.sql) uses `sqlite.New(db)` with UTC Unix timestamps in seconds. Enable foreign keys on every connection. Only social sign-in needs the `social_accounts` table.

Both adapters accept a `*sql.DB` and support the same optional `Allow` check. For example, with `github.com/GVALFER/idauth-go/sqlite` and the `modernc.org/sqlite` driver imported for its side effects, open the database as follows.

```go
db, err := sql.Open("sqlite", "auth.db?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
if err != nil {
    return err
}
defer db.Close()
store, err := sqlite.New(db)
if err != nil {
    return err
}
auth, err := idauth.New(idauth.Config{DB: store})
```

## Examples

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

The SQLite tests create temporary databases automatically. The optional MySQL integration test uses a disposable database initialized with `mysql/schema.sql`. Set `IDAUTH_TEST_DSN` to a TCP DSN with `parseTime=true&loc=UTC`. Tests create their own accounts and remove them on completion.

For the optional [interoperability tests](https://github.com/GVALFER/idauth-js/tree/main/specs), check out `idauth-js` next to `idauth-go`. With Node.js 22+ installed, run `npm ci` and `npm run build` in `idauth-js`, then `go test -tags=interop -count=1 ./...` in `idauth-go`.
