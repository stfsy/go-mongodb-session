# go-mongodb-session

## Validation commands

Run the tests and linter after every code change. The module uses Go 1.26 and is a single `session` package at the repository root.

- Build: `go build ./...`
- Full test script: `./test.sh`
- Direct equivalent: `go test -cover -timeout 30s ./...`
- Single test: `go test -count=1 -run '^TestName$' ./...`
  - Use `-run '^TestName/SubtestName$'` to select a subtest.
  - A single focused MongoDB test still needs `MONGODB_URI`, for example:
    `go test -count=1 -run '^TestMongoStore_LifecycleAndIndexes$' ./...`
- Lint: `./lint.sh`
  - The script runs the latest `golangci/golangci-lint` in Docker.
  - The equivalent GitHub Actions command is `golangci-lint run` in a Go environment.

The full test script requires a reachable MongoDB instance and fails early unless `MONGODB_URI` is set. Set it in the shell before running tests; do not commit the value.

PowerShell:

```powershell
$env:MONGODB_URI = "mongodb://127.0.0.1:27017"
go test -cover -timeout 30s ./...
bash ./lint.sh
```

Bash:

```bash
export MONGODB_URI="mongodb://127.0.0.1:27017"
./test.sh
./lint.sh
```

For a one-off test command, set the value inline in Bash with
`MONGODB_URI="mongodb://127.0.0.1:27017" go test -count=1 -run '^TestMongoStore_LifecycleAndIndexes$' ./...`.
MongoDB integration tests create and drop a unique database; when running `go test` directly without
`MONGODB_URI`, those tests skip, while the hermetic service and middleware tests still run.

For Go edits, also follow `.github/instructions/go.instructions.md`: use `gofmt`/`goimports`, preserve parent contexts, and write explicit, wrapped errors.

## Architecture

- `Service` is the public lifecycle boundary. It coordinates cookie issuance through
  `github.com/stfsy/go-jwt-cookie` with persistence through the narrow `Store` interface.
- The JWT cookie contains only an opaque `sid` claim. User, workspace, role, IP, user-agent, and metadata remain server-side. Role IDs and authorization semantics are deliberately opaque to this package.
- The normal request path is `RequireSession` -> JWT validation -> `Store.GetSessionByID` ->
  active/expiry/idle checks -> a cloned `Session` in request context. Downstream handlers use the
  context helpers; they should not depend on cookie claims for identity or authorization data.
- `MongoStore` is the production `Store` implementation. It creates lookup and TTL indexes, uses
  `github.com/stfsy/go-mongodb-queries` to construct MongoDB filters/updates/sorts, and uses the
  official v2 MongoDB driver for execution and decoding.
- Workspace switching is a security boundary: validate the caller session, atomically revoke the old
  active record, create a new session ID for the target workspace, and issue a cookie whose lifetime
  remains aligned with the caller's remaining absolute expiry. Metadata must not carry over implicitly.
- `UpdateSession` and `DeleteExpiredSessions` are MongoDB-specific maintenance operations, not part of
  `Store`; keep additions to the public store contract limited to operations actually required by
  `Service`.

## Repository-specific conventions

- Preserve the sentinel-error contract in `store.go`. Return wrapped errors with `%w` so callers can
  use `errors.Is`; do not replace sentinel matches with string-only errors. Keep the separate
  declaration and `if err != nil` style used by the existing Go instructions.
- Store and context boundaries are mutation-isolation boundaries. Clone sessions and nested
  `Metadata` values before persistence, when returning from the service, and when putting sessions in
  context. Reuse `cloneSession`, `cloneMetadata`, or extend their type handling rather than exposing a
  shared map or slice.
- Keep session state changes fail-closed and race-safe. Revocation and resurrection-sensitive updates
  use active-status compare-and-swap guards. When a guarded update finds no match, distinguish not
  found, wrong owner, revoked, expired, and inactive states using the existing lookup/error patterns.
- Treat `ExpiresAt`, `LastActivityAt`, `CreatedAt`, and `UpdatedAt` as UTC values. New-service TTLs must
  remain whole seconds and no more than `MaxAllowedTTL`; cookie `Max-Age`, JWT expiry, and MongoDB
  expiry must stay aligned.
- When cookie issuance fails after persistence, revoke the unissued server-side session and include a
  wrapped revocation error if cleanup also fails. Preserve this compensation behavior for new issuance
  and rotation flows.
- Validate arbitrary metadata as BSON-safe, recursively through maps and arrays. Keys beginning with
  `$` or containing `.` are rejected because they can affect MongoDB document/update semantics.
- Build all MongoDB query, update, sort, and index-key documents through
  `github.com/stfsy/go-mongodb-queries` rather than introducing hand-written BSON documents.
- Middleware errors are sanitized in user responses while detailed wrapped causes remain available to
  custom `ErrorHandler` callbacks and logs. Terminal session errors clear the client cookie. Keep
  token contents, PII, signing keys, and raw metadata out of logs.
- Mount CORS outside `RequireSession`. `RequireSession` authenticates `OPTIONS` like any other request
  unless its path is explicitly excluded. Host applications remain responsible for CSRF controls and
  `Cache-Control: no-store` on authentication/session responses.
- Excluded paths must be normalized. Exact paths and trailing `/*` subtrees are supported; do not
  weaken traversal/canonical-path checks or allow a root wildcard.
- Tests use `testify` and a thread-safe in-memory `Store` for service/middleware behavior. MongoDB
  persistence, index, and cleanup behavior belongs in `mongo_store_test.go` and uses
  `getTestMongoDatabase`.
