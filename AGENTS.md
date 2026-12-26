# AI Agent Instructions

## Build & Compiled Binaries
- **Do NOT compile binaries on your own** (do not run `go build`, `GOOS=... go build`, `make build`, `make build-all`, or `make all` unless explicitly requested by the user).
- Do not leave any compiled binary files (`ddos-tool`, `ddos-tool.exe`, `*.exe`, `bin/`) anywhere in the repository.
- Use `go vet ./...` (and `GOOS=linux go vet ./...`, `GOOS=windows go vet ./...` for cross-platform checks) instead of `go build`.

## Testing & Temporary Test Files
- You may create temporary `*_test.go` files or test scripts while verifying changes, bug fixes, or new features.
- Once testing is complete and no errors, issues, or bugs remain, **remove any test files (`*_test.go` or temporary test scripts) you created** before finishing.
- After removing temporary test files, verify the repository passes static checks cleanly (`go vet ./...`).

## Code & Configuration Guidelines
- Keep `MultiThreadEnabled` defaulted to `false` (single-thread) unless explicitly enabled, and persist thread settings (`multi_thread_enabled`, `thread_count`) in the active config file.
- Never fall back to a direct/server-IP connection when proxy mode is enabled (`useProxy == true`); fail closed if no working proxy is available.
- Keep cross-platform compatibility (`linux`, `darwin`, `windows`) using Go standard library only (no external dependencies in `go.mod`).
