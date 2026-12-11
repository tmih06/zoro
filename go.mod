module github.com/tmih06/zoro

go 1.26

// ompig-slim resolves this requirement to the version-matched staged SDK at
// build/install time (see `ompig-slim extension init`), so the version below
// is a placeholder that the loader rewrites. `make test` in the repo root
// adds a `replace` pointing at the staged SDK and removes it afterwards.
require github.com/MichaelKinsy/PiG/extensions/sdk v0.0.0

