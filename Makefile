# zoro — build/test entry points.
#
# The extension is a Go module at the repo root built against the PiG SDK
# staged by the pinned ompig-slim (v0.3.3-beta.776). Like ompig-slim's own
# extensions/herdr, the committed go.mod carries a placeholder SDK require;
# the test/build targets add a `replace` to the staged SDK and remove it
# afterwards (via scripts/with-sdk.sh).
#
#   make test      unit tests (go vet + go test) + zoro-tool CLI integration tests
#   make build     build the standalone extension binary -> bin/zoro
#   make validate  ompig-slim install --validate-only on source + binary
#                  (needs OMPIG_SLIM_BIN or ./bin/ompig-slim)
#   make smoke     fake-model E2E: regular chat, implicit scan workspace, guards, automatic report
#                  (needs OMPIG_SLIM_BIN or ./bin/ompig-slim)
#   make image     docker build -t zoro:latest .
#   make run       ./run.sh

GO ?= go
BIN := bin/zoro
OMPIG_SLIM_BIN ?= $(firstword $(wildcard ./bin/ompig-slim) $(shell command -v ompig-slim 2>/dev/null))
export GOTOOLCHAIN := local
export GOFLAGS := -mod=mod

.PHONY: test build validate smoke image run clean run-image

test:
	bash scripts/with-sdk.sh $(GO) test ./...
	python3 scripts/test_zoro_runtime.py
	python3 scripts/test_agent_assets.py
	python3 scripts/test_entrypoint.py

vet:
	bash scripts/with-sdk.sh $(GO) vet ./...

build:
	mkdir -p bin
	bash scripts/with-sdk.sh bash -c 'cd cmd/zoro && $(GO) build -trimpath -o ../../$(BIN) .'
	@echo "built $(BIN)"

validate: build
	@test -n "$(OMPIG_SLIM_BIN)" || { echo "set OMPIG_SLIM_BIN=/path/to/ompig-slim (pinned v0.3.3-beta.776 binary)"; exit 1; }
	$(OMPIG_SLIM_BIN) install . --validate-only --json >/dev/null && echo "source form: valid"
	$(OMPIG_SLIM_BIN) install ./$(BIN) --validate-only --json >/dev/null && echo "binary form: valid"

smoke: build
	@test -n "$(OMPIG_SLIM_BIN)" || { echo "set OMPIG_SLIM_BIN=/path/to/ompig-slim (pinned v0.3.3-beta.776 binary)"; exit 1; }
	python3 scripts/smoke.py "$(OMPIG_SLIM_BIN)" "./$(BIN)"

image:
	docker build -t zoro:latest .

run:
	./run.sh

clean:
	rm -rf bin/
