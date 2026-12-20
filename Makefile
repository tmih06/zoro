# zoro — build/test entry points.
#
# The zoro extension is now a native OpenCode V2 plugin (plain ESM JavaScript)
# plus OpenCode assets; there is no compiled extension step. OpenCode Native
# bundles its matching OpenCode server binary as a sibling.
#
#   make test       plugin/unit tests, Python helper tests, entrypoint/run.sh tests
#   make smoke      fake-model E2E against opencode-native (needs OPENCODE_NATIVE_BIN
#                   or ./bin/opencode-native/opencode-native)
#   make fetch-opencode
#                   download + checksum-verify the pinned OpenCode Native bundle
#                   into ./bin/opencode-native/
#   make image      docker build -t zoro:latest .
#   make run        ./run.sh

OPENCODE_NATIVE_REF ?= cli-rs-v0.1.0-preview.6
OPENCODE_NATIVE_BIN ?= $(firstword $(wildcard ./bin/opencode-native/opencode-native) $(shell command -v opencode-native 2>/dev/null))
export GOTOOLCHAIN := local

.PHONY: test smoke fetch-opencode image run clean

test:
	node --test plugin/test/*.test.js
	python3 -m py_compile scripts/zoro_runtime.py scripts/agent_assets.py scripts/smoke.py
	python3 scripts/test_zoro_runtime.py
	python3 scripts/test_agent_assets.py
	python3 scripts/test_entrypoint.py

fetch-opencode:
	mkdir -p bin/opencode-native
	scripts/fetch-opencode-release.sh "$(OPENCODE_NATIVE_REF)" "$$(uname -m)" ./bin/opencode-native

smoke:
	@test -n "$(OPENCODE_NATIVE_BIN)" || { echo "set OPENCODE_NATIVE_BIN=/path/to/opencode-native (or run make fetch-opencode)"; exit 1; }
	python3 scripts/smoke.py "$(OPENCODE_NATIVE_BIN)"

image:
	docker build -t zoro:latest .

run:
	./run.sh

clean:
	rm -rf bin/ scripts/__pycache__/
