#!/usr/bin/env bash
# ソースを変えるたびに、ビルドして起動し直す
export LOG_LEVEL=DEBUG

find src -name "*.rs" | entr -r cargo run -- \
  --host 0.0.0.0 --config test-assets/config/example.hcl
