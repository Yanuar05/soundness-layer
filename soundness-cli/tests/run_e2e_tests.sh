#!/bin/bash

set -e

# Start the server in the background
cd ../soundness-server
cargo run &
SERVER_PID=$!

# Ensure the server is killed on exit
trap 'kill $SERVER_PID 2>/dev/null' EXIT

# Wait for the server to start
sleep 2

if ! kill -0 $SERVER_PID 2>/dev/null; then
    echo "Error: Server failed to start"
    exit 1
fi

# Run the tests
cd ../soundness-cli
cargo test --test e2e_test -- --nocapture 