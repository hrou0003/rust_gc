#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$project_root"

case "$(uname -s)" in
    Darwin)
        library_path="$project_root/target/release/librust_gc.dylib"
        ;;
    Linux)
        library_path="$project_root/target/release/librust_gc.so"
        ;;
    *)
        echo "Unsupported platform: $(uname -s)" >&2
        exit 1
        ;;
esac

echo "Building the Rust GC..."
cargo build --release

echo "Building the .NET test application..."
dotnet build rust_gc.sln

export DOTNET_gcServer=0
export DOTNET_GCPath="$library_path"

echo
echo "Using custom GC: $DOTNET_GCPath"
if command -v file >/dev/null 2>&1; then
    file "$DOTNET_GCPath"
fi
echo
echo "Running the .NET test application..."
dotnet test/TestApp/bin/Debug/net10.0/TestApp.dll
