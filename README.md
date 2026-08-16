# rust_gc

`rust_gc` is an experimental .NET garbage collector implemented in Rust and exposed to CoreCLR through the standalone GC FFI interfaces.

> [!WARNING]
> This is a learning prototype, not a production collector. It uses a fixed-size bump-pointer arena, does not reclaim managed objects, and leaves many optional GC interface methods as stubs.

## Requirements

- A Rust toolchain with `rustfmt` and Clippy
- .NET 10 SDK
- Bash
- macOS or Linux for the provided run script

## Build

Build the native GC library and the C# test application:

```bash
cargo build --release
dotnet build rust_gc.sln
```

The native library is written to `target/release/`:

- macOS: `librust_gc.dylib`
- Linux: `librust_gc.so`
- Windows: `rust_gc.dll`

## Run the test application

The helper script builds both projects, configures workstation GC mode, and launches the test application with the custom collector:

```bash
./debug_gc.sh
```

To configure it manually on macOS:

```bash
export DOTNET_gcServer=0
export DOTNET_GCPath="$PWD/target/release/librust_gc.dylib"
dotnet test/TestApp/bin/Debug/net10.0/TestApp.dll
```

Use `librust_gc.so` instead when running on Linux.

The tracked Zed configuration builds debug artifacts automatically before launching `Test Rust GC (.NET, macOS)`.

## Project layout

- `src/interfaces.rs` — C-compatible .NET GC types and vtables
- `src/gc_heap.rs` — bump-pointer heap and `IGCHeap` implementation
- `src/gc_handle_manager.rs` — global handle manager
- `src/gc_handle_store.rs` — fixed-capacity handle storage
- `src/lib.rs` — runtime callbacks and exported GC entry points
- `test/TestApp/` — C# integration test application

## Development checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
dotnet build rust_gc.sln
```

The test application exercises allocation, forced collection calls, and several `GCHandle` variants. Because the collector is intentionally incomplete, successful compilation is a stronger signal than production-runtime compatibility.
