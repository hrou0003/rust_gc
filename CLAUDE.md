# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a custom .NET Garbage Collector implementation written in Rust that integrates with the .NET runtime through FFI (Foreign Function Interface). The project demonstrates how to build a pluggable GC that can replace the default .NET garbage collector.

## Build Commands

**Rust Library (GC Implementation):**
```bash
cargo build          # Debug build
cargo build --release # Release build
```

**C# Test Application:**
```bash
cd test/TestApp
dotnet build         # Build test app
dotnet run           # Run test app with default GC
```

**To test with custom GC:**
The Rust library must be built as a cdylib and placed where the .NET runtime can find it. Set environment variables to configure GC:
```bash
export DOTNET_gcServer=0  # Disable server GC (required)
export DOTNET_GCPath=/path/to/librust_gc.dylib  # Path to custom GC
```

## Architecture

### Core Components

**FFI Interface Layer (`src/interfaces.rs`):**
- Defines C-compatible structs, enums, bitflags, and function pointers for the .NET GC interface
- Contains VTable definitions for IGCHeap, IGCHandleManager, and IGCHandleStore
- Provides type-safe Rust bindings for gcinterface.h equivalents

**Implementation:**
- `src/gc_heap.rs`: `MyGCHeap`, allocation contexts, write-barrier setup, and the `IGCHeap` vtable
- `src/gc_handle_manager.rs`: Process-wide handle manager and the `IGCHandleManager` vtable
- `src/gc_handle_store.rs`: Fixed-capacity atomic handle slots and the `IGCHandleStore` vtable
- `src/lib.rs`: Runtime callback vtable plus the exported `GC_Initialize` and `GC_VersionInfo` entry points

### Key Design Patterns

**VTable Pattern:**
Each interface (IGCHeap, IGCHandleManager, IGCHandleStore) uses a VTable pattern where Rust structs contain a VTable pointer as their first field, enabling C++ virtual function calls from .NET.

**Handle Management:**
Objects are tracked through a fixed-capacity array of atomic object pointers. Handle metadata, dependent-handle secondary values, destruction, and slot reuse are not yet implemented.

**Memory Allocation:**
Thread-owned allocation contexts are refilled atomically from a fixed-size bump-pointer arena. The prototype does not reclaim memory.

**Write Barriers:**
Implements write barrier stomping to disable/configure generational GC write barriers based on runtime requirements.

### FFI Safety Considerations

- All exported functions use `extern "C"` calling convention
- Structs use `#[repr(C)]` for C-compatible memory layout
- Raw pointers are used extensively for C interop
- Memory management follows .NET GC ownership rules
- VTable function pointers must match exact C++ signatures

### Testing Architecture

The C# test application in `test/TestApp/` exercises various GC scenarios:
- Small object allocation (SOH - Small Object Heap)
- Large object allocation (LOH - Large Object Heap) 
- GC handle creation/destruction (Normal, Weak, Pinned)
- Forced garbage collection cycles
- Memory statistics tracking

## References

**Related Implementation:**
- [ManagedDotnetGC](https://github.com/kevingosse/ManagedDotnetGC) - A C# implementation of a .NET GC using NativeAOT. This repository provides valuable reference for:
  - Complete .NET GC interface implementation patterns
  - Project structure with separate GC implementation, loader, and test application
  - Alternative approach using C# with NativeAOT instead of Rust FFI
  - Comparative architecture for understanding different GC implementation strategies

This reference implementation can help understand the complete scope of methods that need implementation beyond the current `todo!()` placeholders in this Rust version.

## Development Notes

**Cargo Configuration:**
The library is configured as `crate-type = ["cdylib"]` to produce a dynamic library that .NET can load.

**Rust-to-.NET Integration:**
The GC integrates at the lowest level of .NET's memory management, replacing the built-in GC entirely. This requires implementing dozens of interface methods, most marked as `todo!()` for this example.

**Platform Considerations:**
Calling conventions differ between platforms (x86 uses different conventions than x64). The code accounts for this in function pointer definitions.