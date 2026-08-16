#![allow(non_snake_case)]

macro_rules! log {
    ($($arg:tt)*) => {
        println!("[MyRustGC] {}", format_args!($($arg)*))
    };
}

// Import our FFI definitions
mod gc_handle_manager;
mod gc_handle_store;
mod gc_heap;
mod interfaces;

use interfaces::*;

use crate::gc_heap::MyGCHeap;
use std::ffi::c_char;
use std::os::raw::c_int;

// --- IGCToCLR (Interface provided by the EE to the GC) ---
#[repr(C)]
pub struct IGCToCLRVTable {
    pub SuspendEE: extern "C" fn(this: *mut IGCToCLR, reason: SUSPEND_REASON),
    pub RestartEE: extern "C" fn(this: *mut IGCToCLR, bFinishedGC: bool),
    pub GcScanRoots: extern "C" fn(
        this: *mut IGCToCLR,
        fn_ptr: promote_func,
        condemned: c_int,
        max_gen: c_int,
        sc: *mut ScanContext,
    ),
    pub GcStartWork: extern "C" fn(this: *mut IGCToCLR, condemned: c_int, max_gen: c_int),
    pub BeforeGcScanRoots:
        extern "C" fn(this: *mut IGCToCLR, condemned: c_int, is_bgc: bool, is_concurrent: bool),
    pub AfterGcScanRoots:
        extern "C" fn(this: *mut IGCToCLR, condemned: c_int, max_gen: c_int, sc: *mut ScanContext),
    pub GcDone: extern "C" fn(this: *mut IGCToCLR, condemned: c_int),
    pub RefCountedHandleCallbacks: extern "C" fn(this: *mut IGCToCLR, pObject: *mut Object) -> bool,
    pub SyncBlockCacheWeakPtrScan:
        extern "C" fn(this: *mut IGCToCLR, scanProc: HANDLESCANPROC, lp1: usize, lp2: usize),
    pub SyncBlockCacheDemote: extern "C" fn(this: *mut IGCToCLR, max_gen: c_int),
    pub SyncBlockCachePromotionsGranted: extern "C" fn(this: *mut IGCToCLR, max_gen: c_int),
    pub GetActiveSyncBlockCount: extern "C" fn(this: *mut IGCToCLR) -> u32,
    pub IsPreemptiveGCDisabled: extern "C" fn(this: *mut IGCToCLR) -> bool,
    pub EnablePreemptiveGC: extern "C" fn(this: *mut IGCToCLR) -> bool,
    pub DisablePreemptiveGC: extern "C" fn(this: *mut IGCToCLR),
    pub GetThread: extern "C" fn(this: *mut IGCToCLR) -> *mut Thread,
    pub GetAllocContext: extern "C" fn(this: *mut IGCToCLR) -> *mut gc_alloc_context,
    pub GcEnumAllocContexts: extern "C" fn(
        this: *mut IGCToCLR,
        fn_ptr: enum_alloc_context_func,
        param: *mut std::ffi::c_void,
    ),
    pub GetLoaderAllocatorObjectForGC:
        extern "C" fn(this: *mut IGCToCLR, pObject: *mut Object) -> *mut u8,
    pub CreateThread: extern "C" fn(
        this: *mut IGCToCLR,
        threadStart: extern "C" fn(*mut std::ffi::c_void),
        arg: *mut std::ffi::c_void,
        is_suspendable: bool,
        name: *const c_char,
    ) -> bool,
    pub DiagGCStart: extern "C" fn(this: *mut IGCToCLR, gen: c_int, isInduced: bool),
    pub DiagUpdateGenerationBounds: extern "C" fn(this: *mut IGCToCLR),
    pub DiagGCEnd: extern "C" fn(
        this: *mut IGCToCLR,
        index: usize,
        gen: c_int,
        reason: c_int,
        fConcurrent: bool,
    ),
    pub DiagWalkFReachableObjects:
        extern "C" fn(this: *mut IGCToCLR, gcContext: *mut std::ffi::c_void),
    pub DiagWalkSurvivors:
        extern "C" fn(this: *mut IGCToCLR, gcContext: *mut std::ffi::c_void, fCompacting: bool),
    pub DiagWalkUOHSurvivors:
        extern "C" fn(this: *mut IGCToCLR, gcContext: *mut std::ffi::c_void, gen: c_int),
    pub DiagWalkBGCSurvivors: extern "C" fn(this: *mut IGCToCLR, gcContext: *mut std::ffi::c_void),
    pub StompWriteBarrier: extern "C" fn(this: *mut IGCToCLR, args: *const WriteBarrierParameters),
    pub EnableFinalization: extern "C" fn(this: *mut IGCToCLR, gcHasWorkForFinalizerThread: bool),
    pub HandleFatalError: extern "C" fn(this: *mut IGCToCLR, exitCode: u32),
    pub EagerFinalized: extern "C" fn(this: *mut IGCToCLR, obj: *mut Object) -> bool,
    pub GetFreeObjectMethodTable: extern "C" fn(this: *mut IGCToCLR) -> *mut MethodTable,
    pub GetBooleanConfigValue: extern "C" fn(
        this: *mut IGCToCLR,
        privateKey: *const c_char,
        publicKey: *const c_char,
        value: *mut bool,
    ) -> bool,
    pub GetIntConfigValue: extern "C" fn(
        this: *mut IGCToCLR,
        privateKey: *const c_char,
        publicKey: *const c_char,
        value: *mut i64,
    ) -> bool,
    pub GetStringConfigValue: extern "C" fn(
        this: *mut IGCToCLR,
        privateKey: *const c_char,
        publicKey: *const c_char,
        value: *mut *const c_char,
    ) -> bool,
    pub FreeStringConfigValue: extern "C" fn(this: *mut IGCToCLR, value: *const c_char),
    pub IsGCThread: extern "C" fn(this: *mut IGCToCLR) -> bool,
    pub WasCurrentThreadCreatedByGC: extern "C" fn(this: *mut IGCToCLR) -> bool,
    pub WalkAsyncPinnedForPromotion: extern "C" fn(
        this: *mut IGCToCLR,
        object: *mut Object,
        sc: *mut ScanContext,
        callback: promote_func,
    ),
    pub WalkAsyncPinned: extern "C" fn(
        this: *mut IGCToCLR,
        object: *mut Object,
        context: *mut std::ffi::c_void,
        callback: extern "C" fn(*mut Object, *mut Object, *mut std::ffi::c_void),
    ),
    pub EventSink: extern "C" fn(this: *mut IGCToCLR) -> *mut IGCToCLREventSink,
    pub GetTotalNumSizedRefHandles: extern "C" fn(this: *mut IGCToCLR) -> u32,
    pub AnalyzeSurvivorsRequested:
        extern "C" fn(this: *mut IGCToCLR, condemnedGeneration: c_int) -> bool,
    pub AnalyzeSurvivorsFinished: extern "C" fn(
        this: *mut IGCToCLR,
        gcIndex: usize,
        condemnedGeneration: c_int,
        promoted_bytes: u64,
        reportGenerationBounds: extern "C" fn(),
    ),
    pub VerifySyncTableEntry: extern "C" fn(this: *mut IGCToCLR),
    pub UpdateGCEventStatus: extern "C" fn(
        this: *mut IGCToCLR,
        publicLevel: c_int,
        publicKeywords: c_int,
        privateLEvel: c_int,
        privateKeywords: c_int,
    ),
    pub LogStressMsg:
        extern "C" fn(this: *mut IGCToCLR, level: u32, facility: u32, msg: *const StressLogMsg),
    pub GetCurrentProcessCpuCount: extern "C" fn(this: *mut IGCToCLR) -> u32,
    pub DiagAddNewRegion: extern "C" fn(
        this: *mut IGCToCLR,
        generation: c_int,
        rangeStart: *mut u8,
        rangeEnd: *mut u8,
        rangeEndReserved: *mut u8,
    ),
    pub LogErrorToHost: extern "C" fn(this: *mut IGCToCLR, message: *const c_char),
    pub GetThreadOSThreadId: extern "C" fn(this: *mut IGCToCLR, thread: *mut Thread) -> u64,
    pub TriggerClientBridgeProcessing:
        extern "C" fn(this: *mut IGCToCLR, args: *mut MarkCrossReferencesArgs),
}

#[repr(C)]
pub struct IGCToCLREventSink {
    _private: [u8; 0],
}

#[repr(C)]
pub struct MarkCrossReferencesArgs {
    _private: [u8; 0],
}

#[repr(C)]
pub struct StressLogMsg {
    _private: [u8; 0],
}

impl IGCToCLR {
    /// Calls `IGCToCLR::GetBooleanConfigValue` through the runtime-provided vtable.
    ///
    /// # Safety
    ///
    /// The vtable and both byte slices must contain valid pointers. The slices must also be
    /// null-terminated C strings.
    pub(crate) unsafe fn get_boolean_config_value(
        &self,
        name: &[u8],
        public_name: &[u8],
    ) -> Option<bool> {
        let mut val = false;
        let success = ((*self.vtable).GetBooleanConfigValue)(
            self as *const _ as *mut _,
            name.as_ptr() as *const c_char,
            public_name.as_ptr() as *const c_char,
            &mut val,
        );
        if success {
            Some(val)
        } else {
            None
        }
    }

    /// Calls `IGCToCLR::StompWriteBarrier` through the runtime-provided vtable.
    ///
    /// # Safety
    ///
    /// The runtime must have supplied a valid vtable and `params` must follow the CoreCLR ABI.
    pub(crate) unsafe fn stomp_write_barrier(&self, params: &WriteBarrierParameters) {
        ((*self.vtable).StompWriteBarrier)(self as *const _ as *mut _, params);
    }
}

// --- GC loader entry points ---

const S_OK: HRESULT = 0;
const E_FAIL: HRESULT = 0x8000_4005_u32 as HRESULT;
const E_POINTER: HRESULT = 0x8000_4003_u32 as HRESULT;

/// Creates the GC heap and handle manager used by CoreCLR.
///
/// # Safety
///
/// CoreCLR must pass valid, non-null pointers matching the standalone GC ABI. The returned
/// pointers remain valid for the lifetime of the process.
#[no_mangle]
pub unsafe extern "C" fn GC_Initialize(
    clr_to_gc: *mut IGCToCLR,
    gc_heap: *mut *mut IGCHeapFFI,
    gc_handle_manager: *mut *mut IGCHandleManagerFFI,
    dac_vars: *mut GcDacVars,
) -> HRESULT {
    if clr_to_gc.is_null() || gc_heap.is_null() || gc_handle_manager.is_null() || dac_vars.is_null()
    {
        return E_POINTER;
    }

    log!("GC_Initialize called from the runtime");

    let is_server_gc =
        unsafe { (*clr_to_gc).get_boolean_config_value(b"System.GC.Server\0", b"gcServer\0") };
    if is_server_gc == Some(true) {
        log!("This custom GC does not support Server GC mode");
        log!("Set DOTNET_gcServer=0 before starting the runtime");
        return E_FAIL;
    }

    let heap_ptr = Box::into_raw(Box::new(MyGCHeap::new(clr_to_gc)));
    let heap = unsafe { &mut *heap_ptr };
    let heap_ffi = &mut heap.ffi as *mut IGCHeapFFI;
    let handle_manager_ffi = &mut heap.handle_manager.ffi as *mut IGCHandleManagerFFI;

    unsafe {
        gc_heap.write(heap_ffi);
        gc_handle_manager.write(handle_manager_ffi);
    }

    log!("GC heap initialized at {heap_ffi:p}");
    log!("GC handle manager initialized at {handle_manager_ffi:p}");

    S_OK
}

/// Reports the standalone GC interface version supported by this library.
///
/// # Safety
///
/// `version_info` must either be null or point to writable `VersionInfo` storage supplied by
/// CoreCLR.
#[no_mangle]
pub unsafe extern "C" fn GC_VersionInfo(version_info: *mut VersionInfo) {
    let Some(version_info) = (unsafe { version_info.as_mut() }) else {
        return;
    };

    log!(
        "GC_VersionInfo called with CLR version {}.{}.{}",
        version_info.major_version,
        version_info.minor_version,
        version_info.build_version
    );

    version_info.major_version = GC_INTERFACE_MAJOR_VERSION;
    version_info.minor_version = GC_INTERFACE_MINOR_VERSION;
}
