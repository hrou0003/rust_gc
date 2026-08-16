use crate::gc_handle_store::MyGCHandleStore;
use crate::interfaces::{
    HandleType, IGCHandleManagerFFI, IGCHandleManagerVTable, IGCHandleStoreFFI, Object,
    HANDLESCANPROC, OBJECTHANDLE,
};
use std::ffi::c_void;
use std::ptr;
use std::sync::{
    atomic::{AtomicPtr, Ordering},
    Once,
};

// Process-lifetime global handle store, mirroring CoreCLR's g_gcGlobalHandleStore.
static GLOBAL_HANDLE_STORE: AtomicPtr<MyGCHandleStore> = AtomicPtr::new(ptr::null_mut());
static GLOBAL_HANDLE_STORE_INIT: Once = Once::new();

#[repr(C)]
pub struct MyGCHandleManager {
    pub ffi: IGCHandleManagerFFI,
    // The manager no longer owns the store directly; it's accessed via the global pointer.
}

impl MyGCHandleManager {
    pub(crate) fn new() -> Self {
        Self {
            ffi: IGCHandleManagerFFI {
                vtable: &GCHANDLEMANAGER_VTABLE,
            },
        }
    }
}

// --- IGCHandleManager VTable ---

extern "C" fn mgr_initialize(_this: *mut IGCHandleManagerFFI) -> bool {
    GLOBAL_HANDLE_STORE_INIT.call_once(|| {
        let store = Box::into_raw(Box::new(MyGCHandleStore::new()));
        GLOBAL_HANDLE_STORE.store(store, Ordering::Release);
    });

    true
}

extern "C" fn mgr_shutdown(_this: *mut IGCHandleManagerFFI) {
    // In a real application, we would deallocate GLOBAL_HANDLE_STORE here.
    // The C++ version is also a no-op, so we match that.
}

extern "C" fn mgr_get_global_handle_store(
    _this: *mut IGCHandleManagerFFI,
) -> *mut IGCHandleStoreFFI {
    let store = GLOBAL_HANDLE_STORE.load(Ordering::Acquire);
    if store.is_null() {
        return ptr::null_mut();
    }

    unsafe { ptr::addr_of_mut!((*store).ffi) }
}

extern "C" fn mgr_create_handle_store(_this: *mut IGCHandleManagerFFI) -> *mut IGCHandleStoreFFI {
    // Matches C++: return nullptr
    ptr::null_mut()
}

extern "C" fn mgr_destroy_handle_store(
    _this: *mut IGCHandleManagerFFI,
    _store: *mut IGCHandleStoreFFI,
) {
    // Matches C++: no-op
}

extern "C" fn mgr_create_global_handle_of_type(
    _this: *mut IGCHandleManagerFFI,
    object: *mut Object,
    type_: HandleType,
) -> OBJECTHANDLE {
    let store = GLOBAL_HANDLE_STORE.load(Ordering::Acquire);
    if store.is_null() {
        return ptr::null_mut();
    }

    unsafe { (*store).create_handle_of_type_impl(object, type_) }
}

extern "C" fn mgr_create_duplicate_handle(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
) -> OBJECTHANDLE {
    // Matches C++: return OBJECTHANDLE()
    ptr::null_mut()
}

extern "C" fn mgr_destroy_handle_of_type(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
    _type_: HandleType,
) {
    // Matches C++: no-op
}

extern "C" fn mgr_destroy_handle_of_unknown_type(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
) {
    // Matches C++: no-op
}

extern "C" fn mgr_set_extra_info_for_handle(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
    _type_: HandleType,
    _pExtraInfo: *mut c_void,
) {
    // Matches C++: no-op
}

extern "C" fn mgr_get_extra_info_from_handle(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
) -> *mut c_void {
    // Matches C++: return nullptr
    ptr::null_mut()
}

extern "C" fn mgr_store_object_in_handle(
    _this: *mut IGCHandleManagerFFI,
    handle: OBJECTHANDLE,
    object: *mut Object,
) {
    let Some(slot) = (unsafe { (handle as *mut AtomicPtr<Object>).as_ref() }) else {
        return;
    };
    slot.store(object, Ordering::SeqCst);
}

extern "C" fn mgr_store_object_in_handle_if_null(
    _this: *mut IGCHandleManagerFFI,
    handle: OBJECTHANDLE,
    object: *mut Object,
) -> bool {
    let Some(slot) = (unsafe { (handle as *mut AtomicPtr<Object>).as_ref() }) else {
        return false;
    };

    slot.compare_exchange(ptr::null_mut(), object, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

extern "C" fn mgr_set_dependent_handle_secondary(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
    _object: *mut Object,
) {
    // Matches C++: no-op
}

extern "C" fn mgr_get_dependent_handle_secondary(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
) -> *mut Object {
    // Matches C++: return nullptr
    ptr::null_mut()
}

extern "C" fn mgr_interlocked_compare_exchange_object_in_handle(
    _this: *mut IGCHandleManagerFFI,
    handle: OBJECTHANDLE,
    object: *mut Object,
    comparand_object: *mut Object,
) -> *mut Object {
    let Some(slot) = (unsafe { (handle as *mut AtomicPtr<Object>).as_ref() }) else {
        return ptr::null_mut();
    };

    slot.compare_exchange(comparand_object, object, Ordering::SeqCst, Ordering::SeqCst)
        .unwrap_or_else(|current| current)
}

extern "C" fn mgr_handle_fetch_type(
    _this: *mut IGCHandleManagerFFI,
    _handle: OBJECTHANDLE,
) -> HandleType {
    // Matches C++: return HandleType() which is equivalent to the default.
    HandleType::default()
}

extern "C" fn mgr_trace_ref_counted_handles(
    _this: *mut IGCHandleManagerFFI,
    _callback: HANDLESCANPROC,
    _param1: usize,
    _param2: usize,
) {
    // Matches C++: no-op
}

static GCHANDLEMANAGER_VTABLE: IGCHandleManagerVTable = IGCHandleManagerVTable {
    Initialize: mgr_initialize,
    Shutdown: mgr_shutdown,
    GetGlobalHandleStore: mgr_get_global_handle_store,
    CreateHandleStore: mgr_create_handle_store,
    DestroyHandleStore: mgr_destroy_handle_store,
    CreateGlobalHandleOfType: mgr_create_global_handle_of_type,
    CreateDuplicateHandle: mgr_create_duplicate_handle,
    DestroyHandleOfType: mgr_destroy_handle_of_type,
    DestroyHandleOfUnknownType: mgr_destroy_handle_of_unknown_type,
    SetExtraInfoForHandle: mgr_set_extra_info_for_handle,
    GetExtraInfoFromHandle: mgr_get_extra_info_from_handle,
    StoreObjectInHandle: mgr_store_object_in_handle,
    StoreObjectInHandleIfNull: mgr_store_object_in_handle_if_null,
    SetDependentHandleSecondary: mgr_set_dependent_handle_secondary,
    GetDependentHandleSecondary: mgr_get_dependent_handle_secondary,
    InterlockedCompareExchangeObjectInHandle: mgr_interlocked_compare_exchange_object_in_handle,
    HandleFetchType: mgr_handle_fetch_type,
    TraceRefCountedHandles: mgr_trace_ref_counted_handles,
};
