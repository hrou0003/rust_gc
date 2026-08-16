use crate::interfaces::{
    HandleType, IGCHandleStoreFFI, IGCHandleStoreVTable, Object, OBJECTHANDLE,
};
use std::ffi::c_void;
use std::os::raw::c_int;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

pub const MAX_HANDLES: usize = 65535; // Match C++ and C# implementation

/// Simple handle store using a pointer array, matching the C++ ZeroGCHandleStore logic.
#[repr(C)]
pub struct MyGCHandleStore {
    // The FFI interface must be the first field for pointer casting to work.
    pub ffi: IGCHandleStoreFFI,
    // Fixed array of atomic object-pointer slots. Handles point directly into this allocation.
    store: *mut AtomicPtr<Object>,
    handle_count: AtomicUsize,
}

impl MyGCHandleStore {
    pub(crate) fn new() -> Self {
        let mut slots = (0..MAX_HANDLES)
            .map(|_| AtomicPtr::new(ptr::null_mut()))
            .collect::<Vec<_>>();
        let store = slots.as_mut_ptr();
        std::mem::forget(slots);

        Self {
            ffi: IGCHandleStoreFFI {
                vtable: &GCHANDLESTORE_VTABLE,
            },
            store,
            handle_count: AtomicUsize::new(0),
        }
    }

    fn allocate_handle(&self, object: *mut Object) -> OBJECTHANDLE {
        let index =
            match self
                .handle_count
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    (count < MAX_HANDLES).then_some(count + 1)
                }) {
                Ok(index) => index,
                Err(_) => return ptr::null_mut(),
            };

        let slot = unsafe { &*self.store.add(index) };
        slot.store(object, Ordering::Release);
        slot as *const AtomicPtr<Object> as OBJECTHANDLE
    }

    /// Implements the logic of C++ ZeroGCHandleStore::CreateHandleOfType.
    pub(crate) fn create_handle_of_type_impl(
        &self,
        object: *mut Object,
        _type: HandleType,
    ) -> OBJECTHANDLE {
        self.allocate_handle(object)
    }

    /// Implements the logic of C++ ZeroGCHandleStore::CreateDependentHandle.
    pub(crate) fn create_dependent_handle_impl(
        &self,
        primary: *mut Object,
        _secondary: *mut Object,
    ) -> OBJECTHANDLE {
        self.allocate_handle(primary)
    }

    /// Matches C++ by always returning a null handle.
    pub(crate) fn create_handle_with_extra_info_impl(
        &self,
        _object: *mut Object,
        _type: HandleType,
        _extra_info: *mut c_void,
    ) -> OBJECTHANDLE {
        ptr::null_mut()
    }

    /// Matches C++ by always returning false.
    pub(crate) fn contains_handle_impl(&self, _handle: OBJECTHANDLE) -> bool {
        false
    }

    /// Matches C++ empty Uproot implementation.
    pub(crate) fn uproot_impl(&self) {}
}

// --- IGCHandleStore VTable ---

extern "C" fn store_uproot(this: *mut IGCHandleStoreFFI) {
    let store = unsafe { &*(this as *const MyGCHandleStore) };
    store.uproot_impl();
}

extern "C" fn store_contains_handle(this: *mut IGCHandleStoreFFI, handle: OBJECTHANDLE) -> bool {
    let store = unsafe { &*(this as *mut MyGCHandleStore) };
    store.contains_handle_impl(handle)
}

extern "C" fn store_create_handle(
    this: *mut IGCHandleStoreFFI,
    object: *mut Object,
    type_: HandleType,
) -> OBJECTHANDLE {
    let store = unsafe { &*(this as *const MyGCHandleStore) };
    store.create_handle_of_type_impl(object, type_)
}

// Matches C++ by returning a null handle.
extern "C" fn store_create_handle_affinitized(
    _this: *mut IGCHandleStoreFFI,
    _object: *mut Object,
    _type_: HandleType,
    _heap: c_int,
) -> OBJECTHANDLE {
    ptr::null_mut()
}

extern "C" fn store_create_handle_with_extra(
    this: *mut IGCHandleStoreFFI,
    object: *mut Object,
    type_: HandleType,
    extra: *mut c_void,
) -> OBJECTHANDLE {
    let store = unsafe { &*(this as *const MyGCHandleStore) };
    store.create_handle_with_extra_info_impl(object, type_, extra)
}

extern "C" fn store_create_dependent_handle(
    this: *mut IGCHandleStoreFFI,
    primary: *mut Object,
    secondary: *mut Object,
) -> OBJECTHANDLE {
    let store = unsafe { &*(this as *const MyGCHandleStore) };
    store.create_dependent_handle_impl(primary, secondary)
}

static GCHANDLESTORE_VTABLE: IGCHandleStoreVTable = IGCHandleStoreVTable {
    Uproot: store_uproot,
    ContainsHandle: store_contains_handle,
    CreateHandleOfType: store_create_handle,
    CreateHandleOfType_HeapAffinitized: store_create_handle_affinitized,
    CreateHandleWithExtraInfo: store_create_handle_with_extra,
    CreateDependentHandle: store_create_dependent_handle,
};
