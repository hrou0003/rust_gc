use crate::gc_handle_manager::MyGCHandleManager;
use crate::interfaces::{
    enable_no_gc_region_callback_status, fq_scan_fn, fq_walk_fn, gc_alloc_context, gen_walk_fn,
    handle_scan_fn, record_surv_fn, segment_handle, segment_info, walk_fn, walk_fn2,
    walk_surv_type, ConfigurationValueFunc, EtwGCSettingsInfo, FinalizerWorkItem, GCEventKeyword,
    GCEventLevel, IGCHeapFFI, IGCHeapVTable, IGCToCLR, NoGCRegionCallbackFinalizerWorkItem, Object,
    WriteBarrierOp, WriteBarrierParameters, HRESULT,
};
use std::alloc::{alloc, Layout};
use std::ffi::{c_float, c_uint, c_void};
use std::os::raw::c_int;
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

#[repr(C)]
pub struct MyGCHeap {
    pub ffi: IGCHeapFFI,
    pub clr_to_gc: *mut IGCToCLR,
    pub handle_manager: Box<MyGCHandleManager>,
    pub heap_start: *mut u8,
    next_alloc_ptr: AtomicPtr<u8>,
    pub alloc_limit: *mut u8,
}

const HEAP_BYTES: usize = 128 * 1024 * 1024;
const HEAP_ALIGNMENT: usize = 16;
const REFILL_CHUNK_BYTES: usize = 256 * 1024;
const OBJECT_ALIGNMENT: usize = 8;
const OBJECT_HEADER_BYTES: usize = std::mem::size_of::<usize>();

#[inline]
fn allocation_size(size: usize) -> Option<usize> {
    if size == 0 {
        return None;
    }

    Some(size.checked_add(OBJECT_ALIGNMENT - 1)? & !(OBJECT_ALIGNMENT - 1))
}

#[inline]
fn object_at_or_after(ptr: *mut u8) -> Option<*mut u8> {
    let aligned = (ptr as usize).checked_add(OBJECT_ALIGNMENT - 1)? & !(OBJECT_ALIGNMENT - 1);
    Some(ptr.with_addr(aligned))
}

#[inline]
fn first_object_in_arena(arena: *mut u8) -> Option<*mut u8> {
    let candidate = (arena as usize).checked_add(OBJECT_HEADER_BYTES)?;
    object_at_or_after(arena.with_addr(candidate))
}

impl MyGCHeap {
    pub(crate) fn new(clr_to_gc: *mut IGCToCLR) -> Self {
        Self {
            ffi: IGCHeapFFI {
                vtable: &GCHEAP_VTABLE,
            },
            clr_to_gc,
            handle_manager: Box::new(MyGCHandleManager::new()),
            alloc_limit: ptr::null_mut(),
            next_alloc_ptr: AtomicPtr::new(ptr::null_mut()),
            heap_start: ptr::null_mut(),
        }
    }

    // The actual implementation of Initialize, matching C++ ZeroGCHeap.
    pub(crate) fn initialize_impl(&mut self) -> HRESULT {
        if !self.heap_start.is_null() {
            return 0;
        }

        log!("Initialize called");

        // Allocate one process-lifetime arena for the bump-pointer heap.
        let layout = Layout::from_size_align(HEAP_BYTES, HEAP_ALIGNMENT)
            .expect("heap size and alignment must form a valid layout");
        let arena = unsafe { alloc(layout) };
        if arena.is_null() {
            panic!("[MyGCHeap] Failed to allocate heap arena");
        }

        // The allocation context stores object pointers. Leave room immediately before the first
        // object for its sync-block header, matching CoreCLR's object layout.
        let first_object =
            first_object_in_arena(arena).expect("heap arena address must be alignable");
        self.heap_start = arena;
        self.next_alloc_ptr.store(first_object, Ordering::Release);
        self.alloc_limit = unsafe { arena.add(HEAP_BYTES) };
        debug_assert!(self.heap_start <= first_object);

        // This collector does not use a card table, but CoreCLR requires a valid pointer when the
        // write barrier is initialized. The heap is process-lifetime, so this allocation is too.
        let dummy_card_table = Box::into_raw(Box::new(0_u32));

        let params = WriteBarrierParameters {
            operation: WriteBarrierOp::Initialize,
            is_runtime_suspended: true,
            requires_upper_bounds_check: false,
            card_table: dummy_card_table,
            card_bundle_table: ptr::null_mut(),
            lowest_address: ptr::without_provenance_mut(usize::MAX),
            highest_address: ptr::dangling_mut(),
            ephemeral_low: ptr::without_provenance_mut(usize::MAX),
            ephemeral_high: ptr::dangling_mut(),
            write_watch_table: ptr::null_mut(),
            region_to_generation_table: ptr::null_mut(),
            region_shr: 0,
            region_use_bitwise_write_barrier: false,
        };

        unsafe {
            (*self.clr_to_gc).stomp_write_barrier(&params);
        }

        log!("GCHeap initialization completed successfully.");
        0 // S_OK
    }

    // Refill the thread's allocation context from the single arena, then return a zeroed object.
    pub fn alloc_impl(
        &self,
        acontext: &mut gc_alloc_context,
        size: usize,
        _flags: u32,
    ) -> *mut Object {
        let Some(total) = allocation_size(size) else {
            return ptr::null_mut();
        };

        // Fast path: allocate from the thread's current slice. CoreCLR includes the sync-block
        // header in `size`, while `alloc_ptr` and the returned pointer both address the Object.
        if !acontext.alloc_ptr.is_null() && !acontext.alloc_limit.is_null() {
            if let Some(object) = object_at_or_after(acontext.alloc_ptr) {
                if let Some(fast_end_address) = (object as usize).checked_add(total) {
                    if fast_end_address <= acontext.alloc_limit as usize {
                        let fast_end = unsafe { object.add(total) };
                        let allocation_start = unsafe { object.sub(OBJECT_HEADER_BYTES) };

                        unsafe { ptr::write_bytes(allocation_start, 0, total) };
                        acontext.alloc_ptr = fast_end;

                        debug_assert_eq!((object as usize) & (OBJECT_ALIGNMENT - 1), 0);
                        return object.cast::<Object>();
                    }
                }
            }
        }

        if self.heap_start.is_null() || self.alloc_limit.is_null() {
            return ptr::null_mut();
        }

        // Slow path: atomically reserve another slice from the process-wide arena. Allocation
        // contexts are thread-owned, but multiple threads can refill them concurrently.
        loop {
            let current = self.next_alloc_ptr.load(Ordering::Acquire);
            if current.is_null() {
                return ptr::null_mut();
            }

            let Some(refill_start) = object_at_or_after(current) else {
                return ptr::null_mut();
            };
            let refill_start_address = refill_start as usize;
            let heap_start_address = self.heap_start as usize;
            let heap_limit_address = self.alloc_limit as usize;
            let Some(allocation_start_address) =
                refill_start_address.checked_sub(OBJECT_HEADER_BYTES)
            else {
                return ptr::null_mut();
            };

            if allocation_start_address < heap_start_address
                || refill_start_address > heap_limit_address
            {
                return ptr::null_mut();
            }

            let remaining = heap_limit_address - refill_start_address;
            if total > remaining {
                return ptr::null_mut();
            }

            let refill_bytes = total.max(REFILL_CHUNK_BYTES).min(remaining);
            let new_end = unsafe { refill_start.add(refill_bytes) };

            if self
                .next_alloc_ptr
                .compare_exchange(current, new_end, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }

            acontext.alloc_ptr = unsafe { refill_start.add(total) };
            acontext.alloc_limit = new_end;

            let allocation_start = unsafe { refill_start.sub(OBJECT_HEADER_BYTES) };
            unsafe { ptr::write_bytes(allocation_start, 0, total) };

            debug_assert_eq!((refill_start as usize) & (OBJECT_ALIGNMENT - 1), 0);
            return refill_start.cast::<Object>();
        }
    }

    // Implementation of GarbageCollect, matching C++ ZeroGCHeap::GarbageCollect
    pub(crate) fn garbage_collect_impl(&mut self, _generation: i32) -> HRESULT {
        // Does nothing, just like the C++ version.
        0 // S_OK
    }
}

// --- IGCHeap VTable ---

extern "C" fn heap_initialize(this: *mut IGCHeapFFI) -> HRESULT {
    log!("Heap initialize");
    let heap = unsafe { &mut *(this as *mut MyGCHeap) };
    heap.initialize_impl()
}

extern "C" fn heap_alloc(
    this: *mut IGCHeapFFI,
    acontext: *mut gc_alloc_context,
    size: usize,
    flags: u32,
) -> *mut Object {
    if this.is_null() || acontext.is_null() {
        return ptr::null_mut();
    }

    let heap = unsafe { &*(this as *const MyGCHeap) };
    let acontext = unsafe { &mut *acontext };
    heap.alloc_impl(acontext, size, flags)
}

extern "C" fn heap_garbage_collect(
    this: *mut IGCHeapFFI,
    generation: c_int,
    _low_mem: bool,
    _mode: c_int,
) -> HRESULT {
    let heap = unsafe { &mut *(this as *mut MyGCHeap) };
    heap.garbage_collect_impl(generation)
}
extern "C" fn get_max_generation(_this: *mut IGCHeapFFI) -> c_uint {
    log!("GetMaxGeneration");
    1 // Match C++ implementation
}

extern "C" fn is_heap_pointer(
    this: *mut IGCHeapFFI,
    object: *mut c_void,
    _small_heap_only: bool,
) -> bool {
    if this.is_null() || object.is_null() {
        return false;
    }

    let heap = unsafe { &*(this as *const MyGCHeap) };
    let allocated_end = heap.next_alloc_ptr.load(Ordering::Acquire);
    if heap.heap_start.is_null() || allocated_end.is_null() {
        return false;
    }

    let address = object as usize;
    let heap_start = heap.heap_start as usize;
    let allocated_end = allocated_end as usize;
    debug_assert!(heap_start <= allocated_end);

    (heap_start..allocated_end).contains(&address)
}

// --- The rest of the VTable functions are stubs, matching the C++ implementation ---

extern "C" fn is_valid_segment_size(_this: *mut IGCHeapFFI, _size: usize) -> bool {
    false
}

extern "C" fn is_valid_gen0_max_size(_this: *mut IGCHeapFFI, _size: usize) -> bool {
    false
}

extern "C" fn get_valid_segment_size(_this: *mut IGCHeapFFI, _large_seg: bool) -> usize {
    0
}

extern "C" fn set_reserved_vm_limit(_this: *mut IGCHeapFFI, _vmlimit: usize) {}

extern "C" fn wait_until_concurrent_gc_complete(_this: *mut IGCHeapFFI) {}

extern "C" fn is_concurrent_gc_in_progress(_this: *mut IGCHeapFFI) -> bool {
    false
}

extern "C" fn temporary_enable_concurrent_gc(_this: *mut IGCHeapFFI) {}

extern "C" fn temporary_disable_concurrent_gc(_this: *mut IGCHeapFFI) {}

extern "C" fn is_concurrent_gc_enabled(_this: *mut IGCHeapFFI) -> bool {
    false
}

extern "C" fn wait_until_concurrent_gc_complete_async(
    _this: *mut IGCHeapFFI,
    _millisecondsTimeout: c_int,
) -> HRESULT {
    0 // S_OK
}

extern "C" fn get_number_of_finalizable(_this: *mut IGCHeapFFI) -> usize {
    0
}

extern "C" fn get_next_finalizable(_this: *mut IGCHeapFFI) -> *mut Object {
    ptr::null_mut()
}

extern "C" fn get_memory_info(
    _this: *mut IGCHeapFFI,
    highMemLoadThresholdBytes: *mut u64,
    totalAvailableMemoryBytes: *mut u64,
    lastRecordedMemLoadBytes: *mut u64,
    lastRecordedHeapSizeBytes: *mut u64,
    lastRecordedFragmentationBytes: *mut u64,
    totalCommittedBytes: *mut u64,
    promotedBytes: *mut u64,
    pinnedObjectCount: *mut u64,
    finalizationPendingCount: *mut u64,
    index: *mut u64,
    generation: *mut u32,
    pauseTimePct: *mut u32,
    isCompaction: *mut bool,
    isConcurrent: *mut bool,
    genInfoRaw: *mut u64,
    pauseInfoRaw: *mut u64,
    _kind: c_int,
) {
    // Initialize all output parameters to zero/false as per C# and C++ stubs
    unsafe {
        if !highMemLoadThresholdBytes.is_null() {
            *highMemLoadThresholdBytes = 0;
        }
        if !totalAvailableMemoryBytes.is_null() {
            *totalAvailableMemoryBytes = 0;
        }
        if !lastRecordedMemLoadBytes.is_null() {
            *lastRecordedMemLoadBytes = 0;
        }
        if !lastRecordedHeapSizeBytes.is_null() {
            *lastRecordedHeapSizeBytes = 0;
        }
        if !lastRecordedFragmentationBytes.is_null() {
            *lastRecordedFragmentationBytes = 0;
        }
        if !totalCommittedBytes.is_null() {
            *totalCommittedBytes = 0;
        }
        if !promotedBytes.is_null() {
            *promotedBytes = 0;
        }
        if !pinnedObjectCount.is_null() {
            *pinnedObjectCount = 0;
        }
        if !finalizationPendingCount.is_null() {
            *finalizationPendingCount = 0;
        }
        if !index.is_null() {
            *index = 0;
        }
        if !generation.is_null() {
            *generation = 0;
        }
        if !pauseTimePct.is_null() {
            *pauseTimePct = 0;
        }
        if !isCompaction.is_null() {
            *isCompaction = false;
        }
        if !isConcurrent.is_null() {
            *isConcurrent = false;
        }
        if !genInfoRaw.is_null() {
            *genInfoRaw = 0;
        }
        if !pauseInfoRaw.is_null() {
            *pauseInfoRaw = 0;
        }
    }
}

extern "C" fn get_memory_load(_this: *mut IGCHeapFFI) -> u32 {
    0
}

extern "C" fn get_gc_latency_mode(_this: *mut IGCHeapFFI) -> c_int {
    0
}

extern "C" fn set_gc_latency_mode(_this: *mut IGCHeapFFI, _newLatencyMode: c_int) -> c_int {
    0
}

extern "C" fn get_loh_compaction_mode(_this: *mut IGCHeapFFI) -> c_int {
    0
}

extern "C" fn set_loh_compaction_mode(_this: *mut IGCHeapFFI, _newLOHCompactionMode: c_int) {}

extern "C" fn register_for_full_gc_notification(
    _this: *mut IGCHeapFFI,
    _gen: u32,
    _count: u32,
) -> bool {
    false
}

extern "C" fn cancel_full_gc_notification(_this: *mut IGCHeapFFI) -> bool {
    false
}

extern "C" fn wait_for_full_gc_approach(
    _this: *mut IGCHeapFFI,
    _millisecondsTimeout: c_int,
) -> c_int {
    0
}

extern "C" fn wait_for_full_gc_complete(
    _this: *mut IGCHeapFFI,
    _millisecondsTimeout: c_int,
) -> c_int {
    0
}

extern "C" fn which_generation(_this: *mut IGCHeapFFI, _obj: *mut Object) -> c_uint {
    0
}

extern "C" fn collection_count(
    _this: *mut IGCHeapFFI,
    _generation: c_int,
    _get_bgc_fgc_coutn: c_int,
) -> c_int {
    0
}

extern "C" fn start_no_gc_region(
    _this: *mut IGCHeapFFI,
    _totalSize: u64,
    _lohSizeKnown: bool,
    _lohSize: u64,
    _disallowFullBlockingGC: bool,
) -> c_int {
    0
}

extern "C" fn end_no_gc_region(_this: *mut IGCHeapFFI) -> c_int {
    0
}

extern "C" fn get_total_bytes_in_use(_this: *mut IGCHeapFFI) -> usize {
    0
}

extern "C" fn get_total_allocated_bytes(_this: *mut IGCHeapFFI) -> u64 {
    0
}

extern "C" fn set_finalization_run(_this: *mut IGCHeapFFI, _obj: *mut Object) {}

extern "C" fn register_for_finalization(
    _this: *mut IGCHeapFFI,
    _gen: c_int,
    _obj: *mut Object,
) -> bool {
    false
}

extern "C" fn get_last_gc_percent_time_in_gc(_this: *mut IGCHeapFFI) -> c_int {
    0
}

extern "C" fn get_last_gc_generation_size(_this: *mut IGCHeapFFI, _gen: c_int) -> usize {
    0
}

extern "C" fn is_promoted(_this: *mut IGCHeapFFI, _object: *mut Object) -> bool {
    false
}

extern "C" fn get_condemned_generation(_this: *mut IGCHeapFFI) -> c_uint {
    0
}

extern "C" fn is_gc_in_progress_helper(_this: *mut IGCHeapFFI, _bConsiderGCStart: bool) -> bool {
    false
}

extern "C" fn get_gc_count(_this: *mut IGCHeapFFI) -> c_uint {
    0
}

extern "C" fn is_thread_using_allocation_context_heap(
    _this: *mut IGCHeapFFI,
    _acontext: *mut gc_alloc_context,
    _thread_number: c_int,
) -> bool {
    false
}

extern "C" fn is_ephemeral(_this: *mut IGCHeapFFI, _object: *mut Object) -> bool {
    false
}

extern "C" fn wait_until_gc_complete(_this: *mut IGCHeapFFI, _bConsiderGCStart: bool) -> u32 {
    0
}

extern "C" fn fix_alloc_context(
    _this: *mut IGCHeapFFI,
    _acontext: *mut gc_alloc_context,
    _arg: *mut c_void,
    _heap: *mut c_void,
) {
}

extern "C" fn get_current_obj_size(_this: *mut IGCHeapFFI) -> usize {
    0
}

extern "C" fn set_gc_in_progress(_this: *mut IGCHeapFFI, _fInProgress: bool) {}

extern "C" fn runtime_structures_valid(_this: *mut IGCHeapFFI) -> bool {
    true
}

extern "C" fn set_suspension_pending(_this: *mut IGCHeapFFI, _fSuspensionPending: bool) {}

extern "C" fn set_yield_processor_scaling_factor(
    _this: *mut IGCHeapFFI,
    _yieldProcessorScalingFactor: c_float,
) {
}

extern "C" fn shutdown(_this: *mut IGCHeapFFI) {}

extern "C" fn get_last_gc_start_time(_this: *mut IGCHeapFFI, _generation: c_int) -> usize {
    0
}

extern "C" fn get_last_gc_duration(_this: *mut IGCHeapFFI, _generation: c_int) -> usize {
    0
}

extern "C" fn get_now(_this: *mut IGCHeapFFI) -> usize {
    0
}

extern "C" fn publish_object(_this: *mut IGCHeapFFI, _obj: *mut u8) {}

extern "C" fn set_wait_for_gc_event(_this: *mut IGCHeapFFI) {}

extern "C" fn reset_wait_for_gc_event(_this: *mut IGCHeapFFI) {}

extern "C" fn is_large_object(_this: *mut IGCHeapFFI, _pObj: *mut Object) -> bool {
    false
}

extern "C" fn validate_object_member(_this: *mut IGCHeapFFI, _obj: *mut Object) {}

extern "C" fn next_obj(_this: *mut IGCHeapFFI, _object: *mut Object) -> *mut Object {
    ptr::null_mut()
}

extern "C" fn get_containing_object(
    _this: *mut IGCHeapFFI,
    _pInteriorPtr: *mut c_void,
    _fCollectedGenOnly: bool,
) -> *mut Object {
    ptr::null_mut()
}

extern "C" fn diag_walk_object(
    _this: *mut IGCHeapFFI,
    _obj: *mut Object,
    _fn: walk_fn,
    _context: *mut c_void,
) {
}

extern "C" fn diag_walk_object2(
    _this: *mut IGCHeapFFI,
    _obj: *mut Object,
    _fn: walk_fn2,
    _context: *mut c_void,
) {
}

extern "C" fn diag_walk_heap(
    _this: *mut IGCHeapFFI,
    _fn: walk_fn,
    _context: *mut c_void,
    _gen_number: c_int,
    _walk_large_object_heap_p: bool,
) {
}

extern "C" fn diag_walk_survivors_with_type(
    _this: *mut IGCHeapFFI,
    _gc_context: *mut c_void,
    _fn: record_surv_fn,
    _diag_context: *mut c_void,
    _type: walk_surv_type,
    _gen_number: c_int,
) {
}

extern "C" fn diag_walk_finalize_queue(
    _this: *mut IGCHeapFFI,
    _gc_context: *mut c_void,
    _fn: fq_walk_fn,
) {
}

extern "C" fn diag_scan_finalize_queue(
    _this: *mut IGCHeapFFI,
    _fn: fq_scan_fn,
    _context: *mut crate::interfaces::ScanContext,
) {
}

extern "C" fn diag_scan_handles(
    _this: *mut IGCHeapFFI,
    _fn: handle_scan_fn,
    _gen_number: c_int,
    _context: *mut crate::interfaces::ScanContext,
) {
}

extern "C" fn diag_scan_dependent_handles(
    _this: *mut IGCHeapFFI,
    _fn: handle_scan_fn,
    _gen_number: c_int,
    _context: *mut crate::interfaces::ScanContext,
) {
}

extern "C" fn diag_descr_generations(
    _this: *mut IGCHeapFFI,
    _fn: gen_walk_fn,
    _context: *mut c_void,
) {
}

extern "C" fn diag_trace_gc_segments(_this: *mut IGCHeapFFI) {}

extern "C" fn diag_get_gc_settings(_this: *mut IGCHeapFFI, _settings: *mut EtwGCSettingsInfo) {}

extern "C" fn stress_heap(_this: *mut IGCHeapFFI, _acontext: *mut gc_alloc_context) -> bool {
    false
}

extern "C" fn register_frozen_segment(
    _this: *mut IGCHeapFFI,
    pseginfo: *mut segment_info,
) -> segment_handle {
    log!("RegisterFrozenSegment");
    pseginfo
}

extern "C" fn unregister_frozen_segment(_this: *mut IGCHeapFFI, _seg: segment_handle) {}

extern "C" fn is_in_frozen_segment(_this: *mut IGCHeapFFI, _object: *mut Object) -> bool {
    log!("IsInFrozenSegment");
    false
}

extern "C" fn control_events(
    _this: *mut IGCHeapFFI,
    _keyword: GCEventKeyword,
    _level: GCEventLevel,
) {
    log!("ControlEvents");
}

extern "C" fn control_private_events(
    _this: *mut IGCHeapFFI,
    _keyword: GCEventKeyword,
    _level: GCEventLevel,
) {
    log!("ControlPrivateEvents");
}

extern "C" fn get_generation_with_range(
    _this: *mut IGCHeapFFI,
    _object: *mut Object,
    _ppStart: *mut *mut u8,
    _ppAllocated: *mut *mut u8,
    _ppReserved: *mut *mut u8,
) -> c_uint {
    log!("GetGenerationWithRange");
    0
}

extern "C" fn get_total_pause_duration(_this: *mut IGCHeapFFI) -> i64 {
    log!("GetTotalPauseDuration");
    0
}
extern "C" fn enum_configuration_values(
    _this: *mut IGCHeapFFI,
    _context: *mut c_void,
    _configurationValueFunc: ConfigurationValueFunc,
) {
    log!("EnumConfigurationValues");
}
extern "C" fn update_frozen_segment(
    _this: *mut IGCHeapFFI,
    _seg: segment_handle,
    _allocated: *mut u8,
    _committed: *mut u8,
) {
}
extern "C" fn refresh_memory_limit(_this: *mut IGCHeapFFI) -> c_int {
    log!("RefreshMemoryLimit");
    0
}

extern "C" fn enables_no_gc_region_callback_status(
    _this: *mut IGCHeapFFI,
    _callback: *mut NoGCRegionCallbackFinalizerWorkItem,
    _callback_threshold: u64,
) -> enable_no_gc_region_callback_status {
    log!("EnableNoGcRegionCallbackStatus");
    enable_no_gc_region_callback_status::succeed
}

extern "C" fn get_extra_work_for_finalization(_this: *mut IGCHeapFFI) -> *mut FinalizerWorkItem {
    log!("GetExtraWorkForFinalization");
    ptr::null_mut()
}
extern "C" fn get_generation_budget(_this: *mut IGCHeapFFI, _generation: c_int) -> u64 {
    log!("GetGenerationBudget");
    0
}
extern "C" fn get_loh_threshold(_this: *mut IGCHeapFFI) -> usize {
    log!("GetLohThreshold");
    0
}

extern "C" fn diag_walk_heap_with_ac_handling(
    _this: *mut IGCHeapFFI,
    _fn: walk_fn,
    _context: *mut c_void,
    _gen_number: c_int,
    _walk_large_object_heap_p: bool,
) {
}

static GCHEAP_VTABLE: IGCHeapVTable = IGCHeapVTable {
    Initialize: heap_initialize,
    Alloc: heap_alloc,
    GarbageCollect: heap_garbage_collect,
    IsValidSegmentSize: is_valid_segment_size,
    IsValidGen0MaxSize: is_valid_gen0_max_size,
    GetValidSegmentSize: get_valid_segment_size,
    SetReservedVMLimit: set_reserved_vm_limit,
    WaitUntilConcurrentGCComplete: wait_until_concurrent_gc_complete,
    IsConcurrentGCInProgress: is_concurrent_gc_in_progress,
    TemporaryEnableConcurrentGC: temporary_enable_concurrent_gc,
    TemporaryDisableConcurrentGC: temporary_disable_concurrent_gc,
    IsConcurrentGCEnabled: is_concurrent_gc_enabled,
    GetMaxGeneration: get_max_generation,
    WhichGeneration: which_generation,
    CollectionCount: collection_count,
    IsPromoted: is_promoted,
    IsHeapPointer: is_heap_pointer,
    GetGcCount: get_gc_count,
    WaitUntilConcurrentGCCompleteAsync: wait_until_concurrent_gc_complete_async,
    GetNumberOfFinalizable: get_number_of_finalizable,
    GetNextFinalizable: get_next_finalizable,
    GetMemoryInfo: get_memory_info,
    GetMemoryLoad: get_memory_load,
    GetGcLatencyMode: get_gc_latency_mode,
    SetGcLatencyMode: set_gc_latency_mode,
    GetLOHCompactionMode: get_loh_compaction_mode,
    SetLOHCompactionMode: set_loh_compaction_mode,
    RegisterForFullGCNotification: register_for_full_gc_notification,
    CancelFullGCNotification: cancel_full_gc_notification,
    WaitForFullGCApproach: wait_for_full_gc_approach,
    WaitForFullGCComplete: wait_for_full_gc_complete,
    StartNoGCRegion: start_no_gc_region,
    EndNoGCRegion: end_no_gc_region,
    GetTotalBytesInUse: get_total_bytes_in_use,
    GetTotalAllocatedBytes: get_total_allocated_bytes,
    SetFinalizationRun: set_finalization_run,
    RegisterForFinalization: register_for_finalization,
    GetLastGCPercentTimeInGC: get_last_gc_percent_time_in_gc,
    GetLastGCGenerationSize: get_last_gc_generation_size,
    GetCondemnedGeneration: get_condemned_generation,
    IsGCInProgressHelper: is_gc_in_progress_helper,
    IsThreadUsingAllocationContextHeap: is_thread_using_allocation_context_heap,
    IsEphemeral: is_ephemeral,
    WaitUntilGCComplete: wait_until_gc_complete,
    FixAllocContext: fix_alloc_context,
    GetCurrentObjSize: get_current_obj_size,
    SetGCInProgress: set_gc_in_progress,
    RuntimeStructuresValid: runtime_structures_valid,
    SetSuspensionPending: set_suspension_pending,
    SetYieldProcessorScalingFactor: set_yield_processor_scaling_factor,
    Shutdown: shutdown,
    GetLastGCStartTime: get_last_gc_start_time,
    GetLastGCDuration: get_last_gc_duration,
    GetNow: get_now,
    PublishObject: publish_object,
    SetWaitForGCEvent: set_wait_for_gc_event,
    ResetWaitForGCEvent: reset_wait_for_gc_event,
    IsLargeObject: is_large_object,
    ValidateObjectMember: validate_object_member,
    NextObj: next_obj,
    GetContainingObject: get_containing_object,
    DiagWalkObject: diag_walk_object,
    DiagWalkObject2: diag_walk_object2,
    DiagWalkHeap: diag_walk_heap,
    DiagWalkSurvivorsWithType: diag_walk_survivors_with_type,
    DiagWalkFinalizeQueue: diag_walk_finalize_queue,
    DiagScanFinalizeQueue: diag_scan_finalize_queue,
    DiagScanHandles: diag_scan_handles,
    DiagScanDependentHandles: diag_scan_dependent_handles,
    DiagDescrGenerations: diag_descr_generations,
    DiagTraceGCSegments: diag_trace_gc_segments,
    DiagGetGCSettings: diag_get_gc_settings,
    StressHeap: stress_heap,
    RegisterFrozenSegment: register_frozen_segment,
    UnregisterFrozenSegment: unregister_frozen_segment,
    IsInFrozenSegment: is_in_frozen_segment,
    ControlEvents: control_events,
    ControlPrivateEvents: control_private_events,
    GetGenerationWithRange: get_generation_with_range,
    GetTotalPauseDuration: get_total_pause_duration,
    EnumerateConfigurationValues: enum_configuration_values,
    UpdateFrozenSegment: update_frozen_segment,
    RefreshMemoryLimit: refresh_memory_limit,
    EnableNoGCRegionCallback: enables_no_gc_region_callback_status,
    GetExtraWorkForFinalization: get_extra_work_for_finalization,
    GetGenerationBudget: get_generation_budget,
    GetLOHThreshold: get_loh_threshold,
    DiagWalkHeapWithACHandling: diag_walk_heap_with_ac_handling,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn allocation_context() -> gc_alloc_context {
        gc_alloc_context {
            alloc_ptr: ptr::null_mut(),
            alloc_limit: ptr::null_mut(),
            alloc_bytes: 0,
            alloc_bytes_uoh: 0,
            gc_reserved_1: ptr::null_mut(),
            gc_reserved_2: ptr::null_mut(),
            alloc_count: 0,
        }
    }

    #[test]
    fn allocation_refills_an_empty_context_and_aligns_the_object() {
        let mut arena = vec![u64::MAX; REFILL_CHUNK_BYTES / std::mem::size_of::<u64>()];
        let arena_start = arena.as_mut_ptr().cast::<u8>();
        let arena_end = unsafe { arena_start.add(REFILL_CHUNK_BYTES) };
        let mut heap = MyGCHeap::new(ptr::null_mut());
        heap.heap_start = arena_start;
        heap.next_alloc_ptr.store(
            first_object_in_arena(arena_start).unwrap(),
            Ordering::Release,
        );
        heap.alloc_limit = arena_end;
        let mut context = allocation_context();

        let first = heap.alloc_impl(&mut context, 24, 0);
        let second = heap.alloc_impl(&mut context, 24, 0);

        assert!(!first.is_null());
        assert!(!second.is_null());
        assert_eq!((first as usize) & (OBJECT_ALIGNMENT - 1), 0);
        assert_eq!(second as usize - first as usize, 24);
        assert!(context.alloc_ptr > second.cast::<u8>());
        assert_eq!(context.alloc_limit, arena_end);
    }

    #[test]
    fn allocation_rejects_sizes_that_overflow() {
        let heap = MyGCHeap::new(ptr::null_mut());
        let mut context = allocation_context();

        assert!(heap.alloc_impl(&mut context, usize::MAX, 0).is_null());
    }

    #[test]
    fn heap_pointer_check_rejects_addresses_outside_the_arena() {
        let mut arena = [0_u64; 8];
        let arena_start = arena.as_mut_ptr().cast::<u8>();
        let mut heap = MyGCHeap::new(ptr::null_mut());
        heap.heap_start = arena_start;
        heap.next_alloc_ptr
            .store(unsafe { arena_start.add(32) }, Ordering::Release);
        heap.alloc_limit = unsafe { arena_start.add(64) };
        let heap_ffi = &mut heap.ffi as *mut IGCHeapFFI;

        let inside = unsafe { arena_start.add(8) }.cast::<c_void>();
        let outside = unsafe { arena_start.add(48) }.cast::<c_void>();

        assert!(is_heap_pointer(heap_ffi, inside, true));
        assert!(!is_heap_pointer(heap_ffi, outside, true));
        assert!(!is_heap_pointer(heap_ffi, ptr::null_mut(), false));
    }
}
