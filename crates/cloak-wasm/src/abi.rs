//! Raw WebAssembly exports. The only `unsafe` code in the workspace.
//!
//! Protocol (see `ui/engine.js`):
//! 1. `ptr = cloak_alloc(len)`, copy the UTF-8 JSON request into memory.
//! 2. `packed = cloak_call(ptr, len)`; `cloak_free(ptr, len)`.
//! 3. Response at `packed >> 32`, length `packed & 0xffff_ffff`; read it,
//!    then `cloak_free(response_ptr, response_len)`.
#![allow(unsafe_code)]

#[unsafe(no_mangle)]
pub extern "C" fn cloak_alloc(len: usize) -> *mut u8 {
    let mut buffer = Vec::<u8>::with_capacity(len);
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}

/// # Safety
/// `ptr` and `capacity` must come from `cloak_alloc` or a `cloak_call` result,
/// and each buffer must be freed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cloak_free(ptr: *mut u8, capacity: usize) {
    // SAFETY: guaranteed by the caller per the function contract.
    drop(unsafe { Vec::from_raw_parts(ptr, 0, capacity) });
}

/// # Safety
/// `ptr..ptr + len` must be a live allocation from `cloak_alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cloak_call(ptr: *const u8, len: usize) -> u64 {
    // SAFETY: guaranteed by the caller per the function contract.
    let request = unsafe { std::slice::from_raw_parts(ptr, len) };
    let response = crate::call(request).into_boxed_slice();
    let len = response.len();
    let ptr = Box::into_raw(response).cast::<u8>();
    ((ptr as usize as u64) << 32) | len as u64
}
