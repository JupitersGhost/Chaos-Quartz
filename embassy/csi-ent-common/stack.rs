//! Main-stack high-water mark (v6). At boot, after the scheduler is up, the unused part of the
//! main stack is painted with a pattern; `lowest_free()` later finds the lowest word that was
//! overwritten, so it is the least free stack seen since boot, in bytes. The Embassy executor,
//! every async task and the interrupt handlers run on this stack. The bottom 256 bytes are
//! never painted or scanned: they hold esp-rtos's stack guard word.
use core::sync::atomic::{AtomicU32, Ordering};

const PAINT: u32 = 0x5AC3_A53C;
const SKIP: usize = 256;
/// Keep this much below the current stack pointer unpainted while painting.
const HEADROOM: usize = 512;
static LOW: AtomicU32 = AtomicU32::new(u32::MAX);

unsafe extern "C" {
    static _stack_end_cpu0: u32; // lowest address of the main stack
    static _stack_start_cpu0: u32; // highest address
}

fn bottom() -> usize {
    (&raw const _stack_end_cpu0) as usize
}
fn top() -> usize {
    (&raw const _stack_start_cpu0) as usize
}
#[inline(always)]
fn sp() -> usize {
    let probe = 0u8;
    (&raw const probe) as usize
}

/// Size of the main stack in bytes.
pub fn size() -> u32 {
    (top() - bottom()) as u32
}

/// Paint once, early in main (call it from main, not from a task with its own stack).
pub fn paint() {
    let lo = (bottom() + SKIP + 3) & !3;
    let hi = sp().saturating_sub(HEADROOM) & !3;
    let mut p = lo;
    while p < hi {
        unsafe { core::ptr::write_volatile(p as *mut u32, PAINT) };
        p += 4;
    }
}

/// Least free main stack seen since boot, in bytes (from the bottom up to the first
/// overwritten word). Cheap enough for once a second: it stops at the first used word.
pub fn lowest_free() -> u32 {
    let lo = (bottom() + SKIP + 3) & !3;
    let hi = top();
    let mut p = lo;
    while p < hi && unsafe { core::ptr::read_volatile(p as *const u32) } == PAINT {
        p += 4;
    }
    let free = (p - bottom()) as u32;
    LOW.fetch_min(free, Ordering::Relaxed);
    LOW.load(Ordering::Relaxed)
}
