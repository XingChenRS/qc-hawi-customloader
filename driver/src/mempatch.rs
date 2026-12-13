#![no_main]
#![no_std]

extern crate alloc;

use alloc::format;
use core::arch::asm;
use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams, Tpl};
use uefi::prelude::*;
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{CStr16, Guid, Handle, Status, cstr16, guid};
use uefi_raw::Boolean;
use uefi_raw::protocol::device_path::DevicePathProtocol as RawDevicePath;
use uefi_raw::table::boot::BootServices as RawBootServices;

type LoadImageFn = unsafe extern "efiapi" fn(
    boot_policy: Boolean,
    parent_image_handle: *mut c_void,
    device_path: *const RawDevicePath,
    source_buffer: *const u8,
    source_size: usize,
    image_handle: *mut *mut c_void,
) -> Status;

type StartImageFn = unsafe extern "efiapi" fn(
    image_handle: *mut c_void,
    exit_data_size: *mut usize,
    exit_data: *mut *mut u16,
) -> Status;

const LOG_PATH: &CStr16 = cstr16!(r"\MEMPATCH.LOG");

// The LinuxLoader is located at runtime: no fixed address is compiled in. The common
// AvbSlotVerify wrapper is found by an instruction signature inside its .text, and two
// words are rewritten so verification always succeeds without unlocking the device.
const SIG_WINDOW: usize = 0x400;

// Word shapes the locator and patcher accept. Each site tolerates its stock encoding or
// the value this driver already wrote, so a partially or fully patched image is found
// again and left alone instead of being refused or patched twice.
const ALLOW_STOCK: u32 = 0x1200_0000; // and wRd, wRn, #1  (imms = immr = N = 0)
const MOVZ_W_BASE: u32 = 0x5280_0000; // movz wRd, #imm16 (hw = 0)
const ALLOW_PATCHED: u32 = 0x5280_0020; // movz wRd, #1 -> mov wRd, #1
const RET_MASK: u32 = 0xFFE0_FFFF; // mov w0, wN  (orr w0, wzr, wN), Rm in bits 16..20
const RET_STOCK: u32 = 0x2A00_03E0;
const RET_DONE: u32 = 0x5280_0000; // mov w0, #0

// Dynamic locator for the common Qcom AvbSlotVerify wrapper. The three anchors are
// the allow-bit extraction (and wRd,wRn,#1), the AVB result mask (mov w8,#1;
// mov w9,#0x39) and the standard epilogue (mov w0,wN; add sp; bl; ldp; autiasp; ret).
// A window must contain the mask pair and exactly one epilogue; the whole .text must
// yield exactly one such allow site. Any other outcome refuses to patch.
// The allow word is matched in its stock form or already replaced by `mov wRd,#1`, and
// the epilogue in its stock form or already replaced by `mov w0,#0`, so re-running on a
// patched image finds the same two sites again instead of refusing.

enum SigMatch {
    Found(usize, usize),
    Missing,
    Ambiguous,
}

#[inline]
fn sig_word(text: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([
        text[i * 4],
        text[i * 4 + 1],
        text[i * 4 + 2],
        text[i * 4 + 3],
    ])
}

/// Stock allow site: `and wRd, wRn, #1`.
#[inline]
fn is_stock_allow(word: u32) -> bool {
    (word & 0xFFFF_FC00) == ALLOW_STOCK
}

/// Already patched allow site: `mov wRd, #1` where `and wRd, wRn, #1` used to be.
#[inline]
fn is_patched_allow(word: u32) -> bool {
    (word & 0xFFE0_0000) == MOVZ_W_BASE && (word >> 5) & 0xFFFF == 1
}

/// Return site: stock `mov w0, wN`, or the `mov w0, #0` this driver writes there.
#[inline]
fn is_return_word(w: u32) -> bool {
    (w & RET_MASK) == RET_STOCK || w == RET_DONE
}

fn sig_is_epilogue(text: &[u8], j: usize, words: usize) -> bool {
    if j + 7 >= words {
        return false;
    }
    if !is_return_word(sig_word(text, j)) {
        return false;
    }
    if (sig_word(text, j + 1) & 0xFFC0_03FF) != 0x9100_03FF {
        return false;
    }
    if (sig_word(text, j + 2) & 0xFC00_0000) != 0x9400_0000 {
        return false;
    }
    if (sig_word(text, j + 3) & 0xFFC0_7FFF) != 0xA8C0_7BFD {
        return false;
    }
    let mut k = j + 4;
    while k + 1 < words && k <= j + 8 {
        if sig_word(text, k) == 0xD503_23BF && sig_word(text, k + 1) == 0xD65F_03C0 {
            return true;
        }
        k += 1;
    }
    false
}

/// Scan for allow sites of one kind. With `patched = false` the candidate is the stock
/// `and wRd,wRn,#1`; with `patched = true` it is the `mov wRd,#1` this driver writes,
/// and the AVB result mask must come after it (in the wrapper the allow site always
/// precedes the mask pair).
fn locate_allow(text: &[u8], patched: bool) -> SigMatch {
    let words = text.len() / 4;
    if words < 16 {
        return SigMatch::Missing;
    }
    let mut found: Option<(usize, usize)> = None;
    let mut count = 0usize;
    for i in 0..words {
        let word = sig_word(text, i);
        if if patched {
            !is_patched_allow(word)
        } else {
            !is_stock_allow(word)
        } {
            continue;
        }
        let lo = i.saturating_sub(SIG_WINDOW / 4);
        let hi = (i + SIG_WINDOW / 4).min(words.saturating_sub(1));
        let mut mask_hits = 0usize;
        let mut epi_hits = 0usize;
        let mut epi = 0usize;
        for j in lo..=hi {
            if j + 1 < words
                && sig_word(text, j) == 0x5280_0028
                && sig_word(text, j + 1) == 0x5280_0729
                && !(patched && j <= i)
            {
                mask_hits += 1;
            }
            if sig_is_epilogue(text, j, words) {
                epi_hits += 1;
                epi = j;
            }
        }
        if mask_hits >= 1 && epi_hits == 1 {
            count += 1;
            found = Some((i * 4, epi * 4));
        }
    }
    if count == 1 {
        match found {
            Some((a, e)) => SigMatch::Found(a, e),
            None => SigMatch::Missing,
        }
    } else if count == 0 {
        SigMatch::Missing
    } else {
        SigMatch::Ambiguous
    }
}

/// Stock wrapper first; if the allow word already carries our patch (e.g. the previous
/// attempt wrote it and then failed on the return word), fall back to the patched form
/// so the same two sites are found again and only the missing write is applied.
fn find_signature(text: &[u8]) -> SigMatch {
    match locate_allow(text, false) {
        SigMatch::Missing => locate_allow(text, true),
        other => other,
    }
}

unsafe fn sig_read_u16(base: usize, off: usize, size: usize) -> Option<u16> {
    if off.checked_add(2)? > size {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned((base + off) as *const u16) })
}

unsafe fn sig_read_u32(base: usize, off: usize, size: usize) -> Option<u32> {
    if off.checked_add(4)? > size {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned((base + off) as *const u32) })
}

unsafe fn find_text_section(base: usize, size: usize) -> Option<(usize, usize)> {
    if unsafe { sig_read_u16(base, 0, size)? } != 0x5A4D {
        return None;
    }
    let e_lfanew = unsafe { sig_read_u32(base, 0x3C, size)? } as usize;
    if unsafe { sig_read_u32(base, e_lfanew, size)? } != 0x0000_4550 {
        return None;
    }
    if unsafe { sig_read_u16(base, e_lfanew + 4, size)? } != 0xAA64 {
        return None;
    }
    let nsec = unsafe { sig_read_u16(base, e_lfanew + 6, size)? } as usize;
    let opt_size = unsafe { sig_read_u16(base, e_lfanew + 20, size)? } as usize;
    let opt = e_lfanew + 24;
    if unsafe { sig_read_u16(base, opt, size)? } != 0x20B {
        return None;
    }
    let mut size_of_image = unsafe { sig_read_u32(base, opt + 56, size)? } as usize;
    if size_of_image == 0 {
        size_of_image = size;
    }
    let sec = opt + opt_size;
    let mut fallback = None;
    for i in 0..nsec {
        let s = sec + i * 40;
        if s + 8 > size {
            return None;
        }
        let name = unsafe { core::slice::from_raw_parts((base + s) as *const u8, 8) };
        let vsize = unsafe { sig_read_u32(base, s + 8, size)? } as usize;
        let va = unsafe { sig_read_u32(base, s + 12, size)? } as usize;
        let raw_size = unsafe { sig_read_u32(base, s + 16, size)? } as usize;
        let chars = unsafe { sig_read_u32(base, s + 36, size)? };
        let len = vsize.max(raw_size);
        if len == 0 || va >= size || va >= size_of_image {
            continue;
        }
        let len = len.min(size_of_image - va).min(size - va);
        if name.starts_with(b".text") {
            return Some((va, len));
        }
        if chars & 0x2000_0000 != 0 && fallback.is_none() {
            fallback = Some((va, len));
        }
    }
    fallback
}

// UEFI 2.10 EFI_MEMORY_ATTRIBUTE_PROTOCOL
const EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID: Guid = guid!("f4560cf6-40ec-4b4a-a192-bf1d57d0b189");
const EFI_MEMORY_RO: u64 = 0x0000_0000_0002_0000;

#[repr(C)]
struct EfiMemoryAttributeProtocol {
    get_memory_attributes: unsafe extern "efiapi" fn(
        this: *mut EfiMemoryAttributeProtocol,
        base_address: u64,
        length: u64,
        attributes: *mut u64,
    ) -> Status,
    set_memory_attributes: unsafe extern "efiapi" fn(
        this: *mut EfiMemoryAttributeProtocol,
        base_address: u64,
        length: u64,
        attributes: u64,
    ) -> Status,
    clear_memory_attributes: unsafe extern "efiapi" fn(
        this: *mut EfiMemoryAttributeProtocol,
        base_address: u64,
        length: u64,
        attributes: u64,
    ) -> Status,
}

static ORIG_LOAD_IMAGE: AtomicUsize = AtomicUsize::new(0);
static ORIG_START_IMAGE: AtomicUsize = AtomicUsize::new(0);
static BOOT_SERVICES_PTR: AtomicUsize = AtomicUsize::new(0);
static DRV_IMAGE_HANDLE: AtomicUsize = AtomicUsize::new(0);
static QMCS_DEV_HANDLE: AtomicUsize = AtomicUsize::new(0);
static LOAD_SEQ: AtomicUsize = AtomicUsize::new(0);
static START_SEQ: AtomicUsize = AtomicUsize::new(0);
static PATCHED_BASE: AtomicUsize = AtomicUsize::new(0);
static PATCH_APPLIED: AtomicBool = AtomicBool::new(false);
static IN_HOOK: AtomicBool = AtomicBool::new(false);
static SIG_ALLOW_RVA: AtomicUsize = AtomicUsize::new(0);
static SIG_RET_RVA: AtomicUsize = AtomicUsize::new(0);


fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn looks_like_linuxloader(view: &[u8]) -> bool {
    // Machine-agnostic: every Qcom LinuxLoader with libavb carries both strings.
    find_bytes(view, b" androidboot.verifiedbootstate=").is_some()
        && find_bytes(view, b"AvbSlotVerify").is_some()
}

#[inline(always)]
unsafe fn flush_icache_range(addr: usize, len: usize) {
    let start = addr & !63usize;
    let end = (addr + len + 63) & !63usize;
    let mut cur = start;
    while cur < end {
        unsafe {
            asm!("dc cvau, {0}", in(reg) cur, options(nostack, preserves_flags));
        }
        cur += 64;
    }
    unsafe {
        asm!(
            "dsb ish",
            "ic iallu",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
}

unsafe fn update_bs_crc32(bt: *mut RawBootServices) {
    unsafe {
        (*bt).header.crc = 0;
        let mut crc: u32 = 0;
        let _ = ((*bt).calculate_crc32)(
            bt as *const c_void,
            (*bt).header.size as usize,
            &mut crc,
        );
        (*bt).header.crc = crc;
    }
}

unsafe fn restore_load_hook() {
    let bt_addr = BOOT_SERVICES_PTR.load(Ordering::Acquire);
    let orig_load = ORIG_LOAD_IMAGE.load(Ordering::Acquire);
    if bt_addr == 0 || orig_load == 0 {
        return;
    }
    let bt = bt_addr as *mut RawBootServices;
    unsafe {
        let tpl = ((*bt).raise_tpl)(Tpl::HIGH_LEVEL);
        (*bt).load_image = core::mem::transmute::<usize, LoadImageFn>(orig_load);
        update_bs_crc32(bt);
        ((*bt).restore_tpl)(tpl);
    }
}

unsafe fn restore_all_hooks() {
    let bt_addr = BOOT_SERVICES_PTR.load(Ordering::Acquire);
    let orig_load = ORIG_LOAD_IMAGE.load(Ordering::Acquire);
    let orig_start = ORIG_START_IMAGE.load(Ordering::Acquire);
    if bt_addr == 0 || orig_load == 0 || orig_start == 0 {
        return;
    }
    let bt = bt_addr as *mut RawBootServices;
    unsafe {
        let tpl = ((*bt).raise_tpl)(Tpl::HIGH_LEVEL);
        (*bt).load_image = core::mem::transmute::<usize, LoadImageFn>(orig_load);
        (*bt).start_image = core::mem::transmute::<usize, StartImageFn>(orig_start);
        update_bs_crc32(bt);
        ((*bt).restore_tpl)(tpl);
    }
}

/// Write/append ASCII bytes to `\MEMPATCH.LOG` on qmcs and immediately flush + close.
fn log_to_qmcs(text: &str, truncate: bool) {
    let Some(agent) = (unsafe { Handle::from_ptr(DRV_IMAGE_HANDLE.load(Ordering::Acquire) as *mut c_void) }) else {
        return;
    };
    let Some(dev) = (unsafe { Handle::from_ptr(QMCS_DEV_HANDLE.load(Ordering::Acquire) as *mut c_void) }) else {
        return;
    };

    let Ok(mut sfs) = (unsafe {
        boot::open_protocol::<SimpleFileSystem>(
            OpenProtocolParams {
                handle: dev,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }) else {
        return;
    };

    let Ok(mut root) = sfs.open_volume() else {
        return;
    };

    if truncate {
        if let Ok(existing) = root.open(LOG_PATH, FileMode::ReadWrite, FileAttribute::empty()) {
            let _ = existing.delete();
        }
    }

    let Ok(handle) = root.open(LOG_PATH, FileMode::CreateReadWrite, FileAttribute::empty()) else {
        return;
    };

    if let Some(mut reg) = handle.into_regular_file() {
        if !truncate {
            let _ = reg.set_position(u64::MAX);
        }
        let _ = reg.write(text.as_bytes());
        let _ = reg.flush();
    }
    let _ = root.flush();
}

unsafe fn locate_mem_attr(bt: *mut RawBootServices) -> Option<*mut EfiMemoryAttributeProtocol> {
    let mut proto: *mut c_void = core::ptr::null_mut();
    let st = unsafe {
        ((*bt).locate_protocol)(
            &EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID,
            core::ptr::null_mut(),
            &mut proto,
        )
    };
    if st == Status::SUCCESS && !proto.is_null() {
        Some(proto as *mut EfiMemoryAttributeProtocol)
    } else {
        None
    }
}

/// Patch one 32-bit code word, clearing EFI_MEMORY_RO on its page for the write and
/// restoring the attribute afterwards. Returns Ok((changed, attrs)).
unsafe fn patch_code_word(
    proto: *mut EfiMemoryAttributeProtocol,
    base: usize,
    size: usize,
    rva: usize,
    expected: u32,
    replacement: u32,
) -> Result<(bool, u64), &'static str> {
    if rva.checked_add(4).is_none_or(|end| end > size) {
        return Err("RVA_OOB");
    }
    let addr = base + rva;
    let slot = addr as *mut u32;
    let cur = unsafe { core::ptr::read_volatile(slot) };
    if cur == replacement {
        return Ok((false, 0));
    }
    if cur != expected {
        return Err("FP_MISMATCH");
    }

    let page_start = (addr & !0xFFFusize) as u64;
    let page_end = ((addr + 4 + 0xFFFusize) & !0xFFFusize) as u64;
    let page_len = page_end - page_start;
    let mut attrs: u64 = 0;
    let st = unsafe { ((*proto).get_memory_attributes)(proto, page_start, page_len, &mut attrs) };
    if st != Status::SUCCESS {
        return Err("GET_ATTR");
    }
    let was_ro = (attrs & EFI_MEMORY_RO) != 0;
    if was_ro {
        let st = unsafe {
            ((*proto).clear_memory_attributes)(proto, page_start, page_len, EFI_MEMORY_RO)
        };
        if st != Status::SUCCESS {
            return Err("CLR_RO");
        }
    }

    unsafe { core::ptr::write_volatile(slot, replacement) };
    unsafe { flush_icache_range(addr, 4) };
    let ok = unsafe { core::ptr::read_volatile(slot) == replacement };

    if was_ro {
        let _ = unsafe {
            ((*proto).set_memory_attributes)(proto, page_start, page_len, EFI_MEMORY_RO)
        };
    }
    if !ok {
        return Err("VERIFY");
    }
    Ok((true, attrs))
}

unsafe fn apply_signature_patches(
    bt: *mut RawBootServices,
    base: usize,
    size: usize,
) -> (&'static str, u32, u64) {
    let Some((text_rva, text_len)) = (unsafe { find_text_section(base, size) }) else {
        return ("PE_PARSE", 0, 0);
    };
    let text = unsafe { core::slice::from_raw_parts((base + text_rva) as *const u8, text_len) };
    let (allow_off, ret_off) = match find_signature(text) {
        SigMatch::Found(a, r) => (a, r),
        SigMatch::Missing => return ("SIG_NO_MATCH", 0, 0),
        SigMatch::Ambiguous => return ("SIG_AMBIGUOUS", 0, 0),
    };
    let allow_rva = text_rva + allow_off;
    let ret_rva = text_rva + ret_off;
    if allow_rva.checked_add(4).is_none_or(|e| e > size)
        || ret_rva.checked_add(4).is_none_or(|e| e > size)
    {
        return ("RVA_OOB", 0, 0);
    }
    let allow_orig = unsafe { core::ptr::read_volatile((base + allow_rva) as *const u32) };
    let ret_orig = unsafe { core::ptr::read_volatile((base + ret_rva) as *const u32) };
    if !(is_stock_allow(allow_orig) || is_patched_allow(allow_orig))
        || !is_return_word(ret_orig)
    {
        return ("FP_MISMATCH", 0, 0);
    }
    // `and wRd,wRn,#1` becomes `mov wRd,#1`; an already patched word is left as it is.
    let allow_new = if is_stock_allow(allow_orig) {
        ALLOW_PATCHED | (allow_orig & 0x1F)
    } else {
        allow_orig
    };
    let ret_new = RET_DONE;
    let Some(proto) = (unsafe { locate_mem_attr(bt) }) else {
        return ("NO_MEMATTR", 0, 0);
    };
    let mut changed = 0u32;
    let mut attrs_seen = 0u64;
    match unsafe { patch_code_word(proto, base, size, allow_rva, allow_orig, allow_new) } {
        Ok((true, attrs)) => {
            changed += 1;
            attrs_seen = attrs;
        }
        Ok((false, _)) => {}
        Err(e) => return (e, changed, attrs_seen),
    }
    match unsafe { patch_code_word(proto, base, size, ret_rva, ret_orig, ret_new) } {
        Ok((true, attrs)) => {
            changed += 1;
            attrs_seen = attrs;
        }
        Ok((false, _)) => {}
        Err(e) => return (e, changed, attrs_seen),
    }
    SIG_ALLOW_RVA.store(allow_rva, Ordering::Release);
    SIG_RET_RVA.store(ret_rva, Ordering::Release);
    ("OK", changed, attrs_seen)
}

const LL_SIZE_MIN: usize = 0x20000;
const LL_SIZE_MAX: usize = 0x800000;

// Optional Honor-specific runtime extensions (all fail-closed on non-Honor images)
// plus read-only device_info magic/unlock observation logged to \MEMPATCH.LOG.
static UNLOCK_OK: AtomicBool = AtomicBool::new(false);
static UNLOCK_RVA_LAST: AtomicUsize = AtomicUsize::new(0);
const HONOR_DEVICE_INFO_RVA: usize = 0x2326D0;
const HONOR_DEVICE_INFO_MAGIC: &[u8; 13] = b"ANDROID-BOOT!";

unsafe fn peek_u32_rva(base: usize, size: usize, rva: usize) -> Option<u32> {
    if rva == 0 || rva.checked_add(4).is_none_or(|e| e > size) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned((base + rva) as *const u32) })
}

unsafe fn device_info_unlock(base: usize, size: usize) -> Option<u8> {
    let off = HONOR_DEVICE_INFO_RVA;
    if off.checked_add(0xE).is_none_or(|e| e > size) {
        return None;
    }
    let p = (base + off) as *const u8;
    let magic = unsafe { core::slice::from_raw_parts(p, 13) };
    if magic != HONOR_DEVICE_INFO_MAGIC {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(p.add(0xD)) })
}

// Honor oeminfo decision function (sub_22274): locate it by the item-130 read
// (`mov w0,#0x82; mov w2,#0x180`) followed by the error check and cache flag.
// This signature is unique in the Honor LinuxLoader .text; the function start is
// found by scanning back to `paciasp; sub sp,sp,#imm`. This avoids hard-coding the
// image size or RVA, so the same target can follow Honor firmware revisions.
const HONOR_OEMINFO_SIG: [u32; 5] = [
    0x5280_1040, // mov w0, #0x82  (oeminfo item 130)
    0x5280_3002, // mov w2, #0x180 (384 bytes)
    0x9400_0000, // bl             (masked)
    0x37F8_0000, // tbnz w0, #0x1f (masked)
    0x5280_0028, // mov w8, #1
];
const HONOR_OEMINFO_MASK: [u32; 5] = [
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFC00_0000,
    0xFFF8_001F,
    0xFFFF_FFFF,
];
const HONOR_UNLOCK_PATCH0: u32 = 0x5280_0020; // mov w0, #1
const HONOR_UNLOCK_PATCH1: u32 = 0xD65F_03C0; // ret
const AARCH64_PACIASP: u32 = 0xD503_233F;
const AARCH64_SUB_SP_MASK: u32 = 0xFFC0_03FF;
const AARCH64_SUB_SP_BASE: u32 = 0xD100_03FF;
const HONOR_PROLOGUE_SCAN: usize = 0x100;

// Fourth patch, same site: on the init_boot hash-failure path libavb builds
// "%a verify hash fail", calls the BootDetector notifier and returns 6. The
// AVB wrapper rejects >5 at `CMP w25,#5; B.HI`, so the existing return patch
// is bypassed. Map the local code 6 -> 3 (verification error, allowed by the
// 0x39 mask) and NOP the BootDetector call. The 4-word call-site pattern is
// unique in .text on the stock image; the MOV W27,#6 is unique in a 0x80
// window before it. Both words are matched in stock or already-patched form.
const BD_MOV_W0_WZR: u32 = 0x2A1F_03E0;
const BD_SUB_W8_W27_3: u32 = 0x5100_0F68;
const BD_CMP_W8_2: u32 = 0x7100_091F;
const BD_NOP: u32 = 0xD503_201F;
const BD_MOV_W27_6: u32 = 0x5280_00DB;
const BD_MOV_W27_3: u32 = 0x5280_007B;
const BD_WINDOW: usize = 0x80;
static BOOTDET_OK: AtomicBool = AtomicBool::new(false);
static BOOTDET_RVA: AtomicUsize = AtomicUsize::new(0);
static BOOTDET_MOV_RVA: AtomicUsize = AtomicUsize::new(0);
static BOOTDET_CHANGED: AtomicUsize = AtomicUsize::new(0);

fn locate_honor_oeminfo_decision(text: &[u8]) -> Result<usize, &'static str> {
    let words = text.len() / 4;
    if words < HONOR_OEMINFO_SIG.len() + 1 {
        return Err("SIG_SHORT");
    }
    let mut candidate: Option<usize> = None;
    for i in 0..=words - HONOR_OEMINFO_SIG.len() {
        if !HONOR_OEMINFO_SIG.iter().enumerate().all(|(j, &want)| {
            (sig_word(text, i + j) & HONOR_OEMINFO_MASK[j])
                == (want & HONOR_OEMINFO_MASK[j])
        }) {
            continue;
        }
        let lower = i.saturating_sub(HONOR_PROLOGUE_SCAN / 4);
        let mut start = None;
        let mut j = i;
        while j > lower {
            j -= 1;
            if sig_word(text, j) != AARCH64_PACIASP {
                continue;
            }
            let next = sig_word(text, j + 1);
            if (next & AARCH64_SUB_SP_MASK) == AARCH64_SUB_SP_BASE {
                start = Some(j * 4);
                break;
            }
        }
        let Some(start) = start else {
            return Err("NO_PROLOGUE");
        };
        if candidate.is_some() {
            return Err("SIG_AMBIGUOUS");
        }
        candidate = Some(start);
    }
    candidate.ok_or("SIG_NO_MATCH")
}

fn is_bl_word(word: u32) -> bool {
    (word & 0xFC00_0000) == 0x9400_0000
}

/// Locate the unique BootDetector call site and the MOV W27,#6 before it.
/// Returns (mov_offset, bl_offset) relative to .text.
fn locate_bootdet_site(text: &[u8]) -> Result<(usize, usize), &'static str> {
    let words = text.len() / 4;
    if words < 4 {
        return Err("BD_SIG_SHORT");
    }
    let mut found: Option<(usize, usize)> = None;
    let mut count = 0usize;
    for i in 0..=words - 4 {
        let a = sig_word(text, i);
        let b = sig_word(text, i + 1);
        let c = sig_word(text, i + 2);
        let d = sig_word(text, i + 3);
        if a != BD_MOV_W0_WZR
            || !(is_bl_word(b) || b == BD_NOP)
            || c != BD_SUB_W8_W27_3
            || d != BD_CMP_W8_2
        {
            continue;
        }
        let lo = i.saturating_sub(BD_WINDOW / 4);
        let mut mov = None;
        let mut mov_count = 0usize;
        for j in lo..i {
            let w = sig_word(text, j);
            if w == BD_MOV_W27_6 || w == BD_MOV_W27_3 {
                mov = Some(j * 4);
                mov_count += 1;
            }
        }
        if mov_count != 1 {
            return Err(if mov_count == 0 {
                "BD_MOV_NO_MATCH"
            } else {
                "BD_MOV_AMBIGUOUS"
            });
        }
        count += 1;
        found = Some((mov.unwrap_or(0), (i + 1) * 4));
    }
    match count {
        0 => Err("BD_SIG_NO_MATCH"),
        1 => Ok(found.unwrap_or((0, 0))),
        _ => Err("BD_SIG_AMBIGUOUS"),
    }
}

unsafe fn apply_honor_unlock_patch(
    bt: *mut RawBootServices,
    base: usize,
    size: usize,
) -> (&'static str, u32, usize) {
    let Some((text_rva, text_len)) = (unsafe { find_text_section(base, size) }) else {
        return ("PE_PARSE", 0, 0);
    };
    let text = unsafe { core::slice::from_raw_parts((base + text_rva) as *const u8, text_len) };
    let func_off = match locate_honor_oeminfo_decision(text) {
        Ok(v) => v,
        Err(e) => return (e, 0, 0),
    };
    let rva = text_rva + func_off;
    if rva.checked_add(8).is_none_or(|e| e > text_rva + text_len) {
        return ("RVA_OOB", 0, rva);
    }
    let w0 = unsafe { core::ptr::read_volatile((base + rva) as *const u32) };
    let w1 = unsafe { core::ptr::read_volatile((base + rva + 4) as *const u32) };
    let stock = w0 == AARCH64_PACIASP
        && (w1 & AARCH64_SUB_SP_MASK) == AARCH64_SUB_SP_BASE;
    let patched = w0 == HONOR_UNLOCK_PATCH0 && w1 == HONOR_UNLOCK_PATCH1;
    if !stock && !patched {
        return ("FP_MISMATCH", 0, rva);
    }
    let Some(proto) = (unsafe { locate_mem_attr(bt) }) else {
        return ("NO_MEMATTR", 0, rva);
    };
    let mut changed = 0u32;
    match unsafe { patch_code_word(proto, base, size, rva, w0, HONOR_UNLOCK_PATCH0) } {
        Ok((true, _)) => changed += 1,
        Ok((false, _)) => {}
        Err(e) => return (e, changed, rva),
    }
    match unsafe { patch_code_word(proto, base, size, rva + 4, w1, HONOR_UNLOCK_PATCH1) } {
        Ok((true, _)) => changed += 1,
        Ok((false, _)) => {}
        Err(e) => return (e, changed, rva),
    }
    ("OK", changed, rva)
}

unsafe fn apply_bootdet_patch(
    bt: *mut RawBootServices,
    base: usize,
    size: usize,
) -> (&'static str, u32, usize, usize) {
    let Some((text_rva, text_len)) = (unsafe { find_text_section(base, size) }) else {
        return ("PE_PARSE", 0, 0, 0);
    };
    let text = unsafe { core::slice::from_raw_parts((base + text_rva) as *const u8, text_len) };
    let (mov_off, bl_off) = match locate_bootdet_site(text) {
        Ok(v) => v,
        Err(e) => return (e, 0, 0, 0),
    };
    let mov_rva = text_rva + mov_off;
    let bl_rva = text_rva + bl_off;
    if mov_rva.checked_add(4).is_none_or(|e| e > size)
        || bl_rva.checked_add(4).is_none_or(|e| e > size)
    {
        return ("BD_RVA_OOB", 0, mov_rva, bl_rva);
    }
    let mov_word = unsafe { core::ptr::read_volatile((base + mov_rva) as *const u32) };
    let bl_word = unsafe { core::ptr::read_volatile((base + bl_rva) as *const u32) };
    let mov_stock = mov_word == BD_MOV_W27_6;
    let mov_patched = mov_word == BD_MOV_W27_3;
    let bl_stock = is_bl_word(bl_word);
    let bl_patched = bl_word == BD_NOP;
    if !mov_stock && !mov_patched {
        return ("BD_FP_MOV", 0, mov_rva, bl_rva);
    }
    if !bl_stock && !bl_patched {
        return ("BD_FP_BL", 0, mov_rva, bl_rva);
    }
    let Some(proto) = (unsafe { locate_mem_attr(bt) }) else {
        return ("BD_NO_MEMATTR", 0, mov_rva, bl_rva);
    };
    let mut changed = 0u32;
    if mov_stock {
        match unsafe {
            patch_code_word(proto, base, size, mov_rva, mov_word, BD_MOV_W27_3)
        } {
            Ok((true, _)) => changed += 1,
            Ok((false, _)) => {}
            Err(e) => return (e, changed, mov_rva, bl_rva),
        }
    }
    if bl_stock {
        match unsafe { patch_code_word(proto, base, size, bl_rva, bl_word, BD_NOP) } {
            Ok((true, _)) => changed += 1,
            Ok((false, _)) => {}
            Err(e) => return (e, changed, mov_rva, bl_rva),
        }
    }
    ("OK", changed, mov_rva, bl_rva)
}

fn inspect_image(handle: *mut c_void) -> Option<(usize, usize, bool)> {
    let agent = unsafe { Handle::from_ptr(DRV_IMAGE_HANDLE.load(Ordering::Acquire) as *mut c_void) }?;
    let target = unsafe { Handle::from_ptr(handle) }?;
    let loaded = unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams {
                handle: target,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
        .ok()?
    };
    let (base_ptr, size_u64) = loaded.info();
    let base = base_ptr as usize;
    let size = size_u64 as usize;
    if base == 0 || size < 0x1000 || size > 0x2000_0000 {
        return Some((base, size, false));
    }
    let is_ll = if base != 0 && base == PATCHED_BASE.load(Ordering::Acquire) {
        true
    } else if size >= LL_SIZE_MIN && size <= LL_SIZE_MAX {
        let view = unsafe { core::slice::from_raw_parts(base as *const u8, size) };
        looks_like_linuxloader(view)
    } else {
        false
    };
    Some((base, size, is_ll))
}

fn apply_linuxloader_patch(stage: &str, base: usize, size: usize) {
    if PATCH_APPLIED.load(Ordering::Acquire) {
        return;
    }

    let bt_addr = BOOT_SERVICES_PTR.load(Ordering::Acquire);
    let (code_res, code_changed, code_attrs) = if bt_addr != 0 {
        unsafe { apply_signature_patches(bt_addr as *mut RawBootServices, base, size) }
    } else {
        ("NO_BT", 0, 0)
    };

    // Only an image carrying the AvbSlotVerify wrapper signature (stock or already
    // patched by this driver) is a hit. Anything else leaves the hooks armed.
    if code_res != "OK" {
        let line = format!("[SKIP {stage}] base=0x{base:X} size=0x{size:X} code={code_res}\n");
        log_to_qmcs(&line, false);
        return;
    }

    let (unlock_res, unlock_changed, unlock_rva) = if bt_addr != 0 {
        unsafe {
            apply_honor_unlock_patch(bt_addr as *mut RawBootServices, base, size)
        }
    } else {
        ("NO_BT", 0, 0)
    };
    UNLOCK_OK.store(unlock_res == "OK", Ordering::Release);
    UNLOCK_RVA_LAST.store(unlock_rva, Ordering::Release);

    let (bootdet_res, bootdet_changed, bootdet_mov_rva, bootdet_rva) = if bt_addr != 0 {
        unsafe { apply_bootdet_patch(bt_addr as *mut RawBootServices, base, size) }
    } else {
        ("NO_BT", 0, 0, 0)
    };
    BOOTDET_OK.store(bootdet_res == "OK", Ordering::Release);
    BOOTDET_RVA.store(bootdet_rva, Ordering::Release);
    BOOTDET_MOV_RVA.store(bootdet_mov_rva, Ordering::Release);
    BOOTDET_CHANGED.store(bootdet_changed as usize, Ordering::Release);

    PATCH_APPLIED.store(true, Ordering::Release);
    PATCHED_BASE.store(base, Ordering::Release);

    // At LOAD stage, unhook LoadImage immediately but keep StartImage armed so we also log
    // exact execution handoff to the patched LinuxLoader image.
    if stage == "LOAD" {
        unsafe { restore_load_hook() };
    } else {
        unsafe { restore_all_hooks() };
    }

    let tail = format!(
        "sig_allow=0x{:X} sig_ret=0x{:X}",
        SIG_ALLOW_RVA.load(Ordering::Acquire),
        SIG_RET_RVA.load(Ordering::Acquire)
    );
    let allow_word = unsafe {
        peek_u32_rva(base, size, SIG_ALLOW_RVA.load(Ordering::Acquire))
    }
    .unwrap_or(0);
    let ret_word = unsafe {
        peek_u32_rva(base, size, SIG_RET_RVA.load(Ordering::Acquire))
    }
    .unwrap_or(0);
    let di_unlock = unsafe { device_info_unlock(base, size) }
        .map(|v| v as u32)
        .unwrap_or(0xFFFF_FFFF);
    let entry = format!(
        "[HIT {stage}] LinuxLoader base=0x{base:X} size=0x{size:X} patched={code_changed} code_attrs=0x{code_attrs:X} unlock={unlock_changed} unlock_res={unlock_res} unlock_rva=0x{unlock_rva:X} bootdet_res={bootdet_res} bootdet_changed={bootdet_changed} bootdet_mov_rva=0x{bootdet_mov_rva:X} bootdet_rva=0x{bootdet_rva:X} di_unlock=0x{di_unlock:X} allow=0x{allow_word:08X} ret=0x{ret_word:08X} {tail}\n"
    );
    log_to_qmcs(&entry, false);
}

unsafe extern "efiapi" fn hooked_load_image(
    boot_policy: Boolean,
    parent_image_handle: *mut c_void,
    device_path: *const RawDevicePath,
    source_buffer: *const u8,
    source_size: usize,
    image_handle: *mut *mut c_void,
) -> Status {
    let orig: LoadImageFn = unsafe { core::mem::transmute(ORIG_LOAD_IMAGE.load(Ordering::Acquire)) };
    let status = unsafe {
        orig(
            boot_policy,
            parent_image_handle,
            device_path,
            source_buffer,
            source_size,
            image_handle,
        )
    };

    if IN_HOOK
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let seq = LOAD_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let out_h = if status == Status::SUCCESS && !image_handle.is_null() {
            unsafe { *image_handle }
        } else {
            core::ptr::null_mut()
        };

        if !out_h.is_null() {
            if let Some((base, size, is_ll)) = inspect_image(out_h) {
                if seq <= 32 || is_ll {
                    let line = format!(
                        "[LOAD #{seq}] st={status:?} h=0x{:X} base=0x{base:X} size=0x{size:X} ll={is_ll}\n",
                        out_h as usize
                    );
                    log_to_qmcs(&line, false);
                }
                if is_ll {
                    apply_linuxloader_patch("LOAD", base, size);
                }
            }
        } else if seq <= 16 {
            let line = format!(
                "[LOAD #{seq}] st={status:?} src_sz=0x{source_size:X} dp=0x{:X}\n",
                device_path as usize
            );
            log_to_qmcs(&line, false);
        }
        IN_HOOK.store(false, Ordering::Release);
    }

    status
}

unsafe extern "efiapi" fn hooked_start_image(
    image_handle: *mut c_void,
    exit_data_size: *mut usize,
    exit_data: *mut *mut u16,
) -> Status {
    let orig: StartImageFn = unsafe { core::mem::transmute(ORIG_START_IMAGE.load(Ordering::Acquire)) };

    if IN_HOOK
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let seq = START_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((base, size, is_ll)) = inspect_image(image_handle) {
            let already_patched = PATCH_APPLIED.load(Ordering::Acquire);
            if seq <= 32 || is_ll {
                let line = if is_ll {
                    let unlock_ok = UNLOCK_OK.load(Ordering::Acquire);
                    let unlock_rva = UNLOCK_RVA_LAST.load(Ordering::Acquire);
                    let bootdet_ok = BOOTDET_OK.load(Ordering::Acquire);
                    let bootdet_mov_rva = BOOTDET_MOV_RVA.load(Ordering::Acquire);
                    let bootdet_rva = BOOTDET_RVA.load(Ordering::Acquire);
                    let di_unlock = unsafe { device_info_unlock(base, size) }
                        .map(|v| v as u32)
                        .unwrap_or(0xFFFF_FFFF);
                    let allow_word = unsafe {
                        peek_u32_rva(base, size, SIG_ALLOW_RVA.load(Ordering::Acquire))
                    }
                    .unwrap_or(0);
                    let ret_word = unsafe {
                        peek_u32_rva(base, size, SIG_RET_RVA.load(Ordering::Acquire))
                    }
                    .unwrap_or(0);
                    format!(
                        "[START #{seq}] h=0x{:X} base=0x{base:X} size=0x{size:X} ll=true patched={already_patched} unlock_ok={unlock_ok} unlock_rva=0x{unlock_rva:X} bootdet_ok={bootdet_ok} bootdet_mov_rva=0x{bootdet_mov_rva:X} bootdet_rva=0x{bootdet_rva:X} di_unlock=0x{di_unlock:X} allow=0x{allow_word:08X} ret=0x{ret_word:08X}\n",
                        image_handle as usize
                    )
                } else {
                    format!(
                        "[START #{seq}] h=0x{:X} base=0x{base:X} size=0x{size:X} ll=false patched={already_patched}\n",
                        image_handle as usize
                    )
                };
                log_to_qmcs(&line, false);
            }
            if is_ll {
                if !already_patched {
                    apply_linuxloader_patch("START", base, size);
                } else {
                    unsafe { restore_all_hooks() };
                }
            }
        }
        IN_HOOK.store(false, Ordering::Release);
    }

    unsafe { orig(image_handle, exit_data_size, exit_data) }
}

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();

    let Some(st_ptr) = uefi::table::system_table_raw() else {
        return Status::UNSUPPORTED;
    };
    let bt_ptr = unsafe { st_ptr.as_ref().boot_services };
    let Some(bt_nn) = NonNull::new(bt_ptr) else {
        return Status::UNSUPPORTED;
    };
    let bt = bt_nn.as_ptr();

    let drv_handle = boot::image_handle();
    DRV_IMAGE_HANDLE.store(drv_handle.as_ptr() as usize, Ordering::Release);
    BOOT_SERVICES_PTR.store(bt as usize, Ordering::Release);

    if let Ok(loaded) = unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams {
                handle: drv_handle,
                agent: drv_handle,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    } {
        if let Some(dev) = loaded.device() {
            QMCS_DEV_HANDLE.store(dev.as_ptr() as usize, Ordering::Release);
        }
    }

    let orig_load: LoadImageFn;
    let orig_start: StartImageFn;
    unsafe {
        let tpl = ((*bt).raise_tpl)(Tpl::HIGH_LEVEL);
        orig_load = (*bt).load_image;
        orig_start = (*bt).start_image;
        ORIG_LOAD_IMAGE.store(orig_load as usize, Ordering::Release);
        ORIG_START_IMAGE.store(orig_start as usize, Ordering::Release);
        (*bt).load_image = hooked_load_image;
        (*bt).start_image = hooked_start_image;
        update_bs_crc32(bt);
        ((*bt).restore_tpl)(tpl);
    }

    let init_line = format!(
        "[INIT] MemPatchDrv armed: Load=0x{:X} Start=0x{:X} qmcs=0x{:X}\n",
        orig_load as usize,
        orig_start as usize,
        QMCS_DEV_HANDLE.load(Ordering::Acquire),
    );
    log_to_qmcs(&init_line, true);

    Status::SUCCESS
}
