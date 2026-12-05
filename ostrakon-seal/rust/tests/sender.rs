// SPDX-License-Identifier: Apache-2.0

//! SenderContext through the public API (TSEAL-00087): a clock outside the
//! 48-bit range is `Error::ClockRange`, raised before any KEM or AEAD work
//! and leaving the context unchanged. Own test binary, so the global clock
//! override cannot race other test files; the tests here serialize on CLOCK.

use ostrakon_seal::{
    encrypt, generate_keypair, peek_header, set_now_ms_for_testing,
    set_signed_now_ms_for_testing, Error, SenderContext, SUITE_MLKEM1024_AESGCM,
};
use std::sync::Mutex;

static CLOCK: Mutex<()> = Mutex::new(());
const T: u64 = 1_700_000_000_000;

#[test]
fn pre_1970_clock_is_clock_range_and_state_unchanged() {
    let _g = CLOCK.lock().unwrap();
    let (_, pub_k) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let ctx = SenderContext::new(SUITE_MLKEM1024_AESGCM).unwrap();
    set_now_ms_for_testing(Some(T));
    let env = ctx.encrypt(b"x", &pub_k, b"").unwrap();
    assert_eq!(peek_header(&env).unwrap().timestamp_ms, T);

    set_signed_now_ms_for_testing(Some(-1));
    assert!(matches!(ctx.encrypt(b"x", &pub_k, b""), Err(Error::ClockRange { now_ms: -1 })));
    assert!(matches!(encrypt(b"x", &pub_k, SUITE_MLKEM1024_AESGCM, b"", None, 0),
                     Err(Error::ClockRange { now_ms: -1 })));
    assert_eq!(ctx.lead_ms(), T + 1);

    set_now_ms_for_testing(Some(T));
    let h = peek_header(&ctx.encrypt(b"x", &pub_k, b"").unwrap()).unwrap();
    assert_eq!((h.timestamp_ms, h.counter), (T, 1), "state moved on a rejected reading");
    set_now_ms_for_testing(None);
}

#[test]
fn backward_step_never_blocks_and_lead_ms_reports_it() {
    let _g = CLOCK.lock().unwrap();
    let (_, pub_k) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let ctx = SenderContext::new(SUITE_MLKEM1024_AESGCM).unwrap();
    set_now_ms_for_testing(Some(T));
    ctx.encrypt(b"x", &pub_k, b"").unwrap();
    set_now_ms_for_testing(Some(T - 60_000));
    let h = peek_header(&ctx.encrypt(b"x", &pub_k, b"").unwrap()).unwrap();
    assert_eq!((h.timestamp_ms, h.counter), (T, 1));
    assert_eq!(ctx.lead_ms(), 60_000);
    set_now_ms_for_testing(None);
}
