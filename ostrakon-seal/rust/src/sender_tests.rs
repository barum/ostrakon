// SPDX-License-Identifier: Apache-2.0

//! Sender-context never-stall rule (TESS-00054 spec, Rust port TSEAL-00087).
//! Drives the pure `sender_step` / `sender_lead`, so no test here touches the
//! global clock override (other unit tests encrypt on the wall clock).

use super::{sender_lead, sender_step, Error, MAX_TIMESTAMP_MS};

const T: u64 = 1_700_000_000_000;

#[test]
fn exhaustion_borrows_next_ms_without_the_clock() {
    let mut st = (0u64, 0u16);
    st = sender_step(st, T as i64).unwrap();
    assert_eq!(st, (T, 0));
    for i in 1..=u16::MAX {
        st = sender_step(st, T as i64).unwrap();
        assert_eq!(st, (T, i));
    }
    // Clock frozen at T: borrow T + 1, counter 0.
    st = sender_step(st, T as i64).unwrap();
    assert_eq!(st, (T + 1, 0));
    st = sender_step(st, T as i64).unwrap();
    assert_eq!(st, (T + 1, 1));
    assert_eq!(sender_lead(st.0, T as i64), 1);
}

#[test]
fn backward_step_stays_on_last_ts() {
    let st = sender_step((0, 0), T as i64).unwrap();
    let st = sender_step(st, (T - 5_000) as i64).unwrap();
    assert_eq!(st, (T, 1));
    assert_eq!(sender_lead(st.0, (T - 5_000) as i64), 5_000);
    let st = sender_step(st, (T + 1) as i64).unwrap();
    assert_eq!(st, (T + 1, 0));
    assert_eq!(sender_lead(st.0, (T + 1) as i64), 0);
}

#[test]
fn out_of_range_reading_is_clock_range() {
    let st = (T, 3);
    for bad in [-1i64, -86_400_000, MAX_TIMESTAMP_MS as i64 + 1, i64::MAX] {
        match sender_step(st, bad) {
            Err(Error::ClockRange { now_ms }) => assert_eq!(now_ms, bad),
            other => panic!("reading {bad}: want ClockRange, got {other:?}"),
        }
    }
    // A pre-1970 reading counts as its signed value in lead_ms.
    assert_eq!(sender_lead(T, -10), T + 10);
}

#[test]
fn exhaustion_at_max_timestamp_is_clock_range() {
    let st = (MAX_TIMESTAMP_MS, u16::MAX);
    assert!(matches!(sender_step(st, MAX_TIMESTAMP_MS as i64), Err(Error::ClockRange { .. })));
    // Not exhausted yet at the maximum: still issues.
    assert_eq!(sender_step((MAX_TIMESTAMP_MS, 7), MAX_TIMESTAMP_MS as i64).unwrap(),
               (MAX_TIMESTAMP_MS, 8));
}

#[test]
fn epoch_reading_is_in_range() {
    assert_eq!(sender_step((0, 0), 0).unwrap(), (0, 1));
    assert_eq!(sender_step((0, 0), 1).unwrap(), (1, 0));
}
