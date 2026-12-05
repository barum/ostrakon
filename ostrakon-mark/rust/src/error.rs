// SPDX-License-Identifier: Apache-2.0

//! Error codes (SPEC v0.2 §10). Messages never reveal more than the code.

use core::fmt;

/// Every OstrakonMark failure: exactly the 13 codes of SPEC v0.2 §10.
///
/// v0's `BAD_PROFILE`, `TOO_MANY_ERASURES`, `CHECK_FAILED` and `AMBIGUOUS` are gone with the direct
/// decode. Conditions the Rust types make unrepresentable (an epoch outside `[0, 2^16)`, a segment
/// outside `[0, 2^64)`, a 31-byte [`crate::AssetKey`]) have no runtime path and no variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MarkError {
    ShortKey,
    IndexRange,
    CodeRange,
    InvalidLen,
    UnknownVariant,
    UnknownProfile,
    UnknownMode,
    UnknownEpoch,
    Noncanonical,
    BadText,
    BadCheck,
    BadObservation,
    BadCount,
}

impl MarkError {
    /// All 13 errors in SPEC §10 order.
    pub const ALL: [MarkError; 13] = [
        Self::ShortKey,
        Self::IndexRange,
        Self::CodeRange,
        Self::InvalidLen,
        Self::UnknownVariant,
        Self::UnknownProfile,
        Self::UnknownMode,
        Self::UnknownEpoch,
        Self::Noncanonical,
        Self::BadText,
        Self::BadCheck,
        Self::BadObservation,
        Self::BadCount,
    ];

    /// The SPEC §10 code string, e.g. `"BAD_COUNT"`.
    pub fn code(self) -> &'static str {
        match self {
            Self::ShortKey => "SHORT_KEY",
            Self::IndexRange => "INDEX_RANGE",
            Self::CodeRange => "CODE_RANGE",
            Self::InvalidLen => "INVALID_LEN",
            Self::UnknownVariant => "UNKNOWN_VARIANT",
            Self::UnknownProfile => "UNKNOWN_PROFILE",
            Self::UnknownMode => "UNKNOWN_MODE",
            Self::UnknownEpoch => "UNKNOWN_EPOCH",
            Self::Noncanonical => "NONCANONICAL",
            Self::BadText => "BAD_TEXT",
            Self::BadCheck => "BAD_CHECK",
            Self::BadObservation => "BAD_OBSERVATION",
            Self::BadCount => "BAD_COUNT",
        }
    }
}

impl fmt::Display for MarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for MarkError {}
