// SPDX-License-Identifier: Apache-2.0

//! PROFILE and PRP MODE bytes (SPEC v0.2 §2) and the 4-byte context `ctx` (SPEC §3).

use crate::MarkError;

/// An OstrakonMark profile. v0.2 has one: MS40 (`0x06`), a 40-bit code with a per-session
/// KMAC256 pattern. The v0 profiles `0x01`–`0x05` (TM24–TM64) are retired and rejected as
/// `UNKNOWN_PROFILE`, so a v0 record is never misread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    Ms40,
}

impl Profile {
    /// Every implemented profile.
    pub const ALL: [Profile; 1] = [Self::Ms40];

    /// PROFILE byte.
    pub fn id(self) -> u8 {
        match self {
            Self::Ms40 => 0x06,
        }
    }

    /// Profile from its PROFILE byte (`UNKNOWN_PROFILE` otherwise, including `0x01`–`0x05`).
    pub fn from_id(id: u8) -> Result<Self, MarkError> {
        Self::ALL
            .into_iter()
            .find(|p| p.id() == id)
            .ok_or(MarkError::UnknownProfile)
    }

    /// Name used by the SPEC §7 text form, e.g. `"MS40"`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ms40 => "MS40",
        }
    }

    /// Profile from its exact (upper-case) name.
    pub fn from_name(name: &str) -> Result<Self, MarkError> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == name)
            .ok_or(MarkError::UnknownProfile)
    }
}

/// The keyed permutation that maps an allocation index to a code (SPEC §2, §4.1, §4.2). Carried in
/// the record and in `ctx`, so a wrong-mode decode is an error, never a wrong index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrpMode {
    /// MODE `0x01`: 12-round balanced Feistel over 40 bits with a KMAC256 round function.
    Kmac,
    /// MODE `0x02`: FF1 (SP 800-38G) radix 2, length 40, AES-256, tweak = `ctx`. No FIPS claim.
    Ff1,
}

impl PrpMode {
    /// Every implemented mode.
    pub const ALL: [PrpMode; 2] = [Self::Kmac, Self::Ff1];

    /// MODE byte.
    pub fn id(self) -> u8 {
        match self {
            Self::Kmac => 0x01,
            Self::Ff1 => 0x02,
        }
    }

    /// Mode from its MODE byte (`UNKNOWN_MODE` otherwise).
    pub fn from_id(id: u8) -> Result<Self, MarkError> {
        Self::ALL
            .into_iter()
            .find(|m| m.id() == id)
            .ok_or(MarkError::UnknownMode)
    }

    /// Lower-case name, `"kmac"` or `"ff1"`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Kmac => "kmac",
            Self::Ff1 => "ff1",
        }
    }
}

/// SPEC §3: `ctx = PROFILE ‖ MODE ‖ I2OSP(epoch, 2)`. Feeds every subkey, so profile, mode and
/// epoch separate the code, the pattern and the binding tag.
pub fn context(profile: Profile, mode: PrpMode, epoch: u16) -> [u8; 4] {
    let e = epoch.to_be_bytes();
    [profile.id(), mode.id(), e[0], e[1]]
}
