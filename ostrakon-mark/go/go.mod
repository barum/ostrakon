// SPDX-License-Identifier: Apache-2.0
//
// OstrakonMark Go port (TMARK-00017, remediation T4.10). Unpublishable until the Phase 4 exit
// (T4.11; docs/decisions/2026-12-04-tesseramark-admission.md): no `ostrakon-mark/go/vX.Y.Z` tag and
// no release listing (tools/release never lists this module); it is still fetchable by commit
// pseudo-version from the public repository, like a git dependency on the Rust crate. Standard
// library only (no require block).
module github.com/barum/ostrakon/ostrakon-mark/go

go 1.27.4
