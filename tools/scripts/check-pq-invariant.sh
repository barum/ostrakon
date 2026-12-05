#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# check-pq-invariant.sh — security invariant 9 guard (TESS-00047, remediation TPQ.1).
#
# Enforces the two mechanically checkable parts of the post-quantum safety
# invariant (CLAUDE.md, security invariant 9) over every tracked source file
# and dependency manifest:
#
#   pk   Classical public-key cryptography (X25519/X448, ECDH, ECDSA, EdDSA,
#        RSA, DSA, finite-field DH, NIST/SEC curves, @noble/curves, Go
#        crypto/elliptic, OpenSSL EVP_PKEY_EC/RSA, ...) may appear only in
#        files listed in the allow-list, and only as the tokens that entry
#        permits. Today the allowed paths are OstrakonSeal hybrid suite
#        0x06 (X25519 alongside ML-KEM-1024) in each port, its tests,
#        benches, fuzz target, generator and runners, and the OstrakonSeal
#        v2 draft profile 0x02 (P-384 alongside ML-KEM-1024, HPKE KEM
#        MLKEM1024-P384) in the Python v2 reference, the Go v2 port
#        (crypto/ecdh P-384) and their tests.
#   sym  Symmetric keys shorter than 32 bytes: named key-length constants
#        below 32 (or key-bit constants below 256), byte-typed key buffers
#        declared with fewer than 32 elements, and 128/192-bit or legacy
#        symmetric primitives (AES-128/192, KMAC128, 3DES, RC4, Blowfish,
#        ChaCha8). Exceptions (a published KAT that uses a short key) are
#        allow-listed per file and token.
#
# Standard hybrid post-quantum TLS group names (X25519MLKEM768,
# SecP256r1MLKEM768, SecP384r1MLKEM1024) are permitted everywhere: they name a
# hybrid with ML-KEM, not a classical-only primitive.
#
# The scan is lexical. It catches the ways a classical primitive or a short key
# normally enters this codebase (imports, crate/package names, API and constant
# names, key buffer declarations); it does not prove the absence of a cleverly
# hidden one. Review still applies.
#
# Usage:
#   tools/scripts/check-pq-invariant.sh [repo-root]
#   tools/scripts/check-pq-invariant.sh --self-test
#
# Allow-list: tools/scripts/pq-invariant-allowlist.txt (override with
# OSTRAKON_PQ_ALLOWLIST). Format, one entry per line, '#' starts a comment:
#   <rule>  <repo-relative path>  <token ERE, matched case-insensitively against the whole token>
#
# Exit codes: 0 = clean, 1 = violations found, 2 = usage / allow-list error.

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The scanner reads repo-relative paths on stdin; argv: <root> <allowlist>.
read -r -d '' SCANNER <<'PERL' || true
use strict;
use warnings;

my ($root, $allowlist) = @ARGV;
my %allow;          # "$rule\0$path" => [ qr/.../, ... ]
my %used;           # "$rule\0$path\0$re" => 1
my @entries;
my $bad_list = 0;

open(my $al, '<', $allowlist) or do { print STDERR "ERROR: cannot read allow-list $allowlist: $!\n"; exit 2 };
while (my $l = <$al>) {
    $l =~ s/\s+#.*$//; $l =~ s/^#.*$//; $l =~ s/^\s+|\s+$//g;
    next if $l eq '';
    my ($rule, $path, $re) = split /\s+/, $l, 3;
    if (!defined $re || ($rule ne 'pk' && $rule ne 'sym')) {
        print STDERR "ERROR: $allowlist:$.: malformed entry (want: pk|sym <path> <token-ERE>)\n";
        $bad_list = 1; next;
    }
    my $rx = eval { qr/^(?:$re)$/i };
    if (!$rx) { print STDERR "ERROR: $allowlist:$.: bad regex '$re'\n"; $bad_list = 1; next; }
    push @{ $allow{"$rule\0$path"} }, [$rx, $re];
    push @entries, [$rule, $path, $re];
}
close $al;
exit 2 if $bad_list;

# Hybrid PQ TLS group names: permitted anywhere.
my $pq_hybrid_group = qr/^(?:x25519mlkem\d+|secp256r1mlkem\d+|secp384r1mlkem\d+)$/i;

# Classical public-key token. Left edge: not preceded by a letter or digit
# (underscore is a separator so EVP_PKEY_X25519 / X25519_PK_BYTES match).
my $pk_re = qr{
    \@noble/curves(?:/[\w.\-]+)?
  | (?<![a-z0-9])(?:EVP_PKEY_(?:EC|RSA|RSA_PSS|DSA|DH|DHX|ED25519|ED448|X25519|X448)|EC_KEY|EC_GROUP|EC_POINT|NID_X9_62\w*|NID_secp\w*)(?![a-z0-9])
  | (?<![a-z0-9])(?:x25519|x448|curve25519|curve448|ed25519|ed448|eddsa|ecdhe?|ecdsa|ecies|xdh|secp\d+[rk]\d|prime\d+v\d|nistp\d+|brainpool|elliptic|elgamal|ffdhe\d*|diffie[\s_-]?hellman|k256)\w*
  | (?<![a-z0-9])p-?(?:192|224|256|384|521)(?![0-9])
  | (?<![a-z0-9])(?<!ml[-_])(?<!slh[-_])(?:rsa|dsa)(?![a-z])\w*
  | asymmetric(?:\.|\s+import\s+)(?:ec|dh)(?![a-z0-9_])
  | crypto/(?:rsa|dsa|ecdsa|ed25519|elliptic)
  | getInstance\(\s*"(?:EC|XDH|DH|DSA|RSA|EdDSA|X25519|Ed25519)\w*"
  | (?-i:with(?:PLAIN-ECDSA|ECDSA|ECDDSA|ECNR|EdDSA|RSA|DSA))\w*   # JCA "SHA256withECDSA", "SHA512withRSA/PSS"
}xi;

# Weak / short-key symmetric primitives.
my $weak_sym_re = qr{
    (?<![a-z0-9])(?:evp_)?aes[-_ ]?(?:128|192)\w*
  | (?<![a-z0-9])kmac[-_]?128\w*
  | (?<![a-z0-9])(?:3des|tripledes|desede|des[-_]ede3?|rc4|arcfour|blowfish|chacha8)(?![a-z0-9])\w*
}xi;

my @violations;

sub allowed {
    my ($rule, $path, $tok) = @_;
    return 1 if $rule eq 'pk' && $tok =~ $pq_hybrid_group;
    my $list = $allow{"$rule\0$path"} or return 0;
    for my $e (@$list) {
        if ($tok =~ $e->[0]) { $used{"$rule\0$path\0$e->[1]"} = 1; return 1; }
    }
    return 0;
}

sub flag {
    my ($rule, $path, $ln, $tok, $why) = @_;
    return if allowed($rule, $path, $tok);
    push @violations, sprintf("%s:%d: [%s] %s — %s", $path, $ln, $rule, $tok, $why);
}

sub keyish_name {
    my ($n) = @_;
    return 0 unless $n =~ /key/i;
    # Not a symmetric secret: identifiers, tags, public halves, counters.
    return 0 if $n =~ /(?:^|_|[a-z])(?:id|ids|tag|pk|pub|public|count|iter|iters|index|idx|gen|keygen|pair|seed)(?:$|_|[A-Z])/i
             || $n =~ /keygen|keypair|public|pubkey|key_?id|keyid/i;
    return 1;
}

while (my $path = <STDIN>) {
    chomp $path;
    next if $path eq '';
    open(my $fh, '<', "$root/$path") or next;
    my $ln = 0;
    while (my $line = <$fh>) {
        $ln++;
        # --- rule pk ---
        while ($line =~ /($pk_re)/g) {
            my $tok = $1; $tok =~ s/\s+/ /g;
            flag('pk', $path, $ln, $tok, 'classical public-key primitive outside an allow-listed hybrid code path');
        }
        # --- rule sym: weak symmetric primitives ---
        while ($line =~ /($weak_sym_re)/g) {
            flag('sym', $path, $ln, $1, 'symmetric primitive with a key shorter than 256 bits');
        }
        # --- rule sym: named key-length constants ---
        #   #define NAME N | const NAME = N | NAME: usize = N | static final int NAME = N | NAME = N
        #   inline constexpr std::size_t NAME = N | constexpr size_t NAME{N} | const std::uint32_t NAME(N)
        if ($line =~ m{
              ^\s*
              (?: \#\s*define\s+
                | (?:pub(?:\([\w:]+\))?\s+)?(?:export\s+)?
                  (?:(?:const|constexpr|constinit|consteval|inline|static|final|let|var|private|public|protected|readonly|internal)\s+)*
                  (?:(?:(?:std)?::)?(?:unsigned|signed|int|long|short|size_t|ssize_t|usize|u8|u16|u32|u64|i32|i64|uint|byte|Int|u?int(?:8|16|32|64)_t)\s+)*
              )
              ([A-Za-z_]\w*)                                   # name
              \s*(?::\s*[\w&\[\];<> ]+?)?                      # optional Rust/TS type annotation
              \s*(?:=\s*|\{\s*|\(\s*|\s+)\(?\s*                # '=' / brace / paren initialiser, or #define space
              (\d+)                                           # value
              \s*(?:[uUlLzZ]+\b)?\s*
              (?:\)|\}|;|,|$|as\b|usize|\/\/|\/\*|\#)
            }x) {
            my ($name, $val) = ($1, $2);
            if (keyish_name($name) && $name =~ /(?:len|length|bytes|size|bits)/i && $val > 0) {
                my $min = ($name =~ /bits/i) ? 256 : 32;
                flag('sym', $path, $ln, "$name=$val", "symmetric key length constant below $min")
                    if $val < $min;
            }
        }
        # --- rule sym: byte-typed key buffers with < 32 elements ---
        while ($line =~ /\b(?:uint8_t|unsigned\s+char|char|u8|byte|jbyte|Uint8Array)\s*\*?\s*(?:const\s+)?([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]/g) {
            my ($name, $n) = ($1, $2);
            flag('sym', $path, $ln, "$name\[$n\]", 'symmetric key buffer shorter than 32 bytes')
                if keyish_name($name) && $n < 32;
        }
        while ($line =~ /\b([A-Za-z_]\w*)\s*:\s*&?(?:'\w+\s+)?(?:mut\s+)?\[u8;\s*(\d+)\s*\]/g) {
            my ($name, $n) = ($1, $2);
            flag('sym', $path, $ln, "$name: [u8; $n]", 'symmetric key buffer shorter than 32 bytes')
                if keyish_name($name) && $n < 32;
        }
        while ($line =~ /\b([A-Za-z_]\w*)\s*=\s*new\s+byte\s*\[\s*(\d+)\s*\]/g) {
            my ($name, $n) = ($1, $2);
            flag('sym', $path, $ln, "$name=new byte[$n]", 'symmetric key buffer shorter than 32 bytes')
                if keyish_name($name) && $n < 32;
        }
    }
    close $fh;
}

for my $e (@entries) {
    my ($rule, $path, $re) = @$e;
    print STDERR "WARN: stale allow-list entry (matched nothing): $rule $path $re\n"
        unless $used{"$rule\0$path\0$re"};
}

if (@violations) {
    print STDERR "$_\n" for @violations;
    printf STDERR "FAIL: %d post-quantum invariant violation(s) (CLAUDE.md security invariant 9).\n", scalar @violations;
    print STDERR "      A classical primitive belongs only in an allow-listed hybrid path; a symmetric key must be >= 32 bytes.\n";
    print STDERR "      Allow-listing a new path is a sec(...) change that needs review.\n";
    exit 1;
}
print "OK: post-quantum invariant holds (classical public-key use confined to allow-listed hybrid paths; no symmetric key < 32 bytes)\n";
exit 0;
PERL

# Files the scan covers: source in every language plus dependency manifests.
# Prose (docs/, latex/, *.md) and conformance JSON are out of scope.
list_files() {
  local root="$1"
  if [[ -e "$root/.git" ]]; then
    git -C "$root" ls-files
  else
    (cd "$root" && find . -type f | sed 's|^\./||')
  fi | grep -E '\.(py|pyx|c|h|cc|cpp|cxx|hpp|hh|go|rs|ts|tsx|js|mjs|cjs|java|kt|swift|cs)$|(^|/)(Cargo\.toml|go\.mod|package\.json|pom\.xml|build\.gradle(\.kts)?|requirements[^/]*\.txt|pyproject\.toml|setup\.py|setup\.cfg)$' \
    | grep -vE '(^|/)(docs|latex|node_modules|target|vendor)/' || true
}

run_scan() {
  local root="$1" allowlist="$2"
  list_files "$root" | perl -e "$SCANNER" "$root" "$allowlist"
}

self_test() {
  local tmp fails=0
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  mkdir -p "$tmp/hybrid" "$tmp/other"
  printf 'pk hybrid/seal.go ecdh|x25519\\w*\n' > "$tmp/allow.txt"
  printf 'import "crypto/ecdh"\nx := ecdh.X25519()\nconst X25519_PK_BYTES = 32\n' > "$tmp/hybrid/seal.go"
  printf 'MIN_KEY_LEN = 32\ngroup = "X25519MLKEM768"\nalgo = "ML-DSA-87"\n' > "$tmp/other/ok.py"

  expect() {  # expect <want-rc> <label>
    local want="$1" label="$2" got=0
    run_scan "$tmp" "$tmp/allow.txt" >/dev/null 2>&1 || got=$?
    if [[ "$got" -eq "$want" ]]; then
      echo "PASS self-test: $label (exit $got)"
    else
      echo "FAIL self-test: $label (want exit $want, got $got)" >&2
      fails=$((fails + 1))
    fi
  }

  expect 0 "clean tree with allow-listed hybrid path"
  printf 'from cryptography.hazmat.primitives.asymmetric import ec\n' > "$tmp/other/bad1.py"
  expect 1 "classical primitive outside the allow-list"
  rm "$tmp/other/bad1.py"
  printf 'priv := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n' >> "$tmp/hybrid/seal.go"
  expect 1 "non-allow-listed token inside an allow-listed file"
  printf 'import "crypto/ecdh"\nx := ecdh.X25519()\nconst X25519_PK_BYTES = 32\n' > "$tmp/hybrid/seal.go"
  printf '#define AEAD_KEY_BYTES 16\n' > "$tmp/other/bad2.h"
  expect 1 "symmetric key-length constant below 32"
  rm "$tmp/other/bad2.h"
  for cxx in 'inline constexpr std::size_t kKeyBytes = 16;' \
             'const std::size_t kMacKeyLen = 16;' \
             'constexpr std::size_t kAeadKeyBytes{16};' \
             'constexpr size_t KEY_LEN = 16;' \
             'inline constexpr int AEAD_KEY_BYTES = 16;' \
             'static constexpr std::uint32_t kKeyBits = 128u;'; do
    printf 'namespace x {\n%s\n}\n' "$cxx" > "$tmp/other/bad_cxx.hpp"
    expect 1 "C++ key-length constant below 32: $cxx"
  done
  rm "$tmp/other/bad_cxx.hpp"
  printf 'inline constexpr std::size_t kKeyBytes = 32;\nconstexpr std::size_t kAeadKeyBytes{32};\n' > "$tmp/other/ok_cxx.hpp"
  expect 0 "C++ 32-byte key-length constants pass"
  rm "$tmp/other/ok_cxx.hpp"
  for jca in 'Signature.getInstance("SHA256withECDSA");' \
             'Signature.getInstance("SHA256withRSA");' \
             'Signature.getInstance("SHA512withRSA/PSS");'; do
    printf 'class S { void f() throws Exception { %s } }\n' "$jca" > "$tmp/other/BadSig.java"
    expect 1 "Java JCA classical signature: $jca"
  done
  rm "$tmp/other/BadSig.java"
  printf 'static void f(void) { uint8_t mac_key[16]; (void)mac_key; }\n' > "$tmp/other/bad3.c"
  expect 1 "symmetric key buffer below 32 bytes"
  rm "$tmp/other/bad3.c"
  printf 'cipher = "aes-128-gcm"\n' > "$tmp/other/bad4.py"
  expect 1 "128-bit symmetric primitive"
  rm "$tmp/other/bad4.py"
  printf 'let k: [u8; 32] = [0; 32];\nconst KEY_ID_LEN: usize = 8;\n' > "$tmp/other/ok2.rs"
  expect 0 "32-byte key and non-secret key id pass"

  if [[ "$fails" -ne 0 ]]; then
    echo "FAIL: check-pq-invariant self-test ($fails case(s))" >&2
    return 1
  fi
  echo "OK: check-pq-invariant self-test"
}

case "${1:-}" in
  --self-test) self_test ;;
  -h|--help) sed -n '6,42p' "${BASH_SOURCE[0]}" ;;
  *)
    root="${1:-$(cd "$script_dir/../.." && pwd)}"
    allowlist="${OSTRAKON_PQ_ALLOWLIST:-$root/tools/scripts/pq-invariant-allowlist.txt}"
    run_scan "$root" "$allowlist"
    ;;
esac
