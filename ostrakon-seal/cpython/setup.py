# SPDX-License-Identifier: Apache-2.0

"""Build script for the ostrakon_seal_ext CPython extension.

Run with:
    python3 setup.py build_ext --inplace

Project metadata (name/version/license) lives in pyproject.toml (TESS-00014);
this file keeps only the Extension definition + OpenSSL discovery. Build-from-
checkout only — the sources below reach outside this directory, so sdists/
wheels built from this directory alone would be broken (see pyproject.toml).
"""
import os
import shutil
import subprocess
import sys
from setuptools import Extension, setup


def _pkg_config_openssl(variable):
    """Return `pkg-config --variable=<variable> openssl`, or "" if unavailable."""
    exe = shutil.which(os.environ.get("PKG_CONFIG", "pkg-config"))
    if not exe:
        return ""
    try:
        out = subprocess.run(
            [exe, f"--variable={variable}", "openssl"],
            capture_output=True, text=True, check=True, timeout=60,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return out


# OpenSSL discovery, in order (TSEAL-00075, seal-c-family-3): OPENSSL_INCLUDE /
# OPENSSL_LIB, then pkg-config (the same source the C Makefile uses), then the
# Homebrew prefixes, then /usr.
openssl_include = os.environ.get("OPENSSL_INCLUDE", "")
openssl_lib = os.environ.get("OPENSSL_LIB", "")
if not openssl_include:
    candidate = _pkg_config_openssl("includedir")
    if candidate and os.path.exists(os.path.join(candidate, "openssl/evp.h")):
        openssl_include = candidate
if not openssl_lib:
    candidate = _pkg_config_openssl("libdir")
    if candidate and os.path.isdir(candidate):
        openssl_lib = candidate
if not openssl_include:
    for candidate in (
        "/opt/homebrew/opt/openssl@4/include",
        "/usr/local/opt/openssl@4/include",
        "/opt/homebrew/opt/openssl@3/include",
        "/usr/local/opt/openssl@3/include",
        "/usr/include",
    ):
        if os.path.exists(os.path.join(candidate, "openssl/evp.h")):
            openssl_include = candidate
            break
if not openssl_lib:
    for candidate in (
        "/opt/homebrew/opt/openssl@4/lib",
        "/usr/local/opt/openssl@4/lib",
        "/opt/homebrew/opt/openssl@3/lib",
        "/usr/local/opt/openssl@3/lib",
        "/usr/lib",
    ):
        if os.path.exists(os.path.join(candidate, "libcrypto.dylib")) or \
           os.path.exists(os.path.join(candidate, "libcrypto.so")):
            openssl_lib = candidate
            break

include_dirs = ["../c", "../../common/c"]
if openssl_include:
    include_dirs.append(openssl_include)

library_dirs = []
runtime_library_dirs = []
if openssl_lib:
    library_dirs.append(openssl_lib)
    # A libcrypto outside the loader's default path (a custom or Homebrew
    # prefix) gets an rpath, so the extension imports without
    # LD_LIBRARY_PATH (TSEAL-00075, seal-c-family-3).
    if sys.platform != "win32" and not openssl_lib.startswith(("/usr/lib", "/lib")):
        runtime_library_dirs.append(openssl_lib)

ext = Extension(
    name="ostrakon_seal_ext",
    # ../c/ostrakon_seal.c #includes common/c/hkdf_sha3.c with internal
    # linkage (TSEAL-00075), so hkdf_sha3.c is not listed separately
    # (TSEAL-00084); ../../common/c stays on the include path for it.
    sources=[
        "ostrakon_seal_ext.c",
        "../c/ostrakon_seal.c",
    ],
    include_dirs=include_dirs,
    library_dirs=library_dirs,
    runtime_library_dirs=runtime_library_dirs,
    libraries=["crypto"],
    extra_compile_args=[
        "-O3",
        "-Wall",
        "-Wextra",
        "-std=c11",
        "-D_POSIX_C_SOURCE=200809L",
        "-D_DEFAULT_SOURCE",
        "-DNDEBUG",
        # Export only PyInit_* (PyMODINIT_FUNC carries default visibility):
        # the C library symbols, including test hooks and ostrakon_csprng,
        # stay internal to the .so and bind locally, not through the PLT
        # (TESS-00062).
        "-fvisibility=hidden",
    ],
)

setup(
    ext_modules=[ext],
)
