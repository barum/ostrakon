# SPDX-License-Identifier: Apache-2.0

"""Build script for the ostrakon_id_ext CPython extension.

Run with:
    python3 setup.py build_ext --inplace

Project metadata (name/version/license) lives in pyproject.toml (TESS-00014);
this file keeps only the Extension definition. Build-from-checkout only — the
sources below reach outside this directory, so sdists/wheels built from this
directory alone would be broken (see pyproject.toml).
"""
from setuptools import Extension, setup

ext = Extension(
    name="ostrakon_id_ext",
    # The current ostrakon_id_ext exposes BOTH OstrakonID and OstrakonHash
    # bindings from a single extension. Splitting into two extensions
    # (ostrakon_id_ext + ostrakon_hash_ext) is a tracked follow-up; for now we
    # pull sources from all three C trees.
    sources=[
        "ostrakon_id_ext.c",
        "../c/ostrakon_id.c",
        "../../ostrakon-hash/c/ostrakon_hash.c",
        "../../common/c/keccak.c",
        # ostrakon_id.c calls ostrakon_csprng(), defined here. Omitting this
        # source builds a .so with an unresolved '_ostrakon_csprng' symbol that
        # fails at import (dlopen) on flat-namespace platforms.
        # (cf. ostrakon-id/c/Makefile.)
        "../../common/c/random.c",
    ],
    include_dirs=["../c", "../../ostrakon-hash/c", "../../common/c"],
    extra_compile_args=[
        "-O3",
        "-Wall",
        "-Wextra",
        "-std=c11",
        "-D_POSIX_C_SOURCE=200809L",
        "-D_DEFAULT_SOURCE",
        "-DNDEBUG",
        # ostrakon_id.c locks its HLC generator and the module locks its
        # Standard / OstrakonHash generators with pthread mutexes (TID-00032).
        "-pthread",
        # Export only PyInit_* (PyMODINIT_FUNC carries default visibility):
        # the C library symbols, including test hooks and ostrakon_csprng,
        # stay internal to the .so and bind locally, not through the PLT
        # (TESS-00062).
        "-fvisibility=hidden",
    ],
    extra_link_args=["-pthread"],
)

setup(
    ext_modules=[ext],
)
