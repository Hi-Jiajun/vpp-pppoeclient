# Third-Party License Status

**No third-party non-Apache-2.0 source code remains in this repository.**

- Historically, earlier revisions of `master` vendored 26 `pppd`-derived files
  under `pppox/pppd/` carrying permissive BSD / Mackerras / HPND-INRIA-IMAG
  licenses.
- All 26 files under `pppox/pppd/` and `PROVENANCE.md` have been completely
  removed.
- Both branches in this repository are now **100% single-license
  `Apache-2.0`**:
  - `master` branch: all 24 plugin source files carry
    `SPDX-License-Identifier: Apache-2.0`, use native `vppinfra` primitives,
    and `pppoeclient_plugin.so` itself has zero direct OpenSSL
    (`libssl` / `libcrypto`) link or runtime library dependency.
  - `main` branch: all packaging scripts, workflows, and documentation are
    licensed under [Apache-2.0](./LICENSE) (see [NOTICE](./NOTICE) for project
    copyright attributions).
