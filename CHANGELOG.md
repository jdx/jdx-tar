# Changelog

## [1.2.0](https://github.com/jdx/jdx-tar/compare/v1.1.3...v1.2.0) - 2026-12-17

### Added

- add a push-mode reader that is fed bytes as they arrive ([#58](https://github.com/jdx/jdx-tar/pull/58))
- expose extraction's path checks as pure functions ([#56](https://github.com/jdx/jdx-tar/pull/56))
- add an `unpack` feature so reading builds without a filesystem ([#57](https://github.com/jdx/jdx-tar/pull/57))

### Fixed

- build for targets without symlinks, such as wasm32 ([#55](https://github.com/jdx/jdx-tar/pull/55))
- *(unpack)* stop using filetime calls deprecated on Rust 1.99 ([#51](https://github.com/jdx/jdx-tar/pull/51))

### Other

- *(deps)* update release-plz/action action to v0.5.149 ([#54](https://github.com/jdx/jdx-tar/pull/54))
- *(deps)* lock file maintenance ([#53](https://github.com/jdx/jdx-tar/pull/53))
- add GitHub Actions workflow lockfile
- *(deps)* lock file maintenance ([#50](https://github.com/jdx/jdx-tar/pull/50))

## [1.1.3](https://github.com/jdx/jdx-tar/compare/v1.1.2...v1.1.3) - 2026-11-21

### Fixed

- accept ustar headers with any version bytes ([#49](https://github.com/jdx/jdx-tar/pull/49))

### Other

- *(deps)* update release-plz/action action to v0.5.148 ([#47](https://github.com/jdx/jdx-tar/pull/47))
- *(deps)* lock file maintenance ([#46](https://github.com/jdx/jdx-tar/pull/46))
- *(deps)* update release-plz/action action to v0.5.147 ([#45](https://github.com/jdx/jdx-tar/pull/45))
- *(deps)* lock file maintenance ([#44](https://github.com/jdx/jdx-tar/pull/44))
- *(deps)* update release-plz/action action to v0.5.145 ([#43](https://github.com/jdx/jdx-tar/pull/43))
- *(deps)* update release-plz/action action to v0.5.144 ([#41](https://github.com/jdx/jdx-tar/pull/41))

## [1.1.2](https://github.com/jdx/jdx-tar/compare/v1.1.1...v1.1.2) - 2026-10-27

### Fixed

- treat empty pax uid, gid, size and mtime as deletions ([#38](https://github.com/jdx/jdx-tar/pull/38))
- skip colon-bearing member names on Windows ([#39](https://github.com/jdx/jdx-tar/pull/39))

### Other

- raise msrv to 1.95 ([#40](https://github.com/jdx/jdx-tar/pull/40))
- *(deps)* lock file maintenance ([#37](https://github.com/jdx/jdx-tar/pull/37))
- *(deps)* update release-plz/action action to v0.5.142 ([#36](https://github.com/jdx/jdx-tar/pull/36))
- *(deps)* lock file maintenance ([#35](https://github.com/jdx/jdx-tar/pull/35))
- label release PRs with release ([#33](https://github.com/jdx/jdx-tar/pull/33))
- reduce development debug info ([#32](https://github.com/jdx/jdx-tar/pull/32))
- *(deps)* lock file maintenance ([#31](https://github.com/jdx/jdx-tar/pull/31))
- *(deps)* update release-plz/action action to v0.5.139 ([#30](https://github.com/jdx/jdx-tar/pull/30))
- *(entire)* restore lower-cost trail findings
- *(entire)* commit claude session hooks
- *(entire)* commit codex session hooks
- *(entire)* store checkpoints in a private repository
- *(deps)* lock file maintenance ([#24](https://github.com/jdx/jdx-tar/pull/24))
- *(deps)* update release-plz/action action to v0.5.137 ([#29](https://github.com/jdx/jdx-tar/pull/29))
- add entire trail runners ([#28](https://github.com/jdx/jdx-tar/pull/28))
- *(deps)* update release-plz/action action to v0.5.134 ([#27](https://github.com/jdx/jdx-tar/pull/27))
- *(deps)* update release-plz/action action to v0.5.133 ([#25](https://github.com/jdx/jdx-tar/pull/25))

## [1.1.1](https://github.com/jdx/jdx-tar/compare/v1.1.0...v1.1.1) - 2026-08-28

### Fixed

- harden tar parsing and extraction invariants ([#22](https://github.com/jdx/jdx-tar/pull/22))

### Other

- *(deps)* lock file maintenance ([#21](https://github.com/jdx/jdx-tar/pull/21))
- *(ci)* use runner-provided Rust ([#20](https://github.com/jdx/jdx-tar/pull/20))
- *(deps)* lock file maintenance ([#17](https://github.com/jdx/jdx-tar/pull/17))
- *(deps)* update actions/checkout digest to 3d3c42e ([#15](https://github.com/jdx/jdx-tar/pull/15))
- *(deps)* pin dependencies ([#13](https://github.com/jdx/jdx-tar/pull/13))
- *(deps)* update actions/checkout action to v7 ([#14](https://github.com/jdx/jdx-tar/pull/14))

## [1.1.0](https://github.com/jdx/jdx-tar/compare/v1.0.0...v1.1.0) - 2026-07-16

### Added

- add streaming tar writer ([#11](https://github.com/jdx/jdx-tar/pull/11))
- add secure per-entry extraction ([#10](https://github.com/jdx/jdx-tar/pull/10))

## [1.0.0](https://github.com/jdx/jdx-tar/compare/v0.0.1...v1.0.0) - 2026-07-15

### Other

- split format and unpack modules ([#9](https://github.com/jdx/jdx-tar/pull/9))
- cover unpack callbacks and summary ([#8](https://github.com/jdx/jdx-tar/pull/8))
- correct windows sparse behavior and tighten readme prose ([#7](https://github.com/jdx/jdx-tar/pull/7))
- welcome tar writing contributions ([#6](https://github.com/jdx/jdx-tar/pull/6))

## [0.0.1](https://github.com/jdx/jdx-tar/compare/v0.0.0...v0.0.1) - 2026-07-15

### Fixed

- account for unix-only permission metadata
- avoid cross-toolchain unused binding warning

### Other

- add sparse archive compatibility corpus
- expand readme with rationale, comparison table, and usage guidance ([#4](https://github.com/jdx/jdx-tar/pull/4))
- Configure Renovate ([#1](https://github.com/jdx/jdx-tar/pull/1))
- *(release)* add trusted release-plz workflow

## 0.0.0 - 2026-07-15

- Initial placeholder release establishing the crate for trusted publishing.
- Streaming ustar, GNU, and PAX reader.
- GNU sparse 0.0, 0.1, 1.0, and old GNU sparse extraction.
- Secure extraction options, progress hooks, and extraction summaries.
