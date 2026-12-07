---
## 1.0.1 - 2026-12-07


### Bug fixes

- Correctly deref deployment_data double pointer for null check ([fa7d883](https://github.com/mendersoftware/mender-mcu/commit/fa7d88396fda25359481705ededc3552bba3d4d4))
- Avoid crash when IPv4 info is unavailable in Zephyr inventory ([d3a235c](https://github.com/mendersoftware/mender-mcu/commit/d3a235c48f9ffbd730361e564ece1faf110c843f))
- *(ci)* Quote the git extraHeader line to avoid YAML colon-space ambiguity ([46db3f2](https://github.com/mendersoftware/mender-mcu/commit/46db3f21a0492dd208cfd054d887a1724b30b823))
- *(zephyr)* Ignore artifact size limits for on-prem server. ([MEN-9478](https://northerntech.atlassian.net/browse/MEN-9478)) ([9ddf1af](https://github.com/mendersoftware/mender-mcu/commit/9ddf1afbde83f3f87c26dd9413f5f3f41f0be7a5))
- Fix build errors with glibc >= 2.43 ([af43c5e](https://github.com/mendersoftware/mender-mcu/commit/af43c5e6646bd2ccefa9dea7d799b14c69033bfa))
- Skip the rollback reboot states for an update without reboot ([29d5d5c](https://github.com/mendersoftware/mender-mcu/commit/29d5d5c80afeb05b154cf3c090d83a23a44e7b6d))
- Report a failed commit of an update without reboot as failure ([0b1d9f9](https://github.com/mendersoftware/mender-mcu/commit/0b1d9f978dce14012751c3bfbf90e61e75ec85d0))
- Store the artifact data after the module has committed ([89ef25a](https://github.com/mendersoftware/mender-mcu/commit/89ef25a8ae20fbd47b9700aa8df070cf7329c230))

### Dependency updates

- *(deps)* Update dependency mendersoftware/mender-artifact to v4.4.1 ([57230cb](https://github.com/mendersoftware/mender-mcu/commit/57230cb983d5446b9394d3e37e07a570feefc828))
- *(deps)* Update dependency mendersoftware/mender-artifact to v4.4.2 ([ab0207a](https://github.com/mendersoftware/mender-mcu/commit/ab0207afaa5505195dc4546c1d33fbe142e65f38))

---
### All tickets resolved in this release

| Ticket |
|---|
| [MEN-9478](https://northerntech.atlassian.net/browse/MEN-9478) |


## 1.0.0 - 2026-04-17

* The first stable release


## 0.9.0 - 2025-04-11

* Preview of Mender MCU

---
