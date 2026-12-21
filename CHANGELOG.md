---
## 1.0.1 - 2026-12-22


### Bug fixes

- Correctly deref deployment_data double pointer for null check ([fa7d883](https://github.com/mendersoftware/mender-mcu/commit/fa7d88396fda25359481705ededc3552bba3d4d4))
- Avoid crash when IPv4 info is unavailable in Zephyr inventory ([d3a235c](https://github.com/mendersoftware/mender-mcu/commit/d3a235c48f9ffbd730361e564ece1faf110c843f))
- Ignore artifact size limits for on-prem server. ([MEN-9478](https://northerntech.atlassian.net/browse/MEN-9478)) ([9ddf1af](https://github.com/mendersoftware/mender-mcu/commit/9ddf1afbde83f3f87c26dd9413f5f3f41f0be7a5))
- Fix build errors with glibc >= 2.43 ([af43c5e](https://github.com/mendersoftware/mender-mcu/commit/af43c5e6646bd2ccefa9dea7d799b14c69033bfa))
- Skip the rollback reboot states for an update without reboot ([29d5d5c](https://github.com/mendersoftware/mender-mcu/commit/29d5d5c80afeb05b154cf3c090d83a23a44e7b6d))
- Report a failed commit of an update without reboot as failure ([0b1d9f9](https://github.com/mendersoftware/mender-mcu/commit/0b1d9f978dce14012751c3bfbf90e61e75ec85d0))
- Store the artifact data after the module has committed ([89ef25a](https://github.com/mendersoftware/mender-mcu/commit/89ef25a8ae20fbd47b9700aa8df070cf7329c230))
- Use the dormant certificates for TLS connections ([MEN-10038](https://northerntech.atlassian.net/browse/MEN-10038)) ([2207b4c](https://github.com/mendersoftware/mender-mcu/commit/2207b4cb5ef822a85f8ee67575ca5429c95ad76b))
- Remove duplicated `Host` HTTP header on artifact download ([MEN-10556](https://northerntech.atlassian.net/browse/MEN-10556)) ([5a31740](https://github.com/mendersoftware/mender-mcu/commit/5a31740af643d63a8faf511ea525cbc0173ee70f))
- Avoid double free of deployment data when storing it with CRC ([MEN-8082](https://northerntech.atlassian.net/browse/MEN-8082)) ([31b1860](https://github.com/mendersoftware/mender-mcu/commit/31b1860fcd94386d4cebb0ee309f42410abb0d49))

---
### All tickets resolved in this release

| Ticket |
|---|
| [MEN-9478](https://northerntech.atlassian.net/browse/MEN-9478) |
| [MEN-10038](https://northerntech.atlassian.net/browse/MEN-10038) |
| [MEN-10556](https://northerntech.atlassian.net/browse/MEN-10556) |
| [MEN-8082](https://northerntech.atlassian.net/browse/MEN-8082) |


## 1.0.0 - 2026-04-17

* The first stable release


## 0.9.0 - 2025-04-11

* Preview of Mender MCU

---
