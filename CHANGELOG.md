# Changelog

## 1.0.0 (2026-12-23)


### Features

* add aikido images to the scans ([#50](https://github.com/ruzickap/container-image-scans/issues/50)) ([34814cb](https://github.com/ruzickap/container-image-scans/commit/34814cb530ecebc4071e730affa30ef278f36bc0))
* add aikido local scanner container image scans ([#37](https://github.com/ruzickap/container-image-scans/issues/37)) ([7d4c2d0](https://github.com/ruzickap/container-image-scans/commit/7d4c2d0c6c7889c2f2358a9441d578f0dfa899e6))
* add column tooltips and toggleable chart lines ([#33](https://github.com/ruzickap/container-image-scans/issues/33)) ([443ae43](https://github.com/ruzickap/container-image-scans/commit/443ae43296584b1b73bc4408dd3bae693ed2b8ee))
* add dashboard dark mode and nightly scan job summary ([#27](https://github.com/ruzickap/container-image-scans/issues/27)) ([3681314](https://github.com/ruzickap/container-image-scans/commit/3681314517b38fb3686491e37323ca1764e31dad))
* add docker hardened images to the scans ([#49](https://github.com/ruzickap/container-image-scans/issues/49)) ([97abd97](https://github.com/ruzickap/container-image-scans/commit/97abd9753cd4a0d4b7324fa93cd17aa7d8c6f543))
* add initial project setup with CI, scan scripts, and Supabase schema ([#1](https://github.com/ruzickap/container-image-scans/issues/1)) ([6851961](https://github.com/ruzickap/container-image-scans/commit/68519610e9639bed7c2d99fc6160c5aec26fcb67))
* add script to install agent skills ([#31](https://github.com/ruzickap/container-image-scans/issues/31)) ([14dcb1b](https://github.com/ruzickap/container-image-scans/commit/14dcb1b6f457143d10d590e2129a6c4f22b18fe2))
* add wiz cli container image scans ([#35](https://github.com/ruzickap/container-image-scans/issues/35)) ([5c941e0](https://github.com/ruzickap/container-image-scans/commit/5c941e03a8ecdddcc4e00baefe528a7ceb5037e0))
* browse compare scans by day and label bars ([#40](https://github.com/ruzickap/container-image-scans/issues/40)) ([af643d6](https://github.com/ruzickap/container-image-scans/commit/af643d6d30485f702f8e1139edd1dde339993b21))
* cache daily dashboard data in the browser ([#48](https://github.com/ruzickap/container-image-scans/issues/48)) ([0110ace](https://github.com/ruzickap/container-image-scans/commit/0110ace9fa987685e089e543e75da33805ed506d))
* keep cve partitions in browser storage ([#47](https://github.com/ruzickap/container-image-scans/issues/47)) ([4350f37](https://github.com/ruzickap/container-image-scans/commit/4350f377d067615768232c96a0a6fd3ecfe10687))
* link the scanner comparison numbers to the CVEs ([#46](https://github.com/ruzickap/container-image-scans/issues/46)) ([181205b](https://github.com/ruzickap/container-image-scans/commit/181205b88c62155140ac19fb0ccb8641d4668802))
* link vendor cve pages and show the scanned build ([#51](https://github.com/ruzickap/container-image-scans/issues/51)) ([e4d7759](https://github.com/ruzickap/container-image-scans/commit/e4d77597f8fd4f0b42a35a5d83390b938da57cfd))
* make the scanner comparison easier to find ([#45](https://github.com/ruzickap/container-image-scans/issues/45)) ([70216ec](https://github.com/ruzickap/container-image-scans/commit/70216ec539ca48e62f3d233fadb275709431c4c5))
* redesign the dashboard with scan history and comparisons ([#32](https://github.com/ruzickap/container-image-scans/issues/32)) ([bb96f29](https://github.com/ruzickap/container-image-scans/commit/bb96f292d5a7cc6725ede7b11e13ed8325cefba7))
* replace supabase with dynamodb and a svelte dashboard ([#26](https://github.com/ruzickap/container-image-scans/issues/26)) ([2d2225f](https://github.com/ruzickap/container-image-scans/commit/2d2225f27cb10a82d9a775605044565f80f99c58))
* run the scanners of one image in parallel ([#42](https://github.com/ruzickap/container-image-scans/issues/42)) ([c81b297](https://github.com/ruzickap/container-image-scans/commit/c81b297c56e94ef41b05852a51bdf9cd3ea7cce7))
* show pinned image refs and sticky table headers ([#44](https://github.com/ruzickap/container-image-scans/issues/44)) ([c9a79e5](https://github.com/ruzickap/container-image-scans/commit/c9a79e5f46d3a22e30d5dfb4347878b4e35a6be0))


### Bug Fixes

* accept wizcli exit code 4 as a valid scan ([#36](https://github.com/ruzickap/container-image-scans/issues/36)) ([57fe557](https://github.com/ruzickap/container-image-scans/commit/57fe557a5c3e685bf5cbdd8643c4ca56003d3cb7))
* escape payload chars that trigger cloudflare waf ([#17](https://github.com/ruzickap/container-image-scans/issues/17)) ([6113cb1](https://github.com/ruzickap/container-image-scans/commit/6113cb1dfdd475458863e82585688de4c921344d))
* give the nightly scans 3 hours instead of 1 ([#39](https://github.com/ruzickap/container-image-scans/issues/39)) ([b756c9d](https://github.com/ruzickap/container-image-scans/commit/b756c9d7087cc3d990e9f7cda2a416934ba57b97))
* run dashboard tests on happy-dom ([#54](https://github.com/ruzickap/container-image-scans/issues/54)) ([f30d149](https://github.com/ruzickap/container-image-scans/commit/f30d149ce394e7dee65574d6744aa9d06b15148c))
* show postgrest error body on failed uploads ([#16](https://github.com/ruzickap/container-image-scans/issues/16)) ([9a9fe42](https://github.com/ruzickap/container-image-scans/commit/9a9fe42ed2f7c0f1dc4c757fd3c9875548181f22))
* show wizcli scanner as WizCLI in the dashboard ([#38](https://github.com/ruzickap/container-image-scans/issues/38)) ([fc47a48](https://github.com/ruzickap/container-image-scans/commit/fc47a488c2d4d4b5a1d4ae4346c95dc89811651d))
