# iOS 18.7.13 (22H401) port — iPhone XR

Target: iPhone XR firmware for the iDroid host app, adapted to the Galaxy S10 host display.

- Product type: `iPhone11,8`
- Board: `N841AP`
- Firmware: iOS `18.7.13`, build `22H401`
- Restore archive: `iPhone11,8_18.7.13_22H401_Restore.ipsw`
- Apple Wiki key page identifies the root image as `094-31934-048.dmg.aea` and the SystemOS cryptex as `094-32062-048.dmg.aea`.

## Required installer migration

The current installer is not compatible with this layout. It currently expects the previous firmware's two-image arrangement (one system image plus one OS cryptex). Do not change only the version constants.

The iOS 18 image layout must be handled as a three-part filesystem assembly:

1. Root Filesystem image.
2. SystemOS cryptex.
3. AppOS cryptex.

The iOS 18.7.8 porting notes for the same product type document merging SystemOS and AppOS content into the root filesystem before overlaying the Root Filesystem image. This is an architectural reference only; its 18.7.8 filenames and sizes must not be reused for 22H401.

## Work required before enabling downloads

- Read the 22H401 IPSW ZIP central directory and record exact member names, methods, CRCs, compressed sizes, and uncompressed sizes for all three filesystem images.
- Identify the exact N841AP DeviceTree member and its archive metadata from the 22H401 archive.
- Update the Java range downloader and Go local-IPSW reader from the same verified manifest.
- Decrypt and extract all three filesystem images, preserving symlink semantics and the required Cryptex merge order.
- Repoint dyld shared-cache preparation to the merged iOS 18 cache location.
- Generate the registry from the N841AP DeviceTree and remove the previous device's hard-coded identity/fill values.
- Replace the previous kernel's OS version, build, Darwin/XNU, product, board, and SoC constants with values verified from the 22H401 firmware.
- Recheck launchd jobs, wallpaper/PosterBoard initialization, and Chronod/widget services against the extracted 22H401 filesystem.
- Build and test the app and boot the resulting guest before publishing an installable release.

## Safety gate

Until the archive metadata and three-image extraction are implemented and tested, the app must not advertise this firmware as installed or offer an iOS 18.7.13 release build. The existing iOS firmware constants and installer are not an iOS 18 implementation.
