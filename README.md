# WatchEver

Pair a newer Apple Watch with a jailbroken iPhone running iOS 18.1.1. WatchEver adapts the pairing exchange in `terminusd` so the stock Watch app can complete setup.

**[Download Beta 1](https://github.com/Helveticon/WatchEver/releases/tag/v0.5.19-beta.1)** · Experimental · Rootless

## What worked

One Series 8 completed setup on the second attempt with the same build. App Store, FaceTime and Apple Music worked afterward. The first attempt reached the paired screen, then lost the connection during setup.

| Component | Tested configuration |
| --- | --- |
| iPhone | iPhone 11, iOS 18.1.1 (22B91) |
| Watch | Series 8 GPS, 41 mm (Watch6,14), watchOS 26.6 (23U67) |
| Environment | Dopamine active, PairBack settings applied, watched disabled |

The tweak checks the iOS build and daemon binary before activating. Other builds and device combinations are unverified. PairBack settings were already present during testing. The package does not apply them automatically.

## Trying the beta

Keep a working pair intact. Use a test watch if possible. A failed setup may require erasing the watch before another attempt.

1. Check the configuration above. Disable competing pairing tweaks.
2. Download the `.deb` from the linked prerelease and open it in Sileo. It appears as **Pairing Framing Test 0.5.19** (`local.pairback.framing`). This is the original tested binary.
3. Restart userspace with Dopamine active, then open Watch and use camera pairing. Follow the normal setup and ownership prompts.

## Known issues

Card provisioning in Apple Pay, Find People locations, Find My Watch status, automatic app installation and some watch face edits had problems on the test pair. Blood Oxygen measurements also failed offline. The cause of each issue remains open. Notification delivery and reconnect reliability need more testing.

## Reporting a problem

[Open an issue](https://github.com/Helveticon/WatchEver/issues/new) with both device models, OS builds, tweak version, the last screen reached and the exact error. Remove account information, serial numbers and device addresses from screenshots. Keep full system logs private.

## Credits

[PairBack](https://github.com/RomashkaTea/apple-pairback) for pairing settings, [apple_watch_connector](https://github.com/LordixDemon/apple_watch_connector) for protocol reference, and [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.0.0 for ML-KEM. The package includes the library's MIT license.
