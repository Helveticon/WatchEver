# WatchEver

Pair a newer Apple Watch with a jailbroken iPhone running iOS 18. WatchEver adapts the pairing exchange in `terminusd` so the stock Watch app can complete setup.

**[Download Beta 1](https://github.com/Helveticon/WatchEver/releases/tag/v0.5.19-beta.1)** · Experimental · Rootless

## Everyday use

Once paired, the Series 8 works very well in daily use. The App Store, FaceTime and Apple Music all work. **Some features only work when the iPhone’s jailbreak is inactive.** See [known issues](#known-issues) for details.

## Tested configuration

Beta 1 completed setup on the second attempt. The first attempt lost the connection after the Watch app showed the paired screen.

| Component | Tested configuration |
| --- | --- |
| iPhone | iPhone 11, iOS 18.1.1 (22B91) |
| Watch | Series 8 GPS, 41 mm (Watch6,14), watchOS 26.6 (23U67) |
| During pairing | Dopamine active, PairBack settings applied, watched disabled |

The tweak checks the iOS build and daemon binary before activating. Beta 1 requires iOS 18.1.1 (22B91). Other device combinations remain unverified. PairBack settings were already present during testing. The package does not apply them automatically.

## Trying the beta

Keep a working pair intact. Use a test watch if possible. A failed setup may require erasing the watch before another attempt.

1. Check the configuration above. Disable competing pairing tweaks.
2. Download the `.deb` from the linked prerelease and open it in Sileo. It appears as **Pairing Framing Test 0.5.19** (`local.pairback.framing`). This is the original tested binary.
3. Restart userspace with Dopamine active, then open Watch and use camera pairing. Follow the normal setup and ownership prompts.

## Known issues

After pairing, we tested the same devices with Dopamine active and inactive.

| Feature | Jailbreak active | Jailbreak inactive |
| --- | --- | --- |
| Blood Oxygen tracking | Unavailable | Works |
| Respiratory rate tracking | Unavailable | Works |
| Apple Pay card sync to the watch | Fails | Works |
| Overnight wrist temperature tracking | No readings | No readings |

For Apple Pay, disable the jailbreak on the iPhone before syncing cards to the watch. This observation covers card setup only.

Find My remains unreliable. Find People can list contacts without showing their locations, and the Apple Account page can show Find My Watch as off.

Automatic app installation and some watch face edits also failed in earlier tests. We haven’t confirmed whether disabling the jailbreak helps with either issue. Notification delivery and reconnect reliability still need more testing.

## Source and package

[Beta 1 source](source/) includes the tweak, tests, build scripts and vendored dependencies. On macOS with Xcode and the iOS SDK installed, run `python3 build.py` from `source/`. Build output goes to `source/dist/`.

The [original .deb](packages/local.pairback.framing_0.5.19_iphoneos-arm64.deb) matches the release asset. Run `shasum -a 256 -c SHA256SUMS` from [packages/](packages/) to verify it. The source was added after the Beta 1 tag. Use the main branch for the code.

## Reporting a problem

[Open an issue](https://github.com/Helveticon/WatchEver/issues/new) with both device models, OS builds, tweak version, the last screen reached and the exact error. Remove account information, serial numbers and device addresses from screenshots. Keep full system logs private.

## Credits

[PairBack](https://github.com/RomashkaTea/apple-pairback) for pairing settings, [apple_watch_connector](https://github.com/LordixDemon/apple_watch_connector) for protocol reference, and [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.0.0 for ML-KEM. The package includes the library's MIT license.
