#!/usr/bin/env python3
"""Build and validate a rootless package without modifying a connected device."""
from pathlib import Path, PurePosixPath
import argparse
import gzip
import io
import plistlib
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
DIST = ROOT / "dist"
VERSION = "0.5.19"


def run(args):
    subprocess.run([str(x) for x in args], cwd=ROOT, check=True)


def tool(*args):
    return subprocess.check_output(["xcrun", *args], text=True).strip()


def archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        directories = set()
        for path, content, mode in entries:
            path = PurePosixPath(path)
            if path.is_absolute() or ".." in path.parts or path == PurePosixPath("."):
                raise ValueError(f"Invalid package member: {path}")
            # dpkg does not synthesize missing parent directories for files.
            # Emit every parent before its first child, including fresh doc dirs.
            for parent in reversed(path.parents):
                if parent in directories:
                    continue
                directory = tarfile.TarInfo("./" if parent == PurePosixPath(".") else f"./{parent}/")
                directory.type, directory.mode, directory.mtime = tarfile.DIRTYPE, 0o755, 0
                directory.uid = directory.gid = 0
                directory.uname = directory.gname = "root"
                tar.addfile(directory)
                directories.add(parent)
            item = tarfile.TarInfo(f"./{path}")
            item.size, item.mode, item.mtime = len(content), mode, 0
            item.uid = item.gid = 0
            item.uname = item.gname = "root"
            tar.addfile(item, io.BytesIO(content))
    return gzip.compress(buffer.getvalue(), mtime=0)


def deb(members):
    result = bytearray(b"!<arch>\n")
    for name, content in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n"
        assert len(header) == 60
        result += header.encode("ascii") + content
        if len(content) % 2:
            result += b"\n"
    return result


def make_package(combined, curves):
    # Packaging revisions can reuse a verified library without changing its runtime version.
    run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", combined])
    run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", curves])
    with (ROOT / "PairingFraming.plist").open("rb") as file:
        manifest = plistlib.load(file)
    assert manifest == {"Filter": {"Executables": ["terminusd"]}}
    crypto = ROOT / "MLKEM"
    control = f"""Package: local.pairback.framing
Name: Pairing Framing Test
Version: {VERSION}
Architecture: iphoneos-arm64
Description: Experimental native IKE teardown and candidate pipe cleanup before control-link release, fresh native OOB SMP and Watch registration handoff for iOS 18.1.1 build 22B91. Device validation required.
Maintainer: Local Device Research
Author: Local Device Research
Section: Tweaks
Depends: firmware (>= 18.1.1), firmware (<< 18.2), mobilesubstrate
""".encode()
    control_tar = archive([("./control", control, 0o644)])
    base = "./var/jb/Library/MobileSubstrate/DynamicLibraries/"
    data_tar = archive([
        (base + "PairingFraming.dylib", combined.read_bytes(), 0o755),
        (base + "PairingFraming.plist", (ROOT / "PairingFraming.plist").read_bytes(), 0o644),
        ("./var/jb/usr/lib/PairingOpticalCurves.dylib", curves.read_bytes(), 0o755),
        ("./var/jb/usr/share/doc/local.pairback.framing/mlkem-native-LICENSE", (crypto / "vendor/LICENSE").read_bytes(), 0o644),
        ("./var/jb/usr/share/doc/local.pairback.framing/mlkem-native-SOURCE.md", (crypto / "SOURCE.md").read_bytes(), 0o644),
    ])
    package = DIST / f"local.pairback.framing_{VERSION}_iphoneos-arm64.deb"
    DIST.mkdir(exist_ok=True)
    package.write_bytes(deb([("debian-binary", b"2.0\n"),
                             ("control.tar.gz", control_tar), ("data.tar.gz", data_tar)]))
    from check_package import validate_package
    validate_package(package, combined, curves)
    print(f"PACKAGE: {package}")
    return package


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference-binary", type=Path)
    parser.add_argument("--reference-framework", type=Path)
    args = parser.parse_args()
    if args.reference_framework:
        from check_native_reference import check, check_corebluetooth
        check(args.reference_framework.resolve())
        check_corebluetooth(args.reference_framework.resolve().parent.parent / "CoreBluetooth.framework/CoreBluetooth")
    BUILD.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    clang = tool("--find", "clang")
    swift = tool("--find", "swiftc")
    common = ["-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-O2"]
    sources = [ROOT / "Framing.m", ROOT / "Guard.m", ROOT / "Shim.m", ROOT / "HookProvider.m", ROOT / "ControlRelease.m", ROOT / "OpticalPSK.m", ROOT / "OpticalProbe.m", ROOT / "OpticalMaterial.m", ROOT / "NativeKeys.m", ROOT / "NormalRecovery.m", ROOT / "ModernNormal.m"]
    mac_sdk = tool("--sdk", "macosx", "--show-sdk-path")
    def objc_objects(label, paths, target_flags, defines=()):
        result = []
        for source in paths:
            obj = BUILD / f"{source.stem}.{label}.o"
            run([clang, *common, *target_flags, *defines, "-fvisibility=hidden", "-c", source, "-o", obj])
            result.append(obj)
        return result
    def curve_object(label, swift_flags, testing=False):
        obj = BUILD / f"OpticalCurves.{label}.o"
        run([swift, "-parse-as-library", "-emit-object", "-O", "-whole-module-optimization",
             "-module-cache-path", BUILD / "swift-module-cache",
             "-module-name", "PairingOpticalCurve", *swift_flags,
             *(["-D", "PB_OPTICAL_SWIFT_TESTS"] if testing else []), ROOT / "OpticalCurves.swift", "-o", obj])
        return obj
    curve_test = curve_object("tests", ["-sdk", mac_sdk], testing=True)
    curve_host_library = BUILD / "PairingOpticalCurves.host.dylib"
    run([swift, "-emit-library", "-sdk", mac_sdk, curve_test, "-framework", "Foundation",
         "-framework", "CryptoKit", "-o", curve_host_library])
    curve_loader_test = BUILD / "curve-loader-tests"
    run([clang, *common, "-isysroot", mac_sdk, ROOT / "CurveLoaderTests.m",
         "-framework", "Foundation", "-o", curve_loader_test])
    run([curve_loader_test, curve_host_library])
    release_tests = BUILD / "control-release-tests"
    run([clang, *common, "-DPB_CONTROL_RELEASE_TESTING=1", "-isysroot", mac_sdk, ROOT / "ControlRelease.m", ROOT / "ControlReleaseTests.m",
         "-framework", "Foundation", "-o", release_tests])
    run([release_tests])
    optical_tests = BUILD / "optical-tests"
    optical_objects = objc_objects("optical-tests", [
         ROOT / "OpticalPSK.m", ROOT / "OpticalProbe.m", ROOT / "OpticalMaterial.m", ROOT / "OpticalTests.m",
         ROOT / "Guard.m", ROOT / "HookProvider.m", ROOT / "NativeKeys.m", ROOT / "NativeKeysFixture.m", ROOT / "NormalRecovery.m", ROOT / "ModernNormal.m"], ["-isysroot", mac_sdk], ["-DPB_OPTICAL_TESTING=1"])
    run([swift, "-sdk", mac_sdk, *optical_objects, curve_test, "-framework", "Foundation",
         "-framework", "Security", "-framework", "CryptoKit", "-o", optical_tests])
    run([optical_tests])
    native_test_objects = objc_objects("native-key-tests", [ROOT / "NativeKeysTests.m"], ["-isysroot", mac_sdk], ["-DPB_NATIVE_KEYS_TESTING=1"])
    native_test_objects += [BUILD / f"{name}.optical-tests.o" for name in ("NativeKeys","NativeKeysFixture","OpticalMaterial","OpticalPSK","Guard")]
    run([swift,"-sdk",mac_sdk,*native_test_objects,curve_test,"-framework","Foundation","-framework","Security","-framework","CryptoKit","-o",BUILD / "native-key-tests"])
    run([BUILD / "native-key-tests"])
    normal_tests = BUILD / "normal-recovery-tests"
    run([clang,*common,"-DPB_NORMAL_TESTING=1","-isysroot",mac_sdk,ROOT / "NormalRecovery.m",ROOT / "NormalRecoveryTests.m",ROOT / "Guard.m","-framework","Foundation","-o",normal_tests])
    run([normal_tests])
    modern_tests = BUILD / "modern-normal-tests"
    run([clang,*common,"-DPB_MODERN_TESTING=1","-isysroot",mac_sdk,ROOT / "ModernNormal.m",ROOT / "ModernNormalTests.m",ROOT / "Guard.m","-framework","Foundation","-o",modern_tests])
    run([modern_tests])
    if args.reference_binary:
        from check_optical_reference import check_register
        check_register(args.reference_binary.resolve())
        from check_control_pipe_reference import check as check_control_pipe
        check_control_pipe(args.reference_binary.resolve())
        from check_native_keys_reference import check as check_native_keys
        check_native_keys(args.reference_binary.resolve())
        from check_normal_reference import check as check_normal
        check_normal(args.reference_binary.resolve())
        from check_modern_reference import check as check_modern
        check_modern(args.reference_binary.resolve())
        from check_found_reference import check as check_found
        check_found(args.reference_binary.resolve())
    fixture_paths = []
    for name, flags in (("hook-provider", []), ("hook-provider-no-api", ["-DPB_FIXTURE_WITHOUT_HOOK=1"])):
        fixture = BUILD / f"{name}.dylib"
        run([clang, "-dynamiclib", "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
             "-isysroot", mac_sdk, *flags, ROOT / "HookProviderFixture.c", "-o", fixture])
        fixture_paths.append(fixture)
    provider_tests = BUILD / "hook-provider-tests"
    run([clang, *common, "-isysroot", mac_sdk, ROOT / "HookProvider.m", ROOT / "HookProviderTests.m",
         "-framework", "Foundation", "-o", provider_tests])
    for mode in ("explicit", "global"):
        run([provider_tests, *fixture_paths, mode])
    crypto = ROOT / "MLKEM"
    crypto_flags = ["-O2", "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden",
                    '-DMLK_CONFIG_FILE="PBMLKEMConfig.h"', "-I", crypto,
                    "-I", crypto / "vendor/mlkem"]
    crypto_sources = [crypto / "vendor/mlkem/mlkem_native.c", crypto / "PBMLKEM.c"]
    def crypto_objects(label, target_flags):
        objects = []
        for parameter in (1024,768):
            for source in crypto_sources:
                obj = BUILD / f"{source.stem}.{parameter}.{label}.o"
                run([clang, *crypto_flags, f"-DPB_MLKEM_PARAMETER={parameter}", *target_flags, "-c", source, "-o", obj])
                objects.append(obj)
        adapter = BUILD / f"NativeMLKEM.{label}.o"
        run([clang, "-fno-objc-arc", "-fblocks", *crypto_flags, *target_flags,
             "-c", crypto / "NativeMLKEM.m", "-o", adapter])
        return objects + [adapter]
    crypto_test = crypto_objects("tests", ["-isysroot", mac_sdk])
    for parameter in (1024,768):
        exe=BUILD / f"mlkem-{parameter}-tests"
        run([clang, *crypto_flags, f"-DPB_MLKEM_PARAMETER={parameter}", "-isysroot", mac_sdk, crypto / "MLKEMTests.c",
             *crypto_test[:-1], "-framework", "Security", "-o", exe])
        run([exe])
    proposal_test = BUILD / "NativeProposal.tests.o"
    run([clang, "-fno-objc-arc", "-Wall", "-Wextra", "-Werror", "-O2", "-DPB_TESTING=1",
         "-isysroot", mac_sdk, "-c", ROOT / "NativeProposal.m", "-o", proposal_test])
    test_objects = objc_objects("tests", [*sources, ROOT / "Tests.m"], ["-isysroot", mac_sdk], ["-DPB_TESTING=1"])
    run([swift, "-sdk", mac_sdk, *test_objects, proposal_test, *crypto_test, curve_test,
         "-framework", "Security", "-framework", "Foundation", "-framework", "CryptoKit", "-o", BUILD / "tests"])
    run([BUILD / "tests", *([args.reference_binary.resolve()] if args.reference_binary else [])])
    sdk = tool("--sdk", "iphoneos", "--show-sdk-path")
    binaries, curve_binaries = [], []
    for arch in ("arm64", "arm64e"):
        target = BUILD / f"PairingFraming.{arch}.dylib"
        proposal = BUILD / f"NativeProposal.{arch}.o"
        crypto_ios = crypto_objects(arch, ["-target", f"{arch}-apple-ios18.1", "-isysroot", sdk])
        run([clang, "-fno-objc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
             "-target", f"{arch}-apple-ios18.1", "-isysroot", sdk,
             "-fvisibility=hidden", "-c", ROOT / "NativeProposal.m", "-o", proposal])
        native_objects = objc_objects(arch, sources, ["-target", f"{arch}-apple-ios18.1", "-isysroot", sdk])
        curve_ios = curve_object(arch, ["-target", f"{arch}-apple-ios18.1", "-sdk", sdk])
        run([clang, "-target", f"{arch}-apple-ios18.1", "-isysroot", sdk, "-dynamiclib",
             *native_objects, proposal, *crypto_ios, "-framework", "Security", "-framework", "Foundation",
             "-install_name", "/var/jb/Library/MobileSubstrate/DynamicLibraries/PairingFraming.dylib",
             "-Wl,-dead_strip", "-o", target])
        curve_target = BUILD / f"PairingOpticalCurves.{arch}.dylib"
        run([swift, "-emit-library", "-target", f"{arch}-apple-ios18.1", "-sdk", sdk, curve_ios,
             "-framework", "Foundation", "-framework", "CryptoKit", "-Xlinker", "-install_name",
             "-Xlinker", "/var/jb/usr/lib/PairingOpticalCurves.dylib", "-Xlinker", "-dead_strip", "-o", curve_target])
        curve_binaries.append(curve_target)
        binaries.append(target)
    combined = BUILD / "PairingFraming.dylib"
    run([tool("--find", "lipo"), "-create", *binaries, "-output", combined])
    # The tweak needs no extra entitlements. A normal ad-hoc signature also
    # permits verification of both slices with Apple's codesign tool.
    run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", combined])
    run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", combined])
    curves = BUILD / "PairingOpticalCurves.dylib"
    run([tool("--find", "lipo"), "-create", *curve_binaries, "-output", curves])
    run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", curves])
    run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", curves])
    dependencies = subprocess.check_output(["xcrun", "otool", "-L", str(binaries[1])], text=True)
    assert 'CryptoKit.framework' not in dependencies and 'libswiftCore' not in dependencies
    print('PASS: main adapter has no strong Swift/CryptoKit dependency; native key source does not use Swift companion')
    make_package(combined, curves)
    run([tool("--find", "lipo"), "-info", combined])


if __name__ == "__main__":
    main()
