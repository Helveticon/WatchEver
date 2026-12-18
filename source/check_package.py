#!/usr/bin/env python3
"""Validate our .deb with strict, parent-first file creation in an empty root."""
from pathlib import Path, PurePosixPath
import argparse
import io
import tarfile
import tempfile


def members(path):
    data = Path(path).read_bytes()
    if data[:8] != b"!<arch>\n":
        raise ValueError("Invalid ar signature")
    offset, result = 8, {}
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("Invalid ar member header")
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58])
        content = data[offset + 60:offset + 60 + size]
        if len(content) != size or name in result:
            raise ValueError("Truncated or duplicate ar member")
        result[name] = content
        offset += 60 + size + size % 2
    if result.get("debian-binary") != b"2.0\n":
        raise ValueError("Unsupported deb version")
    return result


def strict_unpack(content, root):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"Unsafe member: {member.name}")
            if member.uid or member.gid:
                raise ValueError(f"Non-root ownership: {member.name}")
            target = root.joinpath(*path.parts)
            if member.isdir():
                # Deliberately no parents=True: archive must create them first.
                target.mkdir(exist_ok=True)
            elif member.isfile():
                if path.as_posix() in files:
                    raise ValueError(f"Duplicate file: {member.name}")
                data = archive.extractfile(member).read()
                with target.open("wb") as output:
                    output.write(data)
                target.chmod(member.mode)
                files[path.as_posix()] = data
            else:
                raise ValueError(f"Unexpected member type: {member.name}")
    return files


def validate_package(path, expected_library=None, expected_curves=None):
    parts = members(path)
    with tempfile.TemporaryDirectory(prefix="pairing-deb-check-") as directory:
        root = Path(directory)
        control_root, data_root = root / "control", root / "data"
        control_root.mkdir()
        data_root.mkdir()
        control = strict_unpack(parts["control.tar.gz"], control_root)["control"].decode()
        files = strict_unpack(parts["data.tar.gz"], data_root)
        base = "var/jb/Library/MobileSubstrate/DynamicLibraries/PairingFraming"
        docs = "var/jb/usr/share/doc/local.pairback.framing/"
        wanted = {base + ".dylib", base + ".plist", docs + "mlkem-native-LICENSE", docs + "mlkem-native-SOURCE.md"}
        version = next(line.split(':',1)[1].strip() for line in control.splitlines() if line.startswith('Version:'))
        if tuple(int(v) for v in version.split('-')[0].split('.')) >= (0,4,1):
            wanted.add('var/jb/usr/lib/PairingOpticalCurves.dylib')
        if set(files) != wanted:
            raise ValueError("Unexpected payload files")
        if expected_library and files[base + ".dylib"] != Path(expected_library).read_bytes():
            raise ValueError("Packaged library differs from verified build")
        if expected_curves and files['var/jb/usr/lib/PairingOpticalCurves.dylib'] != Path(expected_curves).read_bytes():
            raise ValueError('Packaged CryptoKit companion differs from verified build')
        print(f"PASS: control and all {len(files)} payload files created in empty roots, without implicit parent creation")
        return control, files


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("package", type=Path)
    parser.add_argument("--expected-library", type=Path)
    args = parser.parse_args()
    validate_package(args.package, args.expected_library)
