# magisk-boot-patcher

Native Windows C++20 CLI tool for patching Android boot images (`boot.img`, `init_boot.img`, `vendor_boot.img`) with Magisk v31.1 (`31100`).

## Features

- Direct one-command boot image patching matching Magisk v31.1 (`boot_patch.sh`)
- Automatic decompression of compressed input boot images (`.lz4`, `.gz`, `.xz`, `.bz2`, `.lzma`, e.g. Samsung `boot.img.lz4`) and automatic LZ4 recompression when `-o` ends with `.lz4`
- Embedded official Magisk v31.1 payloads for `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86`
- Automatic target architecture detection from kernel header or ramdisk ELF binaries
- Optional external APK loading (`--apk Magisk.apk`)
- Full `magiskboot` command suite: `unpack`, `repack`, `cpio`, `dtb`, `hexpatch`, `split`, `sha1`, `compress`, `decompress`, `verify`, `sign-avb1`, `sign-chromeos`, `cleanup`
- Supports AOSP v0-v4, `vendor_boot` v3-v4, Samsung PXA/DHTB/SEANDROID/`SignerVer02`, MTK, ARM32 `zImage`, AVB 1.0, AVB 2.0 (`VBMeta`), ChromeOS, and compression formats (`gzip`, `xz` + BCJ, `lzma`, `bzip2`, `lz4`, `lz4_legacy`, `lz4_lg`)
- Single standalone x64 executable linked statically against CRT and Windows CNG (`bcrypt.dll`, `crypt32.dll`)

## Usage

```powershell
magiskpatch.exe patch boot.img -o magisk_patched.img
magiskpatch.exe patch boot.img.lz4 -o magisk_patched.img
magiskpatch.exe patch boot.img.lz4 -o boot_patched.img.lz4 --patch-vbmeta
```

Common options:

```powershell
magiskpatch.exe patch init_boot.img -o patched.img --arch arm64 --patch-vbmeta
magiskpatch.exe patch boot.img -o patched.img --no-keep-verity --no-keep-forceencrypt
magiskpatch.exe patch boot.img -o patched.img --recovery --legacy-sar
magiskpatch.exe patch boot.img -o patched.img --preinit-device metadata
magiskpatch.exe patch boot.img -o patched.img --apk Magisk-v31.1.apk
```

Low-level commands:

```powershell
magiskpatch.exe unpack boot.img
magiskpatch.exe repack boot.img new-boot.img
magiskpatch.exe cpio ramdisk.cpio ls
magiskpatch.exe dtb dtb print -f
magiskpatch.exe verify boot.img
magiskpatch.exe sign-avb1 boot.img
magiskpatch.exe sign-chromeos boot.img out.img
```

## Build on Windows

Requirements: Visual Studio 2022/2026 Build Tools (MSVC x64), CMake 3.24+, Ninja.

```cmd
vcvars64.bat
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target magiskpatch -j
```

Output binary: `build\magiskpatch.exe`.

## License

GNU General Public License v3.0. Based on [topjohnwu/Magisk](https://github.com/topjohnwu/Magisk).
