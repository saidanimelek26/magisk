cmake_minimum_required(VERSION 3.24)
project(magiskpatch LANGUAGES C CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_library(zlib_static STATIC
    third_party/zlib/adler32.c
    third_party/zlib/compress.c
    third_party/zlib/crc32.c
    third_party/zlib/deflate.c
    third_party/zlib/gzclose.c
    third_party/zlib/gzlib.c
    third_party/zlib/gzread.c
    third_party/zlib/gzwrite.c
    third_party/zlib/infback.c
    third_party/zlib/inffast.c
    third_party/zlib/inflate.c
    third_party/zlib/inftrees.c
    third_party/zlib/trees.c
    third_party/zlib/uncompr.c
    third_party/zlib/zutil.c
)
target_include_directories(zlib_static PUBLIC third_party/zlib)
target_compile_definitions(zlib_static PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)

add_library(lz4_static STATIC
    third_party/lz4/lib/lz4.c
    third_party/lz4/lib/lz4hc.c
    third_party/lz4/lib/lz4frame.c
    third_party/lz4/lib/xxhash.c
)
target_include_directories(lz4_static PUBLIC third_party/lz4/lib)
target_compile_definitions(lz4_static PRIVATE _CRT_SECURE_NO_WARNINGS)

set(BZ_VERSION "1.0.8")
configure_file(third_party/bzip2/bz_version.h.in "${CMAKE_CURRENT_BINARY_DIR}/bzip2_gen/bz_version.h" @ONLY)

add_library(bzip2_static STATIC
    third_party/bzip2/blocksort.c
    third_party/bzip2/bzlib.c
    third_party/bzip2/compress.c
    third_party/bzip2/crctable.c
    third_party/bzip2/decompress.c
    third_party/bzip2/huffman.c
    third_party/bzip2/randtable.c
)
target_include_directories(bzip2_static PUBLIC third_party/bzip2 "${CMAKE_CURRENT_BINARY_DIR}/bzip2_gen")
target_compile_definitions(bzip2_static PRIVATE _CRT_SECURE_NO_WARNINGS)

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(ENABLE_NLS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(CREATE_XZ_SYMLINKS OFF CACHE BOOL "" FORCE)
set(CREATE_LZMA_SYMLINKS OFF CACHE BOOL "" FORCE)
set(ENABLE_DOXYGEN OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/xz EXCLUDE_FROM_ALL)

add_executable(magiskpatch
    src/main.cpp
    src/common.cpp
    src/format.cpp
    src/compress.cpp
    src/crypto.cpp
    src/patch.cpp
    src/dtb.cpp
    src/zimage.cpp
    src/cpio.cpp
    src/bootimg.cpp
    src/zip_apk.cpp
    src/patcher.cpp
    src/resources.rc
)

target_include_directories(magiskpatch PRIVATE src third_party/xz/src/liblzma/api)
target_compile_definitions(magiskpatch PRIVATE _CRT_SECURE_NO_WARNINGS LZMA_API_STATIC)
if(MSVC)
    target_compile_options(magiskpatch PRIVATE /W4 /wd4996 /EHsc /utf-8)
endif()

target_link_libraries(magiskpatch PRIVATE
    zlib_static
    lz4_static
    bzip2_static
    liblzma
    bcrypt
    crypt32
)
