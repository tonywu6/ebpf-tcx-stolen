cmake_minimum_required(VERSION 3.16)

set(CMAKE_C_COMPILER clang)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

project(ebpf-tcx-stolen C)

set(LIBBPF_INCLUDE_DIR ${CMAKE_CURRENT_BINARY_DIR}/libbpf)
set(LIBBPF_LIBRARIES ${CMAKE_CURRENT_BINARY_DIR}/libbpf/libbpf.a)

set(SHARED_CFLAGS -Werror -Wall -Wextra -Wconversion -Wsign-conversion)

include(ExternalProject)
ExternalProject_Add(libbpf
    PREFIX libbpf
    SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/libbpf/src
    CONFIGURE_COMMAND ""
    BUILD_COMMAND make
        BUILD_STATIC_ONLY=1
        OBJDIR=${LIBBPF_INCLUDE_DIR}/libbpf
        DESTDIR=${LIBBPF_INCLUDE_DIR}
        INCLUDEDIR=
        LIBDIR=
        UAPIDIR=
        install
        install_uapi_headers
    BUILD_IN_SOURCE TRUE
    INSTALL_COMMAND ""
    STEP_TARGETS build)

set(BPFTOOL_DIR ${CMAKE_CURRENT_BINARY_DIR}/bpftool)
set(BPFTOOL_EXE ${BPFTOOL_DIR}/bootstrap/bpftool)

ExternalProject_Add(bpftool
    PREFIX bpftool
    SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/bpftool/src
    CONFIGURE_COMMAND ""
    BUILD_COMMAND make bootstrap
        OUTPUT=${BPFTOOL_DIR}/
    BUILD_IN_SOURCE TRUE
    INSTALL_COMMAND ""
    STEP_TARGETS build)

if(${CMAKE_SYSTEM_PROCESSOR} MATCHES "x86_64")
  set(ARCH "x86")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "arm")
  set(ARCH "arm")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "aarch64")
  set(ARCH "arm64")
endif()

set(VMLINUX_H ${CMAKE_CURRENT_BINARY_DIR}/vmlinux.h)

add_custom_target(vmlinux.h
    COMMAND ${BPFTOOL_EXE} btf dump file
        /sys/kernel/btf/vmlinux format c
        > ${VMLINUX_H}
    BYPRODUCTS ${VMLINUX_H}
    VERBATIM)
add_dependencies(vmlinux.h
    bpftool)

add_library(main.bpf.o OBJECT
    src/main.bpf.c)
target_compile_options(main.bpf.o PRIVATE
    -g -O2 -target bpf -D__TARGET_ARCH_${ARCH} ${SHARED_CFLAGS})
target_include_directories(main.bpf.o SYSTEM PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}
    ${LIBBPF_INCLUDE_DIR})
add_dependencies(main.bpf.o
    libbpf vmlinux.h)

set(SKELETON_H ${CMAKE_CURRENT_BINARY_DIR}/main.skel.h)

add_custom_target(main.skel.h ALL
    COMMAND ${BPFTOOL_EXE} gen skeleton
        $<TARGET_OBJECTS:main.bpf.o> name main_bpf
        > ${SKELETON_H}
    BYPRODUCTS ${SKELETON_H}
    VERBATIM)
add_dependencies(main.skel.h
    libbpf bpftool main.bpf.o)

add_executable(main
    src/main.c)
target_compile_options(main PRIVATE
    -g -O2 ${SHARED_CFLAGS})
target_link_libraries(main
    ${LIBBPF_LIBRARIES} -lelf -lz)
target_include_directories(main SYSTEM PRIVATE
    ${LIBBPF_INCLUDE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR})
add_dependencies(main
    libbpf main.skel.h)
