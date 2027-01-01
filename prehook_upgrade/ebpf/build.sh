#!/usr/bin/env bash
# 编译 tg_prehook BPF LSM 示例与 loader（需在目标 Linux 机器上执行）
# 依赖：clang、llvm、libbpf-dev（或 libbpf-devel）、elfutils-libelf-devel、zlib-devel、bpftool
set -euo pipefail

cd "$(dirname "$0")"

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  BPF_ARCH="x86" ;;
    aarch64) BPF_ARCH="arm64" ;;
    *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "内核未开启 BTF（/sys/kernel/btf/vmlinux 不存在），BPF CO-RE 无法编译加载" >&2
    exit 1
fi

# 1. 从运行中内核导出 BTF 类型头（保证结构体字段偏移与本机内核完全一致）
if ! command -v bpftool >/dev/null 2>&1; then
    echo "未找到 bpftool（Debian/Ubuntu: apt install bpftool; RHEL/CentOS: yum install bpftool）" >&2
    exit 1
fi
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# 2. 编译 BPF LSM 目标文件
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_${BPF_ARCH} \
    -I. -c tg_prehook.bpf.c -o tg_prehook.bpf.o

# 3. 编译用户态 loader
cc -O2 -Wall -o tg_prehook_loader loader.c -lbpf -lelf -lz

echo "编译成功："
ls -la tg_prehook.bpf.o tg_prehook_loader
