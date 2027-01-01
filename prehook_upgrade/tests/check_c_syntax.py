# -*- coding: utf-8 -*-
"""用 host clang -fsyntax-only 配合最小 stub 头检查 C 源码语法（不生成 BPF 字节码）。"""
import os, subprocess, tempfile, re

base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ebpf')
tmp = tempfile.mkdtemp(prefix='tg_cstub_')
os.makedirs(os.path.join(tmp, 'bpf'), exist_ok=True)

# 最小 vmlinux.h stub（提供用到的内核类型与结构体字段）
vmlinux = r'''
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned char __u8;
typedef unsigned short umode_t;
typedef int pid_t;
#define SIGPIPE 13
struct qstr { __u32 len; const char *name; };
struct dentry { unsigned int d_flags; struct qstr d_name; struct dentry *d_parent; };
struct path { struct dentry *dentry; void *mnt; };
struct file { int f_flags; struct path f_path; };
struct inode { int dummy; };
struct iattr { unsigned int ia_valid; };
'''
open(os.path.join(tmp, 'vmlinux.h'), 'w').write(vmlinux)

bpf_helpers = r'''
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[(val)]
#define __type(name, val) typeof(val) *name
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_F_NO_PREALLOC 1
#define __noinline __attribute__((noinline))
static void *bpf_map_lookup_elem(void *map, const void *key) { return 0; }
static long bpf_map_update_elem(void *map, const void *key, const void *val, unsigned long long flags) { return 0; }
static long bpf_map_delete_elem(void *map, const void *key) { return 0; }
static long bpf_probe_read_kernel(void *dst, unsigned long long size, const void *unsafe_ptr) { return 0; }
static unsigned long long bpf_get_current_uid_gid(void) { return 0; }
static unsigned long long bpf_get_current_pid_tgid(void) { return 0; }
static long bpf_get_current_comm(void *buf, int size) { return 0; }
static unsigned long long bpf_ktime_get_coarse_ns(void) { return 0; }
static void *bpf_ringbuf_reserve(void *ringbuf, unsigned long long size, unsigned long long flags) { return 0; }
static void bpf_ringbuf_submit(void *data, unsigned long long flags) {}
#define BPF_CORE_READ(s, a) ((s)->a)
'''
open(os.path.join(tmp, 'bpf', 'bpf_helpers.h'), 'w').write(bpf_helpers)
open(os.path.join(tmp, 'bpf', 'bpf_tracing.h'), 'w').write(
    '#define BPF_PROG(name, args...) name(args)\n')
open(os.path.join(tmp, 'bpf', 'bpf_core_read.h'), 'w').write('')

# loader.c stub 头（libbpf 仅声明用到的函数签名）
libbpf_stub = r'''
#include <linux/types.h>
typedef unsigned int __u32;
struct bpf_object; struct bpf_program; struct bpf_link; struct ring_buffer;
struct bpf_map { int fd; };
struct btf { int dummy; };
#define LIBBPF_STRICT_ALL 0
static int libbpf_set_strict_mode(int m) { return 0; }
static void *libbpf_get_error(const void *p) { return 0; }
static struct bpf_object *bpf_object__open_file(const char *p, const void *o) { return 0; }
static int bpf_object__load(struct bpf_object *o) { return 0; }
static void bpf_object__close(struct bpf_object *o) {}
static struct bpf_program *bpf_object__next_program(struct bpf_object *o, struct bpf_program *p) { return 0; }
static struct bpf_program *bpf_object__find_program_by_name(struct bpf_object *o, const char *n) { return 0; }
static const char *bpf_program__name(const struct bpf_program *p) { return ""; }
static struct bpf_link *bpf_program__attach(struct bpf_program *p) { return 0; }
static void bpf_link__destroy(struct bpf_link *l) {}
struct bpf_map *bpf_object__find_map_by_name(struct bpf_object *o, const char *name);
static int bpf_map__fd(struct bpf_map *m) { return m ? m->fd : -1; }
#include <stddef.h>
static struct ring_buffer *ring_buffer__new(int fd, int (*cb)(void*, void*, size_t), void *ctx, const void *opts) { return 0; }
static void ring_buffer__free(struct ring_buffer *rb) {}
static int ring_buffer__poll(struct ring_buffer *rb, int timeout_ms) { return 0; }
static int bpf_map_get_next_key(int fd, const void *key, void *next_key) { return 0; }
static int bpf_map_delete_elem(int fd, const void *key) { return 0; }
static int bpf_map_update_elem(int fd, const void *key, const void *value, unsigned long long flags) { return 0; }
#define BPF_ANY 0
#define bpf_object__for_each_program(pos, obj) \
    for ((pos) = bpf_object__next_program((obj), 0); (pos) != 0; (pos) = bpf_object__next_program((obj), (pos)))
'''
# BPF_CORE_READ 在 host 下定义为宏，之前 bpf_helpers.h 中 #define 即可
os.makedirs(os.path.join(tmp, 'linux'), exist_ok=True)
open(os.path.join(tmp, 'linux', 'types.h'), 'w').write(
    'typedef unsigned int __u32; typedef unsigned long long __u64; typedef unsigned char __u8;\n')
open(os.path.join(tmp, 'bpf', 'libbpf.h'), 'w').write(libbpf_stub)
open(os.path.join(tmp, 'bpf', 'bpf.h'), 'w').write('/* bpf.h stub */\n')

# 编译 BPF C 语法
for flags, src in [(['-D__TARGET_ARCH_x86'], 'tg_prehook.bpf.c'), (['-DTG_HOST_TEST', '-Dstruct_lpm=nothing'], 'loader.c')]:
    cmd = ['clang', '-fsyntax-only', '-Wall', '-Wno-unused-function', '-Wno-unused-variable',
           '-I' + tmp, '-I' + base] + flags + [os.path.join(base, src)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    print(src, 'rc=', r.returncode)
    if r.stderr.strip():
        print(r.stderr[:3000])
