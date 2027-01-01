// SPDX-License-Identifier: GPL-2.0
/*
 * tg_prehook.bpf.c —— 防篡改「前置拦截」eBPF 最小示例（BPF LSM）
 * =============================================================
 * 编译（在目标 Linux 上执行，见 build.sh）：
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -c tg_prehook.bpf.c -o tg_prehook.bpf.o
 *   （arm64 用 -D__TARGET_ARCH_arm64）
 *
 * 为什么用 BPF LSM 而不是 tracepoint / kprobe / sys_enter：
 *   tracepoint 只能观测，返回值被内核忽略，文件已被篡改后才收到通知；
 *   BPF LSM 返回 -EPERM 会在 VFS 权限检查阶段同步拒绝系统调用，消除篡改窗口。
 *
 * 环境要求：
 *   - Linux >= 5.7（BPF LSM 引入版本），CONFIG_BPF_LSM=y、CONFIG_BPF_SYSCALL=y；
 *   - 启动参数 lsm=...,bpf 已生效：/sys/kernel/security/lsm 中包含 bpf；
 *   - CAP_SYS_ADMIN 或 CAP_BPF + CAP_PERFMON（root 默认具备）；
 *   - 若走 LPM_TRIE 需要 CONFIG_BPF_LSM + 标准 map 支持。
 *
 * 内核态与用户态分工（避免用户态回调死锁的关键设计）：
 *   - 同步拒绝决策必须在 BPF 内核态完成，不能每次 open/unlink 都异步等用户态回包——
 *     因为拦截服务自己写 SQLite、读配置文件也会触发 LSM，等回包会把自己阻塞形成死锁。
 *   - 内核做精确策略匹配（LPM 保护目录 → 排除/放行前缀(带到期时间戳) → 后缀 → UID/GID/COMM/PID
 *     → 动作位掩码），返回 -EPERM 并通过 ringbuf 异步推送已拦截事件；
 *   - 用户态 loader.c 把 policy.txt 同步到 Map，消费 ringbuf 输出 NDJSON；
 *     prehook_service.py 入库、Webhook，并处理复杂通配规则的展开。
 *
 * 栈预算：整条调用链栈使用 < 360B（内核 BPF 栈上限 512B），单 LPM key 复用，不依赖 bpf_d_path。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef NULL
#define NULL ((void *)0)
#endif
#ifndef EPERM
#define EPERM 1   /* Operation not permitted（-EPERM = -1） */
#endif

#define TG_ATTR_MODE 1
#define TG_ATTR_UID  2
#define TG_ATTR_GID  4

#include "tg_common.h"

/* ---- Maps ---- */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tg_cfg_val);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct tg_lpm_key);
    __type(value, struct tg_dir_val);
} protected_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct tg_lpm_key);
    __type(value, struct tg_allow_val);
} allow_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} allow_uids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} allow_gids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, char[TG_COMM_LEN]);
    __type(value, __u8);
} allow_comms SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} allow_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

/* ---- 工具函数（noinline 让 8 个钩子共享同一份 BPF 子程序指令） ---- */

static __attribute__((noinline)) __u32 cstr_len_max256(const char *s)
{
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        if (s[i] == '\0')
            return (__u32)i;
    }
    return MAX_PATH_LEN;
}

/*
 * 从 dentry 向父目录回溯，直接拼装进 key->path[0..]（保证 key->path[0] 为 '/'）。
 * 返回字符串长度（不含 NUL），失败返回 0。
 */
static __attribute__((noinline)) __u32 build_lpm_key(struct dentry *dentry, struct tg_lpm_key *key)
{
    int pos = MAX_PATH_LEN - 1;
    struct dentry *cur = dentry;
    __u32 total;

    key->path[pos] = '\0';
    #pragma unroll
    for (int level = 0; level < 16; level++) {
        struct dentry *parent = NULL;
        __u32 nlen = 0;
        char name[64];

        if (!cur)
            break;
        parent = BPF_CORE_READ(cur, d_parent);
        if (parent == cur || parent == NULL)
            break;
        nlen = BPF_CORE_READ(cur, d_name.len);
        if (nlen == 0 || nlen > 63)
            break;
        __builtin_memset(name, 0, sizeof(name));
        if (bpf_probe_read_kernel(name, 63, BPF_CORE_READ(cur, d_name.name)) < 0)
            break;

        if (pos <= 1)
            break;
        pos--;
        key->path[pos] = '/';
        for (int k = 0; k < 63; k++) {
            int idx = (int)nlen - 1 - k;
            if (idx < 0 || pos <= 1)
                break;
            pos--;
            key->path[pos] = name[idx];
        }
        cur = parent;
    }
    if (pos <= 0)
        return 0;
    if (key->path[pos] != '/') {
        pos--;
        key->path[pos] = '/';
    }
    total = (__u32)(MAX_PATH_LEN - 1 - pos);
    /* 前向把尾部拼好的字符串搬到 key->path[0..]（dest < src，重叠安全，索引受循环上界约束） */
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        int src = pos + i;
        if (src >= MAX_PATH_LEN) {
            key->path[i] = '\0';
            break;
        }
        key->path[i] = key->path[src];
        if (key->path[i] == '\0')
            break;
    }
    key->prefixlen = total * 8;
    return total;
}

/* 后缀匹配：dv->ext_count==0 不限后缀；否则 basename 以任一后缀结尾（大小写敏感保持简单） */
static __attribute__((noinline)) int suffix_match(const char *path, __u32 plen, struct tg_dir_val *dv)
{
    int boff = 0;
    int blen;

    if (dv->ext_count == 0)
        return 1;
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        if (i >= (int)plen || path[i] == '\0')
            break;
        if (path[i] == '/')
            boff = i + 1;
    }
    blen = (int)plen - boff;
    for (__u32 s = 0; s < MAX_EXTS; s++) {
        if (s >= dv->ext_count)
            break;
        int slen = 0;
        for (int j = 0; j < MAX_EXT_LEN; j++) {
            if (dv->exts[s][j] == '\0')
                break;
            slen++;
        }
        if (slen == 0 || slen > blen)
            continue;
        int ok = 1;
        for (int j = 0; j < MAX_EXT_LEN; j++) {
            if (j >= slen)
                break;
            if (path[boff + blen - slen + j] != dv->exts[s][j])
                ok = 0;
        }
        if (ok)
            return 1;
    }
    return 0;
}

static __attribute__((noinline)) int map_u32_has(void *map, __u32 k)
{
    return bpf_map_lookup_elem(map, &k) != NULL;
}

/* 核心判定：0 放行，-EPERM 拒绝 */
static __attribute__((noinline)) int enforce(struct tg_lpm_key *key, int action_id, __u32 act_bit)
{
    __u32 zero = 0;
    struct tg_cfg_val *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled)
        return 0;

    __u32 plen = key->prefixlen / 8;
    if (plen == 0)
        return 0;

    __u64 now_mono_ns = bpf_ktime_get_coarse_ns();   /* CLOCK_MONOTONIC 粗粒度纳秒 */
    __u64 ug = bpf_get_current_uid_gid();
    __u32 uid = (__u32)(ug & 0xffffffff);
    __u32 gid = (__u32)(ug >> 32);
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    /* 守护进程 / loader 自身 PID 豁免（保证自恢复与策略写入绝不自锁） */
    if (map_u32_has(&allow_pids, pid))
        return 0;

    /* 1. 路径匹配（LPM 最长前缀） */
    struct tg_dir_val *dv = bpf_map_lookup_elem(&protected_dirs, key);
    if (!dv)
        return 0;
    __u32 dplen = dv->plen;
    if (dplen == 0 || dplen > plen || dplen >= MAX_PATH_LEN)
        return 0;
    /* 目录边界：/www/a 不可误匹配 /www/abc */
    if (key->path[dplen] != '\0' && key->path[dplen] != '/' && key->path[dplen - 1] != '/')
        return 0;

    /* 2. 后缀过滤 */
    if (!suffix_match(key->path, plen, dv))
        return 0;

    /* 3. 白名单校验（放行前缀/排除目录带到期时间与目录边界 + UID + GID + COMM） */
    struct tg_allow_val *av = bpf_map_lookup_elem(&allow_paths, key);
    if (av && (av->mono_deadline_ns == 0 || av->mono_deadline_ns > now_mono_ns)) {
        __u32 aplen = av->plen;
        if (aplen > 0 && aplen <= plen && aplen < MAX_PATH_LEN) {
            if (aplen == plen || key->path[aplen] == '\0' || key->path[aplen] == '/' || key->path[aplen - 1] == '/')
                return 0;
        }
    }
    if (map_u32_has(&allow_uids, uid) || map_u32_has(&allow_gids, gid))
        return 0;
    char comm[TG_COMM_LEN];
    __builtin_memset(comm, 0, sizeof(comm));
    bpf_get_current_comm(comm, sizeof(comm));
    if (bpf_map_lookup_elem(&allow_comms, comm) != NULL)
        return 0;

    /* 4. 操作类型校验 */
    if (!(dv->actions_mask & act_bit))
        return 0;

    /* 5. 拒绝（ringbuf 满也不影响拒绝本身，绝不因日志拥塞放行篡改） */
    struct tg_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        ev->ts_ns = bpf_ktime_get_coarse_ns();
        ev->pid = pid;
        ev->uid = uid;
        ev->gid = gid;
        ev->action_id = (__u32)action_id;
        ev->rule_id = dv->rule_id;
        __builtin_memcpy(ev->comm, comm, TG_COMM_LEN);
        for (int i = 0; i < MAX_PATH_LEN; i++) {
            ev->path[i] = key->path[i];
            if (key->path[i] == '\0')
                break;
        }
        bpf_ringbuf_submit(ev, 0);
    }
    return -EPERM;
}

static __attribute__((noinline)) int enforce_dentry(struct dentry *dentry, int action_id, __u32 act_bit)
{
    struct tg_lpm_key key;
    __builtin_memset(&key, 0, sizeof(key));
    if (build_lpm_key(dentry, &key) == 0)
        return 0;
    return enforce(&key, action_id, act_bit);
}

/* ---------------- 9 类动作对应的 BPF LSM 钩子 ---------------- */

SEC("lsm/inode_create")
int BPF_PROG(tg_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    return enforce_dentry(dentry, AID_CREATE_FILE, ACT_CREATE_FILE);
}

/* file_open：O_ACCMODE(3) != O_RDONLY 或带 O_TRUNC(0x200) 视为修改文件 */
SEC("lsm/file_open")
int BPF_PROG(tg_file_open, struct file *file)
{
    int flags = BPF_CORE_READ(file, f_flags);
    if ((flags & 3) == 0 && !(flags & 0x200))
        return 0;
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    return enforce_dentry(dentry, AID_MODIFY_FILE, ACT_MODIFY_FILE);
}

/* inode_unlink 由 VFS 仅对非目录文件调用（目录删除走 inode_rmdir） */
SEC("lsm/inode_unlink")
int BPF_PROG(tg_inode_unlink, struct inode *dir, struct dentry *dentry)
{
    return enforce_dentry(dentry, AID_DELETE_FILE, ACT_DELETE_FILE);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(tg_inode_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    return enforce_dentry(dentry, AID_MKDIR, ACT_MKDIR);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(tg_inode_rmdir, struct inode *dir, struct dentry *dentry)
{
    return enforce_dentry(dentry, AID_RMDIR, ACT_RMDIR);
}

/* 重命名：目标路径和源路径任一命中策略即拦截（防止 mv a.php a.txt 绕过后缀筛选） */
SEC("lsm/inode_rename")
int BPF_PROG(tg_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry)
{
    int r = enforce_dentry(new_dentry, AID_RENAME, ACT_RENAME);
    if (r != 0)
        return r;
    return enforce_dentry(old_dentry, AID_RENAME, ACT_RENAME);
}

SEC("lsm/inode_symlink")
int BPF_PROG(tg_inode_symlink, struct inode *dir, struct dentry *dentry, const char *old_name)
{
    return enforce_dentry(dentry, AID_SYMLINK, ACT_SYMLINK);
}

SEC("lsm/inode_setattr")
int BPF_PROG(tg_inode_setattr, struct dentry *dentry, struct iattr *attr)
{
    unsigned int valid = BPF_CORE_READ(attr, ia_valid);
    if (valid & TG_ATTR_MODE)
        return enforce_dentry(dentry, AID_CHMOD, ACT_CHMOD);
    if (valid & (TG_ATTR_UID | TG_ATTR_GID))
        return enforce_dentry(dentry, AID_CHOWN, ACT_CHOWN);
    return 0;
}
