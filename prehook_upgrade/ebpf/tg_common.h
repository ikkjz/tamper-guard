/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tg_common.h —— BPF 内核态与 userspace loader 共享的数据结构定义
 * 被 tg_prehook.bpf.c（在 vmlinux.h 之后包含）与 loader.c（在 <linux/types.h> 之后包含）共同引用。
 */
#ifndef TG_PREHOOK_COMMON_H
#define TG_PREHOOK_COMMON_H

#define MAX_PATH_LEN    256
#define MAX_EXTS        8
#define MAX_EXT_LEN     16
#define TG_COMM_LEN     16

/* 动作掩码位：与 policy/judge.py 的 ACTION_MASK 严格一致 */
#define ACT_CREATE_FILE 1
#define ACT_MODIFY_FILE 2
#define ACT_DELETE_FILE 4
#define ACT_MKDIR       8
#define ACT_RMDIR       16
#define ACT_RENAME      32
#define ACT_SYMLINK     64
#define ACT_CHMOD       128
#define ACT_CHOWN       256

/* 上报事件的 action_id：与 ACTION_KEYS 下标一致（0~8） */
#define AID_CREATE_FILE 0
#define AID_MODIFY_FILE 1
#define AID_DELETE_FILE 2
#define AID_MKDIR       3
#define AID_RMDIR       4
#define AID_RENAME      5
#define AID_SYMLINK     6
#define AID_CHMOD       7
#define AID_CHOWN       8

struct tg_lpm_key {
    __u32 prefixlen;            /* bit 数（字符数 * 8） */
    char path[MAX_PATH_LEN];
};

struct tg_dir_val {
    __u32 rule_id;
    __u32 actions_mask;
    __u32 plen;                 /* 前缀字符数 */
    __u32 ext_count;            /* 0 = 不限制后缀 */
    char exts[MAX_EXTS][MAX_EXT_LEN];
};

struct tg_allow_val {
    __u64 mono_deadline_ns;     /* CLOCK_MONOTONIC 到期纳秒时间戳；0 = 永久；到期内核自动不再豁免 */
    __u32 plen;                 /* 前缀字符数（用于目录边界判断） */
    __u32 kind;                 /* 1=临时放行 2=排除目录 3=单文件/目录白名单 */
};

struct tg_cfg_val {
    __u32 enabled;
    __u32 audit_allow;
};

struct tg_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 uid;
    __u32 gid;
    __u32 action_id;
    __u32 rule_id;
    char comm[TG_COMM_LEN];
    char path[MAX_PATH_LEN];
};

#endif /* TG_PREHOOK_COMMON_H */
