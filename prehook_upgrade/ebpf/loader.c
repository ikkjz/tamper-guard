/*
 * loader.c —— tg_prehook eBPF LSM 最小加载器与策略下发守护
 * ==========================================================
 * 编译（build.sh 自动执行）：cc -O2 -Wall -o tg_prehook_loader loader.c -lbpf -lelf -lz
 *
 * 用法：
 *   ./tg_prehook_loader check tg_prehook.bpf.o
 *       自检模式：尝试 load + attach LSM 后立即 detach 退出（返回码 0 表示当前环境真实可用）。
 *   ./tg_prehook_loader run tg_prehook.bpf.o /path/policy.txt
 *       常驻模式：attach 所有 LSM 钩子（打印 {"type":"ready"}），消费 ringbuf 输出 NDJSON 到 stdout，
 *       并每 300ms 检查 policy.txt mtime，变化时原子化重刷全部 Map。
 *
 * 故障安全特性：
 *   不调用 bpf_link__pin()。所有 LSM link 的生命周期绑定在本进程 fd 上：
 *   - 正常退出 / SIGTERM → 主动 bpf_link__destroy，钩子卸载；
 *   - 崩溃 / SIGKILL / OOM → 内核关闭进程 fd 表，LSM link 自动释放，文件系统立即恢复可写，
 *     绝不会出现“拦截进程死了导致网站永久写不进去”的锁死事故。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "tg_common.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static const char *ACTION_NAMES[9] = {
    "create_file", "modify_file", "delete_file",
    "mkdir", "rmdir", "rename",
    "symlink", "chmod", "chown"
};

static void json_escape(FILE *out, const char *s, size_t maxn)
{
    size_t i;
    fputc('"', out);
    for (i = 0; i < maxn && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
            fprintf(out, "\\%c", c);
        else if (c < 0x20)
            fprintf(out, "\\u%04x", c);
        else
            fputc(c, out);
    }
    fputc('"', out);
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct tg_event *e = (struct tg_event *)data;
    unsigned int aid = e->action_id;
    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    if (aid >= 9)
        aid = 0;
    fprintf(stdout, "{\"type\":\"event\",\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"gid\":%u,"
            "\"action\":", (long long)time(NULL), e->pid, e->uid, e->gid);
    json_escape(stdout, ACTION_NAMES[aid], strlen(ACTION_NAMES[aid]));
    fprintf(stdout, ",\"rule_id\":%u,\"comm\":", e->rule_id);
    json_escape(stdout, e->comm, TG_COMM_LEN);
    fprintf(stdout, ",\"path\":");
    json_escape(stdout, e->path, MAX_PATH_LEN);
    fprintf(stdout, "}\n");
    fflush(stdout);
    return 0;
}

static int clear_map(int fd, size_t key_size)
{
    char **keys = NULL;
    char *cur = NULL;
    int n = 0, cap = 4096, i;

    if (fd < 0)
        return -1;
    keys = calloc(cap, sizeof(char *));
    cur = malloc(key_size);
    if (!keys || !cur) {
        free(keys);
        free(cur);
        return -1;
    }
    /* 先把所有 key 快照到内存，再统一删除，避免边遍历边删除导致迭代器行为不稳定 */
    while (n < cap) {
        int r = (n == 0) ? bpf_map_get_next_key(fd, NULL, cur)
                         : bpf_map_get_next_key(fd, keys[n - 1], cur);
        if (r != 0)
            break;
        keys[n] = malloc(key_size);
        if (!keys[n])
            break;
        memcpy(keys[n], cur, key_size);
        n++;
    }
    for (i = 0; i < n; i++) {
        bpf_map_delete_elem(fd, keys[i]);
        free(keys[i]);
    }
    free(keys);
    free(cur);
    return n;
}

static int str_starts(const char *p, const char *pfx)
{
    return strncmp(p, pfx, strlen(pfx)) == 0;
}

static void parse_exts(const char *csv, struct tg_dir_val *dv)
{
    char buf[256];
    char *save = NULL, *tok;
    int n = 0;

    if (!csv || strcmp(csv, "-") == 0 || !*csv)
        return;
    snprintf(buf, sizeof(buf), "%s", csv);
    for (tok = strtok_r(buf, ",", &save); tok && n < MAX_EXTS; tok = strtok_r(NULL, ",", &save)) {
        char slot[MAX_EXT_LEN];
        const char *src = tok;
        int sl = 0;
        while (*src == ' ' || *src == '\t')
            src++;
        memset(slot, 0, sizeof(slot));
        if (*src != '.') {
            slot[sl++] = '.';
        }
        while (*src && sl < MAX_EXT_LEN - 1) {
            if (*src != ' ' && *src != '\r' && *src != '\n')
                slot[sl++] = *src;
            src++;
        }
        if (sl > 1 || (sl == 1 && slot[0] != '.')) {
            memcpy(dv->exts[n], slot, MAX_EXT_LEN);
            n++;
        }
    }
    dv->ext_count = (__u32)n;
}

/* 读取策略文件并同步到全部 Map */
static int sync_policy(struct bpf_object *obj, const char *policy_file)
{
    int fd_cfg = bpf_map__fd(bpf_object__find_map_by_name(obj, "cfg_map"));
    int fd_dir = bpf_map__fd(bpf_object__find_map_by_name(obj, "protected_dirs"));
    int fd_allow = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_paths"));
    int fd_uid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_uids"));
    int fd_gid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_gids"));
    int fd_comm = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_comms"));
    int fd_pid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_pids"));
    FILE *fp;
    char line[1024];
    struct tg_cfg_val cfg = {0, 0};
    __u32 k32 = 0, one = 1;
    int n_dir = 0, n_allow = 0;

    clear_map(fd_dir, sizeof(struct tg_lpm_key));
    clear_map(fd_allow, sizeof(struct tg_lpm_key));
    clear_map(fd_uid, sizeof(__u32));
    clear_map(fd_gid, sizeof(__u32));
    clear_map(fd_comm, sizeof(char[TG_COMM_LEN]));
    clear_map(fd_pid, sizeof(__u32));

    fp = fopen(policy_file, "r");
    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0 || line[0] == '#')
            continue;

        if (str_starts(line, "CFG ")) {
            sscanf(line + 4, "%u %u", &cfg.enabled, &cfg.audit_allow);
        } else if (str_starts(line, "DIR ")) {
            unsigned int rid = 0, mask = 0;
            char exts[256] = {0};
            int off = 0;
            struct tg_dir_val dv;
            struct tg_lpm_key lk;
            memset(&dv, 0, sizeof(dv));
            memset(&lk, 0, sizeof(lk));
            if (sscanf(line + 4, "%u %u %255s %n", &rid, &mask, exts, &off) >= 3 && off > 0) {
                const char *p = line + 4 + off;
                size_t pl = strlen(p);
                if (pl > 0 && pl < MAX_PATH_LEN) {
                    lk.prefixlen = (__u32)pl * 8;
                    memcpy(lk.path, p, pl);
                    dv.rule_id = rid;
                    dv.actions_mask = mask;
                    dv.plen = (__u32)pl;
                    parse_exts(exts, &dv);
                    if (bpf_map_update_elem(fd_dir, &lk, &dv, BPF_ANY) == 0)
                        n_dir++;
                }
            }
        } else if (str_starts(line, "ALLOW ")) {
            unsigned int kind = 1;
            unsigned long long exp = 0;
            int off = 0;
            if (sscanf(line + 6, "%u %llu %n", &kind, &exp, &off) == 3 && off > 0) {
                const char *p = line + 6 + off;
                size_t pl = strlen(p);
                struct tg_lpm_key lk;
                struct tg_allow_val av;
                if (pl > 0 && pl < MAX_PATH_LEN) {
                    struct timespec mnow, tnow;
                    long long remain_sec;
                    memset(&lk, 0, sizeof(lk));
                    memset(&av, 0, sizeof(av));
                    /* 时钟源对齐：策略给的是 unix 秒，BPF 用 CLOCK_MONOTONIC 粗粒度时钟；
                     * 这里在写入 map 时换算为单调时钟截止纳秒，既不受改系统时间影响，又准确到期失效。 */
                    clock_gettime(CLOCK_MONOTONIC, &mnow);
                    clock_gettime(CLOCK_REALTIME, &tnow);
                    remain_sec = (long long)exp - (long long)tnow.tv_sec;
                    if (exp > 0 && remain_sec <= 0)
                        continue;   /* 已到期任务直接不下发 */
                    lk.prefixlen = (__u32)pl * 8;
                    memcpy(lk.path, p, pl);
                    if (exp == 0)
                        av.mono_deadline_ns = 0;    /* 永久白名单 */
                    else
                        av.mono_deadline_ns = (__u64)mnow.tv_sec * 1000000000ULL
                                              + (__u64)mnow.tv_nsec
                                              + (__u64)remain_sec * 1000000000ULL;
                    av.plen = (__u32)pl;
                    av.kind = kind;
                    if (bpf_map_update_elem(fd_allow, &lk, &av, BPF_ANY) == 0)
                        n_allow++;
                }
            }
        } else if (str_starts(line, "UID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_uid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "GID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_gid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "PID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_pid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "COMM ")) {
            char comm[TG_COMM_LEN] = {0};
            snprintf(comm, sizeof(comm), "%s", line + 5);
            bpf_map_update_elem(fd_comm, comm, &one, BPF_ANY);
        }
    }
    fclose(fp);
    {
        __u32 zero = 0;
        bpf_map_update_elem(fd_cfg, &zero, &cfg, BPF_ANY);
    }
    fprintf(stdout, "{\"type\":\"sync\",\"enabled\":%u,\"dirs\":%d,\"allow\":%d,\"ts\":%lld}\n",
            cfg.enabled, n_dir, n_allow, (long long)time(NULL));
    fflush(stdout);
    return 0;
}

static int file_sig(const char *path, long long *sig)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
#ifdef __linux__
    /* Linux struct stat 的 st_mtim.tv_nsec：避免同一秒内同大小重写漏同步 */
    *sig = (long long)st.st_mtim.tv_sec * 1000000000LL + (long long)st.st_mtim.tv_nsec;
#else
    *sig = (long long)st.st_mtime * 1000000LL + (long long)(st.st_size % 1000000);
#endif
    return 0;
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link *links[64];
    struct ring_buffer *rb = NULL;
    int nlinks = 0, map_fd, i, rc = 1;
    const char *mode, *obj_path, *policy_file = NULL;
    long long last_sig = -1;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    if (argc < 3) {
        fprintf(stderr, "usage: %s check <tg_prehook.bpf.o> | run <tg_prehook.bpf.o> <policy.txt>\n", argv[0]);
        return 2;
    }
    mode = argv[1];
    obj_path = argv[2];
    if (strcmp(mode, "run") == 0) {
        if (argc < 4) {
            fprintf(stderr, "run mode needs policy file\n");
            return 2;
        }
        policy_file = argv[3];
    } else if (strcmp(mode, "check") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

#ifdef __linux__
    /* 守护进程退出时内核向 loader 发 SIGTERM，配合 link fd 生命周期确保钩子不脱离管理残留 */
    prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
#endif
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "open bpf object failed: %s\n", obj_path);
        return 3;
    }
    if (bpf_object__load(obj)) {
        fprintf(stderr, "load bpf object failed (check CAP_BPF/CAP_SYS_ADMIN, kernel BTF, LSM enabled)\n");
        goto cleanup;
    }

    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *lk = bpf_program__attach(prog);
        if (!lk || libbpf_get_error(lk)) {
            fprintf(stderr, "attach lsm prog %s failed\n", bpf_program__name(prog));
            goto cleanup;
        }
        if (nlinks < 64)
            links[nlinks++] = lk;
    }

    map_fd = bpf_map__fd(bpf_object__find_map_by_name(obj, "events"));
    if (strcmp(mode, "check") == 0) {
        fprintf(stdout, "{\"type\":\"check_ok\",\"progs\":%d}\n", nlinks);
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (sync_policy(obj, policy_file) != 0) {
        fprintf(stderr, "initial policy sync failed: %s\n", policy_file);
        goto cleanup;
    }
    file_sig(policy_file, &last_sig);

    rb = ring_buffer__new(map_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "ring_buffer__new failed\n");
        goto cleanup;
    }
    fprintf(stdout, "{\"type\":\"ready\",\"progs\":%d,\"pid\":%d}\n", nlinks, (int)getpid());
    fflush(stdout);

    while (!g_stop) {
        long long sig = 0;
        int err = ring_buffer__poll(rb, 200);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ring buffer poll error: %d\n", err);
            rc = 4;
            goto cleanup;
        }
        if (file_sig(policy_file, &sig) == 0 && sig != last_sig) {
            if (sync_policy(obj, policy_file) == 0)
                last_sig = sig;
        }
    }
    rc = 0;

cleanup:
    if (rb)
        ring_buffer__free(rb);
    for (i = 0; i < nlinks; i++)
        bpf_link__destroy(links[i]);
    if (obj)
        bpf_object__close(obj);
    return rc;
}
