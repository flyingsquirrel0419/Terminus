#ifndef JB_OFFSETS_H
#define JB_OFFSETS_H

#include <stdint.h>

/*
 * iOS 27.0+ (Darwin 27) kernel structure offsets for iPhone16,1.
 *
 * Sources:
 *   - Dopamine BaseBin libjailbreak/src/info.c, the iOS 27.0+ branch:
 *     proc_ro gains +8 from iOS 26.5, so csflags = 0x34 and ucred = 0x30.
 *   - demo/app/remotecall/offsets_24b156.h, observed on device for
 *     iPhone16,1/iPad16,1 24B156: task.itk_space 0x310,
 *     task.bsd_info_ro 0x318, proc.struct_size 0x768.
 *   - device_profiles/iphone16,1-24b119.json: the 24B119 kernel is
 *     byte-identical to 24B156 except per-build BuildRoot strings and the
 *     16-byte build hash, so layout-derived offsets and static data
 *     addresses carry over between the two builds.
 */
typedef struct {
    /* struct proc */
    uint32_t proc_list_next;   /* 0x00 p_list.le_next */
    uint32_t proc_list_prev;   /* 0x08 p_list.le_prev */
    uint32_t proc_proc_ro;     /* 0x18 p_proc_ro */
    uint32_t proc_pid;         /* 0x60 p_pid */
    uint32_t proc_struct_size; /* 0x768, task = proc + this */

    /* struct proc_ro (Dopamine info.c iOS 27.0+ chain: base csflags 0x1C
     * and ucred 0x20 gain +0x8 for the iOS 26 p_orig_ppid field; only
     * ucred gains another +0x8 in iOS 27.0 for p_fixed_vfs_resolve_flags,
     * which was inserted after csflags, right before ucred). */
    uint32_t proc_ro_task;     /* 0x08 pr_task */
    uint32_t proc_ro_csflags;  /* 0x24 csflags */
    uint32_t proc_ro_ucred;    /* 0x30 cr_ucred */

    /* struct ucred (posix_cred at +0x18: uid, ruid, svuid, ngroups,
     * groups[16], rgid, svgid, gmuid, flags, label). */
    uint32_t ucred_uid;        /* 0x18 cr_uid */
    uint32_t ucred_ruid;       /* 0x1C cr_ruid */
    uint32_t ucred_svuid;      /* 0x20 cr_svuid */
    uint32_t ucred_ngroups;    /* 0x24 cr_ngroups */
    uint32_t ucred_groups;     /* 0x28 cr_groups[16] */
    uint32_t ucred_rgid;       /* 0x68 cr_rgid */
    uint32_t ucred_svgid;      /* 0x6C cr_svgid */
    uint32_t ucred_label;      /* 0x78 cr_label */

    /* struct task (task = proc + proc_struct_size) */
    uint32_t task_map;         /* 0x28 map */
    uint32_t task_threads;     /* 0x50 threads */
    uint32_t task_itk_space;   /* 0x310 itk_space */
    uint32_t task_bsd_info_ro; /* 0x318 bsd_info_ro, points to proc_ro */
    /* A17 (COLL) has jitbox, so taskJitboxAdjust = 0x20 on iOS 18.4+:
     * 0x580 + 0x20 (Dopamine info.c, arm64e branch). */
    uint32_t task_transfer_own;/* 0x5A0 task_can_transfer_memory_ownership */

    /* struct _vm_map */
    uint32_t vm_map_pmap;      /* 0x58 pmap */
    uint32_t vm_map_flags;     /* 0xB0 flags (4 bytes, iOS 27.0+) */

    /* struct pmap */
    uint32_t pmap_txm_space;   /* 0x98 txm_address_space (SPTM) */

    /* struct TXMAddressSpace */
    uint32_t txm_allow_invalid;/* 0x30 allowsInvalidCode */

    /* Static kernel data for iPhone16,1 24B119. allproc/kernproc were
     * located by adrp+add cross-reference, but several zero-initialized
     * list heads share the same reference pattern, so a single static
     * claim is ambiguous (the first claim failed the runtime back-pointer
     * check). Runtime resolution probes the candidate tables below and
     * keeps the first head that validates; these single values are kept
     * for reference only. Runtime address = static + slide. */
    uint64_t allproc_static;   /* 0xfffffff00b3a9888 */
    uint64_t kernproc_static;  /* 0xfffffff007cfc988 */
} JBiOS27Offsets;

static const JBiOS27Offsets kJBiOS27Offsets = {
    .proc_list_next = 0x0,
    .proc_list_prev = 0x8,
    .proc_proc_ro = 0x18,
    .proc_pid = 0x60,
    .proc_struct_size = 0x768,

    .proc_ro_task = 0x8,
    .proc_ro_csflags = 0x24,
    .proc_ro_ucred = 0x30,

    .ucred_uid = 0x18,
    .ucred_ruid = 0x1C,
    .ucred_svuid = 0x20,
    .ucred_ngroups = 0x24,
    .ucred_groups = 0x28,
    .ucred_rgid = 0x68,
    .ucred_svgid = 0x6C,
    .ucred_label = 0x78,

    .task_map = 0x28,
    .task_threads = 0x50,
    .task_itk_space = 0x310,
    .task_bsd_info_ro = 0x318,
    .task_transfer_own = 0x5A0,

    .vm_map_pmap = 0x58,
    .vm_map_flags = 0xB0,

    .pmap_txm_space = 0x98,
    .txm_allow_invalid = 0x30,

    .allproc_static = 0xfffffff00b3a9888ULL,
    .kernproc_static = 0xfffffff007cfc988ULL,
};

/* allproc candidates in __DATA,__common/__bss (zero-fill), ranked by
 * corrected adrp+add/ldr reference counts in the 24B119 kernelcache.
 * Slots 0/1 pair (648+329 refs) matches the allproc+zombproc adjacency
 * in kern_proc.c; the runtime 24B119 run showed slot 0 holding a
 * foreign 0xa8-spaced queue head, so the validator rejects nodes whose
 * +0x18 field self-references and probes every candidate. */
#define JB_ALLPROC_CANDIDATE_COUNT 7
static const uint64_t kJBAllProcCandidates[JB_ALLPROC_CANDIDATE_COUNT] = {
    0xfffffff00b39e318ULL, /* 648 refs, pair with 0xb39e320 (329) */
    0xfffffff00b381180ULL, /* 540 refs, pair with 0xb381188 (276) */
    0xfffffff00b39dd20ULL, /* 510 refs, pair with 0xb39dd28 (256) */
    0xfffffff00b3eae50ULL, /* 318 refs, pair with 0xb3eae58 (327) */
    0xfffffff00b3a9478ULL, /* 326 refs, pair with 0xb3a9480 (204) */
    0xfffffff00b390c50ULL, /* 652 refs, +0x10 pair 0xb390c60 */
    0xfffffff00b3acdc0ULL, /* 612 refs, single high-traffic slot */
};

/* SMR pid_hash descriptor slots (static zero, boot fills with
 * (shift << 48) | hash-table bits). Ranked by corrected adrp+add/ldr
 * reference counts in the 24B119 kernelcache; 0xb3abef8 with 1041 refs
 * is the leading candidate. The hash walk self-validates through the
 * caller's own PID, so wrong slots simply miss. */
#define JB_PIDHASH_CANDIDATE_COUNT 4
static const uint64_t kJBPidHashCandidates[JB_PIDHASH_CANDIDATE_COUNT] = {
    0xfffffff00b3abef8ULL, /* 1041 refs */
    0xfffffff00b3ac4e0ULL, /* 1281 refs */
    0xfffffff00b3acdc0ULL, /* 612 refs */
    0xfffffff00b390e40ULL, /* 379 refs */
};

/* kernproc slot candidates in __DATA_CONST,__const (SECURITY_READ_ONLY_LATE
 * proc_t pointer, zero in the static image, written once at boot). Ranked
 * by adrp+ldr reference counts in the 24B119 kernelcache. Probed at
 * runtime before the allproc table: the pointed-to proc's le_prev IS
 * &allproc.lh_first, so one kernproc hit derives allproc directly. */
#define JB_KERNPROC_CANDIDATE_COUNT 7
static const uint64_t kJBKernProcCandidates[JB_KERNPROC_CANDIDATE_COUNT] = {
    /* __DATA_CONST SECURITY_READ_ONLY_LATE slots first: the strongest
     * reference counts, and the 24B119 runs showed the end-of-__data zero
     * cluster holding pool junk (0x3333ff3333) rather than kernproc. */
    0xfffffff007d9b200ULL, /* 1283 ldr refs */
    0xfffffff007d9a5f0ULL, /* 969 ldr refs */
    0xfffffff007d9b4a0ULL, /* 966 ldr refs, PAC'd ptr before */
    0xfffffff00b33c000ULL, /* end-of-__data zero cluster head, 60 refs */
    0xfffffff00b33c058ULL, /* zero cluster, 21 refs (zombproc-like) */
    0xfffffff00b33c140ULL, /* zero cluster, 8 refs */
    0xfffffff00b33c200ULL, /* zero cluster, 13 refs */
};

/* csflags bits (XNU bsd_sys/codesign.h). */
#define JB_CS_HARD 0x00000100u
#define JB_CS_KILL 0x00000200u
#define JB_CS_DEBUGGED 0x10000000u

/* vm_map.flags bit positions (XNU vm_map.h bitfield, iOS 27 layout). */
#define JB_VMFLAG_SWITCH_PROTECT 4
#define JB_VMFLAG_CS_DEBUGGED 15

#endif /* JB_OFFSETS_H */
