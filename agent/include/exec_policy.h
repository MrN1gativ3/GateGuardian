#ifndef GATEGUARDIAN_EXEC_POLICY_H
#define GATEGUARDIAN_EXEC_POLICY_H

#include "events.h"

/* Kernel UAPI constants from linux/magic.h and asm-generic/errno-base.h. */
#define PROCESS_TMPFS_MAGIC 0x01021994ULL
#define PROCESS_HUGETLBFS_MAGIC 0x958458f6ULL
#define PROCESS_POLICY_EPERM 1

/* A deliberately narrow policy: anonymous/unlinked memory-filesystem execution.
 * This includes legitimate uses. Enable it explicitly; it is not a malware test.
 * Missing metadata fails open and is counted by the sensor. Earlier denials
 * always win, regardless of our policy mode or metadata availability. */
static inline int process_exec_decision(uint32_t enabled, uint64_t fs_magic,
                                       uint32_t nlink, int previous_ret,
                                       int metadata_error)
{
    if (previous_ret)
        return previous_ret;
    if (enabled && !metadata_error && nlink == 0 &&
        (fs_magic == PROCESS_TMPFS_MAGIC || fs_magic == PROCESS_HUGETLBFS_MAGIC))
        return -PROCESS_POLICY_EPERM;
    return 0;
}

#endif
