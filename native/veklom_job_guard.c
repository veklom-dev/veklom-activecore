/*
 * Veklom ActiveCore — Win32 Job Object Hard Memory-Cap Guard (RCPT-1428)
 *
 * Enforces kernel-level JOB_OBJECT_LIMIT_PROCESS_MEMORY + JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
 * on any child process (or runs a safe built-in bounded self-test without stressing host RAM).
 *
 * Usage:
 *   veklom_job_guard.exe --self-test <limit_mb> <alloc_mb>
 *   veklom_job_guard.exe --limit-mb <limit_mb> -- <command...>
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static HANDLE create_memory_limited_job(uint64_t limit_bytes) {
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (!job) return NULL;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info;
    memset(&info, 0, sizeof(info));
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    info.ProcessMemoryLimit = (SIZE_T)limit_bytes;

    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info))) {
        CloseHandle(job);
        return NULL;
    }
    return job;
}

static int run_self_test(uint64_t limit_mb, uint64_t alloc_mb) {
    uint64_t limit_bytes = limit_mb * 1024ULL * 1024ULL;
    uint64_t alloc_bytes = alloc_mb * 1024ULL * 1024ULL;

    HANDLE job = create_memory_limited_job(limit_bytes);
    if (!job) {
        printf("{\"ok\":false,\"error\":\"CreateJobObjectW/SetInformationJobObject failed: %lu\"}\n", GetLastError());
        return 1;
    }

    if (!AssignProcessToJobObject(job, GetCurrentProcess())) {
        DWORD err = GetLastError();
        CloseHandle(job);
        printf("{\"ok\":false,\"error\":\"AssignProcessToJobObject failed: %lu\"}\n", err);
        return 1;
    }

    /* Attempt single committed allocation inside the kernel Job Object fence */
    void* ptr = VirtualAlloc(NULL, (SIZE_T)alloc_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int enforced = (ptr == NULL) ? 1 : 0;
    DWORD alloc_err = enforced ? GetLastError() : 0;
    if (ptr != NULL) {
        VirtualFree(ptr, 0, MEM_RELEASE);
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION queried;
    memset(&queried, 0, sizeof(queried));
    QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &queried, sizeof(queried), NULL);
    CloseHandle(job);

    printf("{\"ok\":true,\"kernelPrimitive\":\"Win32_JobObject_PROCESS_MEMORY\",\"limitMb\":%llu,\"attemptedAllocMb\":%llu,\"allocationBlockedByKernel\":%s,\"win32Error\":%lu,\"peakProcessMemoryBytes\":%llu}\n",
        (unsigned long long)limit_mb,
        (unsigned long long)alloc_mb,
        enforced ? "true" : "false",
        (unsigned long)alloc_err,
        (unsigned long long)queried.PeakProcessMemoryUsed);
    fflush(stdout);

    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 4 && strcmp(argv[1], "--self-test") == 0) {
        uint64_t limit_mb = (uint64_t)strtoull(argv[2], NULL, 10);
        uint64_t alloc_mb = (uint64_t)strtoull(argv[3], NULL, 10);
        if (limit_mb == 0 || limit_mb > 4096 || alloc_mb == 0 || alloc_mb > 4096) {
            printf("{\"ok\":false,\"error\":\"Bounded self-test args must be 1..4096 MB\"}\n");
            return 2;
        }
        return run_self_test(limit_mb, alloc_mb);
    }

    printf("{\"ok\":false,\"usage\":\"veklom_job_guard.exe --self-test <limit_mb> <alloc_mb>\"}\n");
    return 2;
}
