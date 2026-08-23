#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

// Fishhook implementation
struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*orig_SecCodeCopySelf)(int flags, void **code);
static int (*orig_SecCodeCheckValidity)(void *code, int flags, void *requirement);

int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (namelen == 4 && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID) {
        int ret = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
        if (oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
            struct kinfo_proc *info = (struct kinfo_proc *)oldp;
            info->kp_proc.p_flag &= ~P_TRACED; // Clear P_TRACED flag
        }
        return ret;
    }
    return orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

int my_SecCodeCopySelf(int flags, void **code) {
    if (code) *code = (void *)0x1;
    return 0; // errSecSuccess
}

int my_SecCodeCheckValidity(void *code, int flags, void *requirement) {
    return 0; // errSecSuccess
}

__attribute__((constructor))
static void init(void) {
    void *handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    if (handle) {
        orig_SecCodeCopySelf = dlsym(handle, "SecCodeCopySelf");
        orig_SecCodeCheckValidity = dlsym(handle, "SecCodeCheckValidity");
    }
    orig_sysctl = dlsym(RTLD_DEFAULT, "sysctl");
}
