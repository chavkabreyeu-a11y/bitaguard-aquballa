#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <fcntl.h>
#import <signal.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>

static volatile uintptr_t g_app_base = 0;
static int g_log_fd = -1;
static uint8_t g_alt_stack_mem[65536];
static struct sigaction g_prev_sigsegv;

static void bita_write_raw(const char *msg) {
    if (!msg) return;
    size_t len = strlen(msg);
    if (g_log_fd >= 0) {
        ssize_t ignored = write(g_log_fd, msg, len);
        (void)ignored;
    }
    ssize_t ignored_err = write(STDERR_FILENO, msg, len);
    (void)ignored_err;
}

static void bita_open_container_log(void) {
    NSString *home = NSHomeDirectory();
    NSString *docs = [home stringByAppendingPathComponent:@"Documents"];
    [[NSFileManager defaultManager] createDirectoryAtPath:docs
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    NSString *logPath = [docs stringByAppendingPathComponent:@"bita_guard.log"];
    const char *path = [logPath fileSystemRepresentation];
    if (!path) return;

    g_log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (g_log_fd >= 0) {
        char hdr[512];
        snprintf(hdr, sizeof(hdr),
                 "\n=== bita_guard start (pid=%d) path=%s ===\n",
                 getpid(), path);
        bita_write_raw(hdr);
    }
}

static void bita_on_add_image(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    const char *matched_name = NULL;

    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header *h = _dyld_get_image_header(i);
        if (h == mh) {
            matched_name = _dyld_get_image_name(i);
            break;
        }
    }

    if (!matched_name) return;

    if (strstr(matched_name, "/mundobitaiphone.app/mundobitaiphone") != NULL) {
        g_app_base = (uintptr_t)mh;
        char buf[512];
        snprintf(buf, sizeof(buf),
                 "[dyld] main image base=0x%lx slide=0x%lx path=%s\n",
                 (unsigned long)g_app_base, (long)slide, matched_name);
        bita_write_raw(buf);

        vm_address_t page = (vm_address_t)((g_app_base + 0x27584ULL) & ~0x3FFFULL);
        kern_return_t kr = vm_protect(mach_task_self(), page, 0x4000, FALSE,
                                      VM_PROT_READ | VM_PROT_WRITE);
        snprintf(buf, sizeof(buf),
                 "[vm_protect] page=0x%lx kr=%d\n",
                 (unsigned long)page, (int)kr);
        bita_write_raw(buf);
    }
}

static void bita_sigsegv_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;
    uintptr_t base = g_app_base;
    uintptr_t fault = info ? (uintptr_t)info->si_addr : 0;
    uintptr_t rel = (base != 0 && fault >= base) ? (fault - base) : 0;

    char buf[320];
    snprintf(buf, sizeof(buf),
             "[SIGSEGV] sig=%d code=%d fault=0x%lx base=0x%lx rel=0x%lx\n",
             sig, info ? info->si_code : 0,
             (unsigned long)fault, (unsigned long)base, (unsigned long)rel);
    bita_write_raw(buf);

    if (g_log_fd >= 0) {
        fsync(g_log_fd);
    }

    if (g_prev_sigsegv.sa_flags & SA_SIGINFO) {
        g_prev_sigsegv.sa_sigaction(sig, info, ucontext);
    } else if (g_prev_sigsegv.sa_handler != SIG_DFL && g_prev_sigsegv.sa_handler != SIG_IGN) {
        g_prev_sigsegv.sa_handler(sig);
    } else {
        signal(SIGSEGV, SIG_DFL);
        raise(SIGSEGV);
    }
}

__attribute__((constructor))
static void bita_guard_init(void) {
    bita_open_container_log();

    stack_t ss;
    ss.ss_sp = g_alt_stack_mem;
    ss.ss_size = sizeof(g_alt_stack_mem);
    ss.ss_flags = 0;
    sigaltstack(&ss, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = bita_sigsegv_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_prev_sigsegv);

    _dyld_register_func_for_add_image(bita_on_add_image);
}
