/*
 * Minimal C usage of the SmileHook C ABI — also a smoke test for the bridge.
 *
 * Build (compile at -O0 so the tiny target keeps a prologue suitable for both jump sizes):
 *   cargo build --release
 *   cc -O0 -Iinclude examples/c_api.c target/release/libsmilehook.a \
 *      -lpthread -ldl -lm -o c_api && ./c_api
 */
#include "smilehook.h"
#include <stdio.h>

typedef int (*add_fn)(int, int);

static add_fn orig_add; /* trampoline: calls the original, unhooked add() */

__attribute__((noinline)) int add(int a, int b) {
    return a + b;
}

/* ABI-compatible detour: original result, plus 100. */
int add_detour(int a, int b) {
    return orig_add(a, b) + 100;
}

int main(int argc, char **argv) {
    (void)argv;
    void *target = (void *)add;
    void *tramp = NULL;

    int rc = sh_create_hook(target, (void *)add_detour, &tramp);
    if (rc != SH_OK) {
        printf("create: %s\n", sh_strerror(rc));
        return 1;
    }
    orig_add = (add_fn)tramp;

    rc = sh_enable_hook(target);
    if (rc != SH_OK) {
        printf("enable: %s\n", sh_strerror(rc));
        return 1;
    }
    /* Reload the function pointer so optimizers issue both live calls. */
    add_fn volatile call_add = add;
    int hooked = call_add(argc, argc + 1);

    rc = sh_disable_hook(target);
    int restored = call_add(argc, argc + 1);

    int expect_hooked = (argc) + (argc + 1) + 100;
    int expect_restored = (argc) + (argc + 1);
    printf("hooked=%d (expect %d)  restored=%d (expect %d)  disable_rc=%d\n",
           hooked, expect_hooked, restored, expect_restored, rc);

    if (rc != SH_OK || sh_remove_hook(target) != SH_OK) return 1;
    return (hooked == expect_hooked && restored == expect_restored) ? 0 : 1;
}
