/*
 * FlashGuard - minimal unit-test framework.
 *
 * Every test case carries the requirement identifiers it verifies (see
 * docs/REQUIREMENTS.md); scripts/check_traceability.py builds the traceability
 * matrix from these tags and fails CI when a requirement has no test.
 * A failed assertion aborts the current test case via longjmp and the runner
 * continues with the next case; the process exit code is the failure count.
 */
#ifndef FG_TEST_H
#define FG_TEST_H

#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    const char *reqs;
    void (*fn)(void);
} fg_test_case_t;

extern jmp_buf fg_test_jmp;
extern int fg_test_assertions;

#define FG_TEST(fn, reqs) {#fn, reqs, fn}

#define FG_FAIL_(fmt, ...)                                                                   \
    do {                                                                                     \
        (void)fprintf(stderr, "    FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, __VA_ARGS__); \
        longjmp(fg_test_jmp, 1);                                                             \
    } while (0)

#define FG_ASSERT(cond)                         \
    do {                                        \
        fg_test_assertions++;                   \
        if (!(cond)) {                          \
            FG_FAIL_("assertion '%s'", #cond);  \
        }                                       \
    } while (0)

#define FG_ASSERT_EQ(a, b)                                                                 \
    do {                                                                                   \
        const int64_t fg_a_ = (int64_t)(a);                                                \
        const int64_t fg_b_ = (int64_t)(b);                                                \
        fg_test_assertions++;                                                              \
        if (fg_a_ != fg_b_) {                                                              \
            FG_FAIL_("%s == %s  (%" PRId64 " != %" PRId64 ", 0x%" PRIx64 " vs 0x%" PRIx64 ")", \
                     #a, #b, fg_a_, fg_b_, (uint64_t)fg_a_, (uint64_t)fg_b_);              \
        }                                                                                  \
    } while (0)

#define FG_ASSERT_MEM_EQ(a, b, n)                                         \
    do {                                                                  \
        fg_test_assertions++;                                             \
        if (memcmp((a), (b), (n)) != 0) {                                 \
            FG_FAIL_("memory differs: %s vs %s (%zu bytes)", #a, #b, (size_t)(n)); \
        }                                                                 \
    } while (0)

#define FG_TEST_MAIN(suite, table)                                                       \
    jmp_buf fg_test_jmp;                                                                 \
    int fg_test_assertions;                                                              \
    static int fg_run_one(const fg_test_case_t *tc)                                      \
    {                                                                                    \
        if (setjmp(fg_test_jmp) == 0) {                                                  \
            tc->fn();                                                                    \
            return 0;                                                                    \
        }                                                                                \
        return 1;                                                                        \
    }                                                                                    \
    int main(void)                                                                       \
    {                                                                                    \
        int failed = 0;                                                                  \
        size_t i;                                                                        \
        const size_t total = sizeof(table) / sizeof((table)[0]);                         \
        (void)printf("# suite %s: %zu test cases\n", suite, total);                      \
        for (i = 0; i < total; i++) {                                                    \
            const int before = fg_test_assertions;                                       \
            if (fg_run_one(&(table)[i]) == 0) {                                          \
                (void)printf("ok %zu - %s [%s] (%d assertions)\n", i + 1, (table)[i].name, \
                             (table)[i].reqs, fg_test_assertions - before);              \
            } else {                                                                     \
                (void)printf("not ok %zu - %s [%s]\n", i + 1, (table)[i].name,           \
                             (table)[i].reqs);                                           \
                failed++;                                                                \
            }                                                                            \
        }                                                                                \
        (void)printf("# %s: %zu run, %d failed, %d assertions\n", suite, total, failed,  \
                     fg_test_assertions);                                                \
        return failed;                                                                   \
    }

#endif /* FG_TEST_H */
