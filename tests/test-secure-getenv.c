/*
 * test-secure-getenv.c — verify secure_getenv behavior under privilege change
 *
 * Build:  gcc -o test-secure-getenv test-secure-getenv.c
 * Run:    ./test-secure-getenv           (normal — env vars should work)
 *         sudo ./test-secure-getenv      (elevated — env vars should be ignored)
 *
 * For setuid testing:
 *   sudo chown root:root test-secure-getenv
 *   sudo chmod u+s test-secure-getenv
 *   XTABLES_LIBDIR=/tmp/evil ./test-secure-getenv   (should print NULL)
 *
 * Expected: when euid != uid (setuid) or AT_SECURE is set, secure_getenv
 * returns NULL for all tested variables, blocking the attack vector.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Test the same env vars patched in iptables */
static const char *env_vars[] = {
	"XTABLES_LIBDIR",
	"IPTABLES_LIB_DIR",
	"IP6TABLES_LIB_DIR",
	"XTABLES_LOCKFILE",
	"EBTABLES_SAVE_COUNTER",
	NULL
};

int main(void)
{
	int i;
	int privileged = (geteuid() != getuid()) || (getegid() != getgid());

	printf("=== secure_getenv test ===\n");
	printf("uid=%d euid=%d gid=%d egid=%d\n",
	       getuid(), geteuid(), getgid(), getegid());
	printf("privileged (euid!=uid || egid!=gid): %s\n\n",
	       privileged ? "YES" : "NO");

	int pass = 1;

	for (i = 0; env_vars[i] != NULL; i++) {
		const char *val_getenv = getenv(env_vars[i]);
		const char *val_secure = secure_getenv(env_vars[i]);

		printf("%-25s getenv=%-20s secure_getenv=%-20s",
		       env_vars[i],
		       val_getenv ? val_getenv : "(null)",
		       val_secure ? val_secure : "(null)");

		if (privileged) {
			/* Under privilege change, secure_getenv MUST return NULL */
			if (val_secure != NULL) {
				printf(" FAIL (should be NULL when privileged)\n");
				pass = 0;
			} else {
				printf(" OK\n");
			}
		} else {
			/* Normal execution: both should return same value */
			if (val_getenv != val_secure) {
				/* Only fail if one is set and other isn't */
				if ((val_getenv == NULL) != (val_secure == NULL)) {
					printf(" FAIL (mismatch)\n");
					pass = 0;
				} else {
					printf(" OK\n");
				}
			} else {
				printf(" OK\n");
			}
		}
	}

	printf("\n=== Result: %s ===\n", pass ? "ALL PASSED" : "FAILURES DETECTED");
	return pass ? 0 : 1;
}
