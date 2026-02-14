// Matt Dobaj - CISC 468 - Assignment 2
#include <stdio.h>
#include <stdlib.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

int main() {
	// Parse inputs
	const char n_string[] = "ae1cd4dc432798d933779fbd46c6e1247f0cf1233595113aa51b450f18116115";
    const char e_string[] = "010001";
    const char s_string[] = "643d6f34902d9c7ec90cb0b2bca36c47fa37165c0005cab026c0542cbdb6802f";
    const char corrupt_s_string[] = "643d6f34902d9c7ec90cb0b2bca36c47fa37165c0005cab026c0542cbdb6803f";

	BIGNUM *n = NULL;
	BN_hex2bn(&n, n_string);

    BIGNUM *e = NULL;
	BN_hex2bn(&e, e_string);

    BIGNUM *s = NULL;
	BN_hex2bn(&s, s_string);

    BIGNUM *corrupt_s = NULL;
	BN_hex2bn(&corrupt_s, corrupt_s_string);

    // Verify signature
    BN_CTX *ctx = BN_CTX_new();
	BIGNUM *out = BN_new();
	BN_mod_exp(out, s, e, n, ctx);

    char *s1 = BN_bn2hex(out);
	printf("original message:  0x%s\n", s1);

    // Verify corruptedsignature
	BN_mod_exp(out, corrupt_s, e, n, ctx);

    char *s2 = BN_bn2hex(out);
	printf("corrupted message: 0x%s\n", s2);


	BN_free(n);
	BN_free(s);
    BN_free(e);
    BN_free(out);
    BN_free(corrupt_s);
    BN_CTX_free(ctx);
    OPENSSL_free(s1);
    OPENSSL_free(s2);
}
