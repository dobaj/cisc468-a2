// Matt Dobaj - CISC 468 - Assignment 2
#include <stdio.h>
#include <stdlib.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

int main() {
	// Parse inputs
	const char n_string[] = "07421D290018988060A0F421C4BCF19CA09FB066DD";
	const char e_string[] = "10001";
    const char d_string[] = "0124898EC0F31E5F67D72E4017BDDE4723A3DCB7C1";
    const char message[] = "693c3363727970746f";

	BIGNUM *n = NULL;
	BN_hex2bn(&n, n_string);

	BIGNUM *e = NULL;
	BN_hex2bn(&e, e_string);

    BIGNUM *d = NULL;
	BN_hex2bn(&d, d_string);

    BIGNUM *msg = NULL;
	BN_hex2bn(&msg, message);

    // Calculate encrypted message
    BN_CTX *ctx = BN_CTX_new();
	BIGNUM *out = BN_new();
	BN_mod_exp(out, msg, e, n, ctx);

    char *s1 = BN_bn2hex(out);
	printf("encrypted message: 0x%s\n", s1);

    // Calculate decrypted message
	BN_mod_exp(out, out, d, n, ctx);

    char *s2 = BN_bn2hex(out);
	printf("decrypted message: 0x%s\n", s2);
	
	BN_free(n);
	BN_free(msg);
	BN_free(e);
    BN_free(d);
    BN_free(out);
    BN_CTX_free(ctx);
    OPENSSL_free(s1);
    OPENSSL_free(s2);
}
