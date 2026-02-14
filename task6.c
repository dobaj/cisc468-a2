// Matt Dobaj - CISC 468 - Assignment 2
#include <stdio.h>
#include <stdlib.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

int main() {
	// Parse inputs
	const char p_string[] = "4343374697891065474200031842625303410093845713";
	const char q_string[] = "4965120049686628174701117715736096660754359861";
	const char e_string[] = "10001";

	BIGNUM *p = NULL;
	BN_dec2bn(&p, p_string);

	BIGNUM *q = NULL;
	BN_dec2bn(&q, q_string);

	BIGNUM *e = NULL;
	BN_hex2bn(&e, e_string);

	// Calculate n
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *n = BN_new();
	BN_mul(n, p, q, ctx);

	// Calculate phi
	BIGNUM *one = BN_new();
	BN_one(one);

	BIGNUM *phi = BN_new();
	BN_sub(p, p, one);
	BN_sub(q, q, one);
	BN_mul(phi, p, q, ctx);

	// Value of n
	char *s1 = BN_bn2hex(n);
	char *s2 = BN_bn2hex(phi);
	printf("n:   0x%s\nphi: 0x%s\n", s1, s2);
	OPENSSL_free(s1);
	OPENSSL_free(s2);

	// Find d using mod inverse
	BIGNUM *d = BN_mod_inverse(NULL, e, phi, ctx);

	char *d_string = BN_bn2hex(d);
	printf("d:   0x%s\n", d_string);


	BN_free(p);
	BN_free(q);
	BN_free(e);
	BN_free(n);
	BN_free(one);
	BN_free(phi);
	BN_free(d);
	BN_CTX_free(ctx);
    OPENSSL_free(d_string);
}