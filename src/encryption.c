#include <stdio.h>
#include <stdbool.h>
#include <openssl/rand.h>
#include "encryption.h"

/** Preprocessor macro to display error message, function name, and error line. */
#define ERROR_MSG() \
	fprintf(stderr, "Function %s failed in %s at line #%d\n",__func__, __FILE__, __LINE__)

bool generates_random_bytes(unsigned char *buf, int num) {
	if (buf == NULL) {
		ERROR_MSG();
		fprintf(stderr, "buf MUST NOT be NULL.\n");
		return false;
	}

	if (num <= 0) {
		ERROR_MSG();
		fprintf(stderr, "num MUST be a value greater than zero.\n");
		return false;
	}
	
	/*
 	* RAND_bytes() returns 1 if the operation is successful.
 	*/
	if(RAND_bytes(buf, num) != 1) {
		ERROR_MSG();
		fprintf(stderr, "It wasn't possible to generate the bytes.\n");
		return false;
	}

	return true;
}



