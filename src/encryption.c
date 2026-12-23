#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stddef.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "encryption.h"

#define BUFFER_SIZE 1024
#define BLOCK_SIZE 16
#define IV_SIZE 12
#define TAG_SIZE 16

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
	
 	// RAND_bytes() returns 1 if the operation is successful.
	if(RAND_bytes(buf, num) != 1) {
		ERROR_MSG();
		fprintf(stderr, "It wasn't possible to generate the bytes.\n");
		return false;
	}

	return true;
}

// Opens a file with the specified mode
static bool open_file (FILE **file, const char *path, const char *mode) {
	if (file == NULL) {
		return false;
	}

	if (path == NULL) {
		return false;
	}

	if (mode == NULL) {
		return false;
	}

	*file = fopen (path, mode);

	if (*file == NULL) {
		perror("fopen");
		return false;
	}

	return true;
}

static bool close_file (FILE *file) {
	if (fclose (file) == EOF) {
		ERROR_MSG ();
		fprintf (stderr, "fclose() function failed. It wasn't possible to close the file correctly.\n");
		return false;
	}

	return true;
}

bool encrypt_file (const char *input_path, const char *output_path, const unsigned char *key, const unsigned char *iv) {
	if (input_path == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "input_path MUST NOT be NULL.\n");
		return false;
	}

	if (output_path == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "output_path MUST NOT be NULL.\n");
		return false;
	}

	if (key == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "key MUST NOT be NULL.\n");
		return false;
	}

	if (iv == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "iv (nonce) MUST NOT be NULL.\n");
		return false;
	}
	
	bool status = true;

	FILE *input_file = NULL;
	FILE *output_file = NULL;
	EVP_CIPHER_CTX *ctx = NULL;
	EVP_CIPHER *cipher = NULL;
	
	// Open the file in binary read mode
	if (open_file (&input_file, input_path, "rb") == false) {
		ERROR_MSG ();
		fprintf (stderr, "Couldn’t open the input file.\n");
		status = false;
		goto cleanup;
	}

	// Open the file in binary write mode
	if (open_file (&output_file, output_path, "wb") == false) {
		ERROR_MSG ();
		fprintf (stderr, "Couldn’t open the output file.\n");
		status = false;
		goto cleanup;
	}
	
	// Allocates and returns a cipher context
	ctx = EVP_CIPHER_CTX_new ();

	if (ctx == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "EVP_CIPHER_CTX_new() function failed, could not allocate a cipher context.\n");
		status = false;
		goto cleanup;
	}

	// Initializes the cipher with the AES-256-GCM algorithm 
	cipher = EVP_CIPHER_fetch (NULL, "AES-256-GCM", NULL);

	if (cipher == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "EVP_CIPHER_fetch() function failed, couldn't initialize the cipher.\n");
		status = false;
		goto cleanup;
	}
	
	// Initializes the cipher context
	if (EVP_EncryptInit_ex2 (ctx, cipher, key, iv, NULL) == 0){ 
		ERROR_MSG ();
		fprintf(stderr, "EVP_EncryptInit_ex2() function failed, couldn't initialize the cipher context.\n");
		status = false;
		goto cleanup;
	}

	size_t bytes_written = 0;

	bytes_written = fwrite (iv, 1, IV_SIZE, output_file);

	if (bytes_written != IV_SIZE) {
		ERROR_MSG ();
		fprintf (stderr, "fwrite() function failed. It wasn't possible to write all the data to the output file.\n");
		status = false;
		goto cleanup;
	}

	if (fputc ('\n', output_file) == EOF) {
		ERROR_MSG ();
		fprintf (stderr, "fputc() function failed. It wasn't possible to write all the data to the output file.\n");
		status = false;
		goto cleanup;
	}
	
	// Buffer to store data in memory
	unsigned char buffer[BUFFER_SIZE];
	unsigned char out_buffer[BUFFER_SIZE + BLOCK_SIZE];
	size_t ret_code = 0;
	int outl = 0;

	while ((ret_code = fread (buffer, 1, sizeof(buffer), input_file)) > 0) {
		// Checks the given stream for errors
		if (ferror(input_file) != 0) {
			ERROR_MSG ();
			fprintf (stderr, "fread() function failed, couldn't read the file properly.\n");
			status = false;
			goto cleanup;
		}

		outl = 0;

		// Update the cipher context according to the input files
		if (!EVP_EncryptUpdate (ctx, out_buffer, &outl, buffer, (int)ret_code)) {
			ERROR_MSG ();
			fprintf (stderr, "EVP_EncryptUpdate() function failed, couldn't update the cipher context.\n");
			status = false;
			goto cleanup;
		}

		bytes_written = 0;
		
		// Number of bytes written to the output file
		bytes_written = fwrite (out_buffer, 1, outl, output_file);

		if (bytes_written != (size_t)outl) {
			ERROR_MSG ();
			fprintf (stderr, "fwrite() function failed. It wasn't possible to write all the data to the output file.\n");
			status = false;
			goto cleanup;
		}
	}

 	// Checks the given stream for errors.
	if (ferror(input_file) != 0) {
		ERROR_MSG ();
		fprintf (stderr, "fread() function failed, couldn't read the file properly.\n");
		status = false;
		goto cleanup;
	}

	if (fputc ('\n', output_file) == EOF) {
		ERROR_MSG ();
		fprintf (stderr, "fputc() function failed. It wasn't possible to write all the data to the output file.\n");
		status = false;
		goto cleanup;
	}
	
	int tmplen = 0;

	// Finish the encryption process.
	if (EVP_EncryptFinal_ex (ctx, out_buffer + outl, &tmplen) == 0) {
		ERROR_MSG();
		fprintf (stderr, "EVP_EncryptFinal_ex() function failed. It wasn't possible to complete the encryption operation.\n");
		status = false;
		goto cleanup;
	}

	// Write the remaining data to the file, if there is any
	if (tmplen > 0) {
		bytes_written = 0;
		bytes_written = fwrite (out_buffer + outl, 1, tmplen, output_file);
		if (bytes_written != (size_t)tmplen) {
			ERROR_MSG ();
			fprintf (stderr, "fwrite() function failed. It wasn't possible to write all the data to the output file.\n");
			status = false;
			goto cleanup;
		}

	}
	
	// Buffer for the authentication tag
	unsigned char tag[TAG_SIZE];

	// Gets the authentication tag
	if (!EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag)) {
		ERROR_MSG ();
		fprintf (stderr, "EVP_CIPHER_CTX_ctrl() function failed. It wasn't possible to retrieve the authentication tag.\n");
		status = false;
		goto cleanup;
	}

	bytes_written = 0;

	bytes_written = fwrite (tag, 1, sizeof(tag), output_file);

	if (bytes_written != sizeof(tag)) {
		ERROR_MSG ();
		fprintf (stderr, "fwrite() function failed. It wasn't possible to write all the data to the output file.\n");
		status = false;
		goto cleanup;
	}

	cleanup:
		if (input_file != NULL) {
			if (close_file(input_file) == false) {
				status = false;
			}
		}

		if (output_file != NULL) {
			if (close_file(output_file) == false) {
				status = false;
			}
		}

		if (ctx != NULL) {
			EVP_CIPHER_CTX_free (ctx); // Free the allocated cipher context
		}

		if (cipher != NULL) {
			EVP_CIPHER_free (cipher); // Free the allocated cipher
		}

		return status;
}

