#include <stdio.h>
#include <stdbool.h>
#include <openssl/evp.h>
#include "encryption.h"

#define BUFFER_SIZE 1024
#define BLOCK_SIZE 16
#define IV_SIZE 12
#define TAG_SIZE 16

/** Preprocessor macro to display error message, function name, and error line. */
#define ERROR_MSG() \
	fprintf(stderr, "Function %s failed in %s at line #%d\n",__func__, __FILE__, __LINE__)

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

bool decrypt_file (const char *input_path, const char *output_path, const unsigned char *key) {
	if (input_path == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "input_path must not be NULL.\n");
		return false;
	}

	if (output_path == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "output_path must not be NULL.\n");
		return false;
	}

	if (key == NULL) {
		ERROR_MSG ();
		fprintf (stderr, "key must not be NULL.\n");
		return false;
	}
	
	bool status = true;
	EVP_CIPHER_CTX *ctx = NULL;
	EVP_CIPHER *cipher = NULL;

	FILE *input_file = NULL;

	// Open the input file in binary read mode 
	if (open_file(&input_file, input_path, "rb") == false) {
		ERROR_MSG ();
		fprintf (stderr, "Couldn’t open the input file.\n");
		status = false;
		goto cleanup;
	}

	FILE *output_file = NULL;

	// Open the output file in binary write mode
	if (open_file(&output_file, output_path, "wb") == false) {
		ERROR_MSG ();
		fprintf (stderr, "Couldn’t open the output file file.\n");
		status = false;
		goto cleanup;
	}

	// Move the cursor to the end of the file
	if (fseek (input_file, 0, SEEK_END) != 0) {
		ERROR_MSG ();
		fprintf (stderr, "The fseek() function failed, couldn't move the cursor to the end of the file.\n");
		status = false;
		goto cleanup;
	}

	// Returns the size of the file
	long file_size = ftell (input_file);

	if (file_size == -1L) {
		ERROR_MSG ();
		fprintf (stderr, "The ftell() function failed, couldn't get the file size.\n");
		status = false;
		goto cleanup;
	}

	// Move the cursor to the beginning of the file
	rewind(input_file);
	
	// The file needs to be at least (nonce size) + (tag size) bytes
	if (file_size <= 28L) {
		ERROR_MSG ();
		fprintf (stderr, "Invalid file. The file needs to be at least 28 bytes to accommodate the size of the nonce and the tag			.\n");
		status = false;
		goto cleanup;
	}

	unsigned char iv[IV_SIZE];
	size_t ret_code = 0;

	// Get the nonce by reading the first 12 bytes of the file
	ret_code = fread (iv, 1, sizeof (iv), input_file);

	if (ferror (input_file) != 0) {
		ERROR_MSG();
		fprintf (stderr, "The ferror() function indicated an error while reading the file.\n");
		status = false;
		goto cleanup;
	}

	if (ret_code < sizeof (iv)) {
		ERROR_MSG();
		fprintf (stderr, "It wasn't possible to get the nonce from the file.\n");
		status = false;
		goto cleanup;
	}

	unsigned char tag[TAG_SIZE];
	ret_code = 0;

	// Move the cursor to the last 16 bytes of the file
	if (fseek (input_file, -16, SEEK_END) != 0) {
		ERROR_MSG ();
		fprintf (stderr, "The fseek() function failed, couldn't move the cursor in the file.\n");
		status = false;
		goto cleanup;
	}

	// Get the tag by reading the last 16 bytes of the file
	ret_code = fread (tag, 1, sizeof (tag), input_file);

	if (ferror (input_file) != 0) {
		ERROR_MSG();
		fprintf (stderr, "The ferror() function indicated an error while reading the file.\n");
		status = false;
		goto cleanup;
	}

	if (ret_code < sizeof (tag)) {
		ERROR_MSG();
		fprintf (stderr, "It wasn't possible to get the tag from the file.\n");
		status = false;
		goto cleanup;
	}

	// Move the cursor after the first 12 bytes of the file
	if (fseek (input_file, 12, SEEK_SET) != 0) {
		ERROR_MSG ();
		fprintf (stderr, "The fseek() function failed, couldn't move the cursor in the file.\n");
		status = false;
		goto cleanup;
	}

	// Allocates and returns a cipher context
	ctx = EVP_CIPHER_CTX_new();

	if (ctx == NULL) {
		ERROR_MSG();
		fprintf (stderr, "EVP_CIPHER_CTX_new() function failed, could not allocate a cipher context.\n");
		status = false;
		goto cleanup;
	}
	
	// Initializes the cipher with the AES-256-GCM algorithm 
	cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);

	if (cipher == NULL) {
		ERROR_MSG ();
		fprintf(stderr, "EVP_CIPHER_fetch() function failed, couldn't initialize the cipher.\n");
		status = false;
		goto cleanup;
	}
	
	// Initializes the cipher context for decryption
	if (EVP_DecryptInit_ex2 (ctx, cipher, key, iv, NULL) != 1) {
		ERROR_MSG();
		fprintf (stderr, "EVP_DecryptInit_ex2() function failed, couldn't initialize the cipher context for decryption.\n");
		status = false;
		goto cleanup;
	}
	
	unsigned char buffer [BUFFER_SIZE];
	unsigned char out_buffer[BUFFER_SIZE + BLOCK_SIZE];
	size_t count_ciphertext = file_size - 28;
	size_t bytes_written = 0;
	size_t remaining = 0;
	size_t bytes_to_read = 0;
	int outl = 0;

	remaining = count_ciphertext;

	ret_code = 0;
	while (remaining > 0) {
		// Calculates the number of bytes that fread() should read without grabbing the tag
		bytes_to_read = remaining < sizeof (buffer) ? remaining : sizeof(buffer);
		ret_code = fread (buffer, 1, bytes_to_read, input_file);

		if (ferror (input_file) != 0) {
			ERROR_MSG();
			fprintf (stderr, "The ferror() function indicated an error while reading the file.\n");
			status = false;
			goto cleanup;
		}
	
		if (ret_code != bytes_to_read) {
			ERROR_MSG();
			fprintf (stderr, "An unexpected error occurred while reading the file.\n");
			status = false;
			goto cleanup;
		}

		// Subtract the remaining amount from the amount already processed
		remaining -= ret_code;

		outl = 0;

		if (EVP_DecryptUpdate(ctx, out_buffer, &outl, buffer, (int)ret_code) != 1) {
			ERROR_MSG();
			fprintf (stderr, "EVP_DecryptUpdate() function failed, couldn't update the cipher context.\n");
			status = false;
			goto cleanup;
		}

		bytes_written = 0;

		bytes_written = fwrite (out_buffer, 1, outl, output_file);

		if (bytes_written != (size_t)outl) {
			ERROR_MSG ();
			fprintf (stderr, "fwrite() function failed. It wasn't possible to write all the data to the output file.\n");
			status = false;
			goto cleanup;
		}
	}

	if (ferror (input_file) != 0) {
		ERROR_MSG();
		fprintf (stderr, "The ferror() function indicated an error while reading the file.\n");
		status = false;
		goto cleanup;
	}
	
	if (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_TAG, sizeof(tag), tag) != 1) {
		ERROR_MSG();
		fprintf (stderr, "Error setting up the tag.");
		status = false;
		goto cleanup;
	}

	int tmplen = 0;
	if (EVP_DecryptFinal_ex(ctx, out_buffer + outl, &tmplen) != 1) {
		ERROR_MSG();
		fprintf (stderr, "EVP_DecryptFinal_ex() function failed. It wasn't possible to complete the decryption operation.\n");
		status = false;
		goto cleanup;
	}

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
			EVP_CIPHER_CTX_free(ctx);
		}

		if (cipher != NULL) {
			EVP_CIPHER_free(cipher);
		}

		return status;
}
