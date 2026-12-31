/* SHA-256 in C, for the 68000 */
#ifndef SHA256_H
#define SHA256_H

/* Gives the 32-byte SHA-256 digest of data */
void Sha256(const unsigned char *data, unsigned long length, unsigned char *digest);

#endif
