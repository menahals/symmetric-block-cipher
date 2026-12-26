# Cipher Design

## Substitution and permutation

Ten substitution tables are constructed by shifting the inputs of the standard AES S-box:

`S[i][x] = AES_S_BOX[(x + i) mod 256]`

The inverse lookup table is created for every substitution table to reverse the transformation during decryption. Four permutation tables rearrange the sixteen bits without losing information.

For each round key K, the left-byte substitution table is selected using `K mod 10`. The right-byte table is selected using the bit-reversed 16-bit value of K, modulo 10.

## Key expansion

The 16-bit master key is the first round key. Three additional round keys are generated using the previous key and successive constants 01, 02 and 04 (hexadecimal).

1. Split the previous key into left and right bytes A and B.
2. Rotate B left by four bits.
3. Substitute the rotated byte with the AES S-box and XOR the round constant.
4. XOR that value with A to obtain the new left byte.
5. XOR the new left byte with B to obtain the new right byte.
6. Concatenate the two bytes.

For the synthetic master key BEEF, the implementation generates BEEF, 04EB, A843 and B4F7.

## Block encryption

Each of four rounds performs byte substitution, bit permutation and XOR with the corresponding round key. Each operation is reversible for a fixed key.

## CBC processing

For plaintext block P and previous ciphertext C, the next ciphertext is computed as:

`C[i] = Encrypt(P[i] XOR C[i-1])`

The initialization vector substitutes for the previous ciphertext in the first block. The demonstration uses a fixed IV of 0000 and retains the original zero-byte padding convention.

## Decryption

Round processing is reversed from round four to round one: XOR the round key, undo the permutation, and apply the inverse S-boxes. CBC decryption XORs the decrypted block with the previous ciphertext or IV:

`P[i] = Decrypt(C[i]) XOR C[i-1]`

The caller retains the original byte length if it needs to remove the final zero-padding byte unambiguously.

[Back to overview](../README.md)
