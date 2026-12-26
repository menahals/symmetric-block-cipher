# Symmetric Block Cipher Design

A four-round experimental symmetric block cipher was designed and implemented in Java to examine substitution-permutation networks, round-key generation, reversible encryption, Cipher Block Chaining (CBC), and the effect of single-bit changes on ciphertext.

**Technologies:** Java · Symmetric Cryptography · CBC · S-boxes · P-boxes · Key Expansion · Bitwise Operations

## Technical design

| Component | Implementation |
| --- | --- |
| Block size | 16 bits, divided into two 8-bit halves |
| Master key | 16 bits |
| Encryption rounds | Four rounds of substitution, permutation and key XOR |
| Substitution | Ten shifted AES S-box variants with inverse tables |
| Permutation | Four round-specific 16-bit permutation patterns |
| Round keys | Four keys generated through AES-inspired key expansion |
| Chaining | CBC, using the previous ciphertext block as feedback |
| Decryption | Inverse operations in reverse round order, followed by CBC reversal |

## Encryption and decryption workflow

```mermaid
flowchart TD
    A[Plaintext block] --> B[XOR previous ciphertext or IV]
    B --> C[S-box substitution]
    C --> D[P-box permutation]
    D --> E[XOR round key]
    E --> F{Four rounds complete?}
    F -- No --> C
    F -- Yes --> G[Ciphertext block]
```

The round key determines the S-box selected for each 8-bit half. Decryption reverses the round-key XOR, permutation and substitution before reversing the chaining operation.

## Demonstration

Synthetic plaintext and a fixed demonstration key are used in the repository.

| Parameter | Result |
| --- | --- |
| Plaintext | `CyberSecurity!` |
| Demo key | `BEEF` |
| Initialization vector | `0000` |
| CBC ciphertext | `EB459189F04A2CD2ACD9E0B8964C` |
| Decrypted plaintext | `CyberSecurity!` |

## Bit-change analysis

Ciphertext sensitivity was examined using two controlled single-bit modifications.

| Experiment | Changed input | Changed ciphertext bits |
| --- | --- | --- |
| Plaintext sensitivity (diffusion experiment) | Last plaintext bit flipped; key unchanged | 5/16 (31.25%) |
| Key sensitivity (confusion experiment) | Last master-key bit flipped; plaintext unchanged | 10/16 (62.50%) |

These values are from the synthetic demonstration vector. Ciphertext differences were calculated using XOR and a Hamming-distance bit count.

## Validation

- All 65,536 possible plaintext blocks were encrypted and decrypted under each of four test keys: **262,144 successful round-trips**, with distinct ciphertexts for each fixed key.
- **14 CBC round-trip checks** passed, covering multiple blocks, empty input, odd-length input, zero bytes and two IV values.
- Incomplete ciphertext blocks were rejected.

[View demonstration output](tests/demo-output.txt) · [View validation output](tests/test-output.txt)

## 🚀 How to Run

### Using Terminal

Requires Java 17 or later.

1. Clone the repository:
```bash
git clone https://github.com/menahals/symmetric-block-cipher.git
```

2. Navigate to the project folder:
```bash
cd symmetric-block-cipher
```

3. Compile the program:
```bash
javac src/SymmetricCipher.java
```

4. Run the program:
```bash
java -cp src SymmetricCipher
```

5. Run the validation tests:
```bash
java -cp src SymmetricCipher --test
```

## Documentation

- [Java implementation](src/SymmetricCipher.java)
- [Cipher architecture and key schedule](docs/cipher-design.md)
- [Encryption, decryption and bit-change evaluation](docs/validation.md)

## Skills demonstrated

Symmetric cryptography · Substitution-permutation network design · Key scheduling · CBC encryption and decryption · Bitwise operations · Avalanche-effect analysis · Cryptographic implementation testing

---

‼️ **Note:** This project is shared for career and portfolio purposes only. Reusing, copying, or submitting this work as your own, especially for academic credit, is not permitted and may violate academic integrity policies.
