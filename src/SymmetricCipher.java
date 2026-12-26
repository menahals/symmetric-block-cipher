import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Experimental 16-bit substitution-permutation cipher.
 * Reconstructed from the original algorithm and Java implementation.
 */
public final class SymmetricCipher {
    private static final int[] AES_S_BOX = {
        0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
        0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
        0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
        0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
        0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
        0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
        0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
        0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
        0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
        0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
        0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
        0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
        0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
        0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
        0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
        0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16
    };
    private static final int[] RCON = {0x01, 0x02, 0x04};
    private static final int[][] P_BOX = {
        {6,8,1,2,4,3,5,7,12,16,9,10,14,15,13,11},
        {9,10,1,3,5,7,11,13,2,4,6,8,12,14,15,16},
        {3,5,7,9,11,13,15,1,2,4,6,8,10,12,14,16},
        {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1}
    };
    private static final int[][] S = new int[10][256];
    private static final int[][] INV_S = new int[10][256];
    static {
        for (int i = 0; i < 10; i++)
            for (int x = 0; x < 256; x++) {
                S[i][x] = AES_S_BOX[(x + i) % 256];
                INV_S[i][S[i][x]] = x;
            }
    }

    private final int[] keys;
    public SymmetricCipher(int key) {
        requireWord(key);
        keys = new int[4];
        keys[0] = key;
        for (int i = 1; i < 4; i++) keys[i] = nextKey(keys[i - 1], RCON[i - 1]);
    }
    private static void requireWord(int value) {
        if (value < 0 || value > 0xFFFF)
            throw new IllegalArgumentException("Expected a 16-bit unsigned value");
    }
    private static int nextKey(int key, int constant) {
        int a = key >>> 8;
        int b = key & 0xFF;
        int rotated = ((b << 4) | (b >>> 4)) & 0xFF;
        int temp = AES_S_BOX[rotated] ^ constant;
        int newA = a ^ temp;
        int newB = newA ^ b;
        return (newA << 8) | newB;
    }
    private static int permute(int block, int[] pattern) {
        int result = 0;
        for (int pos : pattern) result = (result << 1) | ((block >>> (16 - pos)) & 1);
        return result;
    }
    private static int inversePermute(int block, int[] pattern) {
        int result = 0;
        for (int i = 0; i < 16; i++)
            result |= ((block >>> (15 - i)) & 1) << (16 - pattern[i]);
        return result;
    }
    public int[] roundKeys() { return keys.clone(); }

    public int encryptBlock(int block) {
        requireWord(block);
        for (int r = 0; r < 4; r++) {
            int key = keys[r];
            int left = S[key % 10][block >>> 8];
            int right = S[(Integer.reverse(key) >>> 16) % 10][block & 0xFF];
            block = permute((left << 8) | right, P_BOX[r]) ^ key;
        }
        return block;
    }
    public int decryptBlock(int block) {
        requireWord(block);
        for (int r = 3; r >= 0; r--) {
            int key = keys[r];
            block = inversePermute(block ^ key, P_BOX[r]);
            int left = INV_S[key % 10][block >>> 8];
            int right = INV_S[(Integer.reverse(key) >>> 16) % 10][block & 0xFF];
            block = (left << 8) | right;
        }
        return block;
    }

    // Preserve the original zero-byte padding for odd byte counts.
    public byte[] encryptCbc(byte[] plaintext, int iv) {
        requireWord(iv);
        byte[] padded = Arrays.copyOf(plaintext, plaintext.length + plaintext.length % 2);
        byte[] out = new byte[padded.length];
        int prev = iv;
        for (int i = 0; i < padded.length; i += 2) {
            prev = encryptBlock(word(padded, i) ^ prev);
            writeWord(out, i, prev);
        }
        return out;
    }
    // Returns padded bytes; the original length can be retained by the caller.
    public byte[] decryptCbc(byte[] ciphertext, int iv) {
        requireWord(iv);
        if (ciphertext.length % 2 != 0)
            throw new IllegalArgumentException("Ciphertext must contain complete 16-bit blocks");
        byte[] out = new byte[ciphertext.length];
        int prev = iv;
        for (int i = 0; i < ciphertext.length; i += 2) {
            int current = word(ciphertext, i);
            writeWord(out, i, decryptBlock(current) ^ prev);
            prev = current;
        }
        return out;
    }
    private static int word(byte[] bytes, int i) {
        return ((bytes[i] & 0xFF) << 8) | (bytes[i + 1] & 0xFF);
    }
    private static void writeWord(byte[] bytes, int i, int value) {
        bytes[i] = (byte)(value >>> 8);
        bytes[i + 1] = (byte)value;
    }
    private static void check(boolean pass, String message) {
        if (!pass) throw new AssertionError(message);
    }

    private static void demo() {
        String sample = "CyberSecurity!";
        byte[] plaintext = sample.getBytes(StandardCharsets.US_ASCII);
        int key = 0xBEEF, iv = 0x0000;
        SymmetricCipher cipher = new SymmetricCipher(key);
        byte[] ciphertext = cipher.encryptCbc(plaintext, iv);
        byte[] recovered = Arrays.copyOf(cipher.decryptCbc(ciphertext, iv), plaintext.length);
        System.out.printf("Plaintext: %s%nDemo key: %04X%nIV: %04X%n", sample, key, iv);
        System.out.print("Round keys:");
        for (int k : cipher.roundKeys()) System.out.printf(" %04X", k);
        System.out.println();
        System.out.println("CBC ciphertext: " + HexFormat.of().withUpperCase().formatHex(ciphertext));
        System.out.println("Recovered plaintext: " + new String(recovered, StandardCharsets.US_ASCII));

        int block = word(plaintext, 0), original = cipher.encryptBlock(block);
        int changedPlainCipher = cipher.encryptBlock(block ^ 1);
        int changedKeyCipher = new SymmetricCipher(key ^ 1).encryptBlock(block);
        int diffusion = Integer.bitCount(original ^ changedPlainCipher);
        int confusion = Integer.bitCount(original ^ changedKeyCipher);
        System.out.printf("Plaintext-bit test: %04X -> %04X; ciphertext %04X -> %04X; %d/16 bits (%.2f%%)%n",
                block, block ^ 1, original, changedPlainCipher, diffusion, 100.0 * diffusion / 16);
        System.out.printf("Key-bit test: %04X -> %04X; ciphertext %04X -> %04X; %d/16 bits (%.2f%%)%n",
                key, key ^ 1, original, changedKeyCipher, confusion, 100.0 * confusion / 16);
    }

    private static void test() {
        int[] testKeys = {0x0000, 0x1234, 0xBEEF, 0xFFFF};
        for (int key : testKeys) {
            SymmetricCipher cipher = new SymmetricCipher(key);
            boolean[] seen = new boolean[65536];
            for (int b = 0; b < 65536; b++) {
                int result = cipher.encryptBlock(b);
                check(!seen[result], "Duplicate ciphertext");
                seen[result] = true;
                check(cipher.decryptBlock(result) == b, "Block round-trip failed");
            }
        }
        System.out.println("PASS: 262144 block round-trips and unique ciphertexts across four synthetic keys.");
        SymmetricCipher cipher = new SymmetricCipher(0xBEEF);
        byte[][] samples = {{}, {0}, {0,1}, {1,2,3}, {1,2,0,0}, {1,2,1,2},
                "CyberSecurity!".getBytes(StandardCharsets.US_ASCII)};
        for (byte[] sample : samples)
            for (int iv : new int[]{0x0000, 0x1234}) {
                byte[] recovered = cipher.decryptCbc(cipher.encryptCbc(sample, iv), iv);
                check(Arrays.equals(recovered, Arrays.copyOf(sample, sample.length + sample.length % 2)),
                        "CBC round-trip failed");
            }
        System.out.println("PASS: 14 CBC round-trips including empty, odd-length and zero-byte inputs.");
        try { cipher.decryptCbc(new byte[]{1}, 0); throw new AssertionError("Accepted incomplete block"); }
        catch (IllegalArgumentException expected) { System.out.println("PASS: incomplete ciphertext rejected."); }
    }
    public static void main(String[] args) {
        if (args.length == 1 && args[0].equals("--test")) test();
        else if (args.length == 0) demo();
        else throw new IllegalArgumentException("Usage: java src/SymmetricCipher.java [--test]");
    }
}
