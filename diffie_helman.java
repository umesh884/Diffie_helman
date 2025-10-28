/*
 * DiffieHellmanDynamic.java
 *
 * Console-based demonstration of the Diffie-Hellman key exchange with dynamic
 * inputs and outputs. The program lets you either:
 *  1) Generate a prime modulus p (with chosen bit-length) and use g = 2 as
 *     the generator, or
 *  2) Enter your own values for p and g.
 *
 * Then the program simulates two parties (Alice and Bob), shows their public
 * keys, computes the shared secret on both sides and verifies equality. It
 * also demonstrates deriving a 256-bit key from the shared secret using SHA-256.
 *
 * Usage: compile and run with a Java 8+ JDK.
 *   javac DiffieHellmanDynamic.java
 *   java DiffieHellmanDynamic
 *
 * Note: This is an educational demo. In production use libraries that provide
 * well-tested DH and parameter validation (e.g. JCE, BouncyCastle) and never
 * reveal private values.
 */

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Scanner;

public class DiffieHellmanDynamic {

    private static final SecureRandom random = new SecureRandom();

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        System.out.println("Diffie-Hellman key exchange demo (dynamic inputs)");
        System.out.println("--------------------------------------------------");
        System.out.println("Choose mode:\n 1) Generate prime modulus p (recommended for demo)\n 2) Enter p and g yourself");
        System.out.print("Enter choice (1 or 2): ");
        int choice = safeReadInt(sc, 1, 2);

        BigInteger p;
        BigInteger g;

        if (choice == 1) {
            System.out.print("Enter prime bit-length for p (e.g. 512, 1024, 2048): ");
            int bits = safeReadInt(sc, 256, 8192);
            System.out.println("Generating a " + bits + "-bit probable prime p (this may take a few seconds)...");
            p = BigInteger.probablePrime(bits, random);
            // For demonstration we pick g = 2. In real systems you must ensure g is a
            // proper generator for the chosen p (e.g. use well-known groups).
            g = BigInteger.valueOf(2);
            System.out.println("Generated p (hex): " + p.toString(16));
            System.out.println("Using generator g = 2\n");
        } else {
            System.out.print("Enter prime modulus p (decimal): ");
            p = new BigInteger(sc.nextLine().trim());
            System.out.print("Enter generator g (decimal): ");
            g = new BigInteger(sc.nextLine().trim());
        }

        System.out.println("--- Simulate two parties: Alice and Bob ---");

        // Choose private keys (random in range [2, p-2])
        BigInteger aPriv = randomBetween(BigInteger.TWO, p.subtract(BigInteger.TWO));
        BigInteger bPriv = randomBetween(BigInteger.TWO, p.subtract(BigInteger.TWO));

        // Compute public keys: A = g^a mod p, B = g^b mod p
        BigInteger aPub = g.modPow(aPriv, p);
        BigInteger bPub = g.modPow(bPriv, p);

        System.out.println("Alice private (a) [hidden in real life]: " + aPriv.toString(16));
        System.out.println("Alice public  A = g^a mod p: " + aPub.toString(16));
        System.out.println();
        System.out.println("Bob private   (b) [hidden in real life]: " + bPriv.toString(16));
        System.out.println("Bob public    B = g^b mod p: " + bPub.toString(16));
        System.out.println();

        // Each side computes shared secret: sA = B^a mod p, sB = A^b mod p
        BigInteger sA = bPub.modPow(aPriv, p);
        BigInteger sB = aPub.modPow(bPriv, p);

        System.out.println("Shared secret computed by Alice (sA): " + sA.toString(16));
        System.out.println("Shared secret computed by Bob   (sB): " + sB.toString(16));
        System.out.println();

        if (sA.equals(sB)) {
            System.out.println("SUCCESS: sA equals sB. Shared secret established.");
            // Derive a 256-bit symmetric key from the shared secret using SHA-256
            byte[] sharedKey = sha256(sA.toByteArray());
            System.out.println("Derived 256-bit key (hex, SHA-256 of shared secret): " + toHex(sharedKey));
        } else {
            System.out.println("ERROR: shared secrets do not match!");
        }

        sc.close();
    }

    // Helper: safely read int within bounds
    private static int safeReadInt(Scanner sc, int min, int max) {
        while (true) {
            try {
                String line = sc.nextLine().trim();
                int v = Integer.parseInt(line);
                if (v < min || v > max) {
                    System.out.print("Please enter a number between " + min + " and " + max + ": ");
                    continue;
                }
                return v;
            } catch (Exception e) {
                System.out.print("Invalid input. Try again: ");
            }
        }
    }

    // Helper: return random BigInteger in [min, max] inclusive
    private static BigInteger randomBetween(BigInteger min, BigInteger max) {
        BigInteger range = max.subtract(min).add(BigInteger.ONE); // inclusive
        int bitLength = range.bitLength();
        BigInteger result;
        do {
            result = new BigInteger(bitLength, random);
        } while (result.compareTo(range) >= 0);
        return result.add(min);
    }

    // Helper: SHA-256 digest
    private static byte[] sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    // Helper: convert bytes to hex
    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }
}
