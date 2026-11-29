# Practice 3: Cryptographic Hash Functions, MAC Vulnerabilities, and Password Security

**Student:** Javier Caro Yagüe  
---

## 1. Introduction & Objectives

This report documents the implementation and analysis of cryptographic primitives, hash function properties, MAC weaknesses, and password cracking dynamics as part of Practice 3. The primary objectives are:
1. Inspecting the internal state and padding mechanisms of SHA-256.
2. Demonstrating the insecurity of the naive MAC construction $H(K \parallel M)$ via length-extension attacks.
3. Measuring cryptographic properties such as the avalanche effect and collision resistance.
4. Evaluating password security, the impact of salting, and slow-hash calibration.

---

## 2. SHA-256 Padding and Resumable State

The SHA-256 implementation (`sha256ref.py`) exposes the internal state vector and the absorbed-length counter. This transparency allows us to examine how padding is applied according to FIPS 180-4:
* Messages are padded with a single `1` bit (`0x80`), followed by zero bits, and finally a 64-bit big-endian representation of the total message length in bits.
* Exposing the intermediate state enables operations to resume from an existing hash digest without re-processing the initial blocks—a foundational requirement for length-extension attacks.

---

## 3. Length-Extension Attack on Naive MACs

### The Vulnerability of $H(K \parallel M)$
When a Message Authentication Code is constructed naively as $MAC = H(K \parallel M)$, an attacker who knows the length of the secret key $K$ and a valid message-tag pair $(M, Tag)$ can compute a valid tag for an extended message $M \parallel \text{padding} \parallel M'$ without knowing $K$.

### Forgery Execution (`forge.py`)
Using the exposed state and length counter:
1. We initialize the hash state with the target tag values.
2. We set the absorbed-length counter to account for the original key and message length.
3. We append additional payload data ($M'$), generating a valid forged tag for the extended message.

---

## 4. Hash Function Measurement & Properties (`measure.py`)

### Avalanche Effect
Testing the avalanche effect across 2,000 trials demonstrates that a single-bit change in the input modifies approximately half of the bits in the output hash. 
* **Mean flipped bits:** $\approx 128$ out of 256 bits.
* **Distribution shape:** Centered binomial distribution, confirming strong diffusion.

### Collision Search
By performing truncated collision searches (e.g., 36-bit search space), we observe the birthday paradox in action. The number of attempts required to find a collision scales roughly with $O(2^{n/2})$, matching theoretical expectations.

---

## 5. Password Security and Cracking (`passwords.py`)

### Dictionary and Leaked Database Analysis
We evaluated weak passwords against simulated dictionaries and rainbow tables. The analysis highlights:
* The exponential speedup attackers gain when passwords are unsalted.
* The effectiveness of unique per-user salts in neutralizing precomputed dictionary attacks (rainbow tables), forcing attackers to perform brute-force operations individually per account.
* The role of key-derivation functions (like PBKDF2 and scrypt) in artificially increasing computational cost, defending against high-speed GPU cracking.

---

## 6. Conclusion

This practical exercise demonstrated the critical importance of proper MAC design. While SHA-256 provides robust collision resistance and diffusion, naive constructions like $H(K \parallel M)$ fail catastrophically due to Merkle–Damgård length-extension vulnerabilities, reinforcing why standardized MAC constructions like HMAC must be used in practice.

## 7. Academic integrity 
In accordance with the course guidelines permitting and encouraging the use of AI assistants under proper declaration:

* **Tool Used:** Google Gemini
* **Parts and Tasks Assisted:** 
  * Assistance with structuring and drafting sections of the academic report (`README.md`).
  * Guidance and support with specific parts of the Python implementation logic and debugging structural components.
