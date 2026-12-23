# crypto-lab-iron-serpent

## What It Is

Iron Serpent is a browser demo for password-based symmetric encryption built around Serpent-256-CTR, with Argon2id deriving the key material from a passphrase and HMAC-SHA256 authenticating the payload. It shows how to encrypt and decrypt text in the browser without sending plaintext to a server. The problem it addresses is confidential, integrity-checked handling of user-supplied text behind a shared secret. The security model is symmetric authenticated encryption with a password-derived key.

## When to Use It

- Use it for client-side text encryption demos that need to show a non-AES block cipher in a real browser workflow. Serpent-256-CTR gives you a concrete symmetric cipher example while Argon2id and HMAC-SHA256 show the surrounding pieces needed for password-based authenticated encryption.
- Use it for teaching or lab work around conservative block-cipher design choices. The demo contrasts Serpent's 32-round design and benchmark behavior with AES-256-GCM in a way that is easy to inspect locally.
- Use it when you need a passphrase-derived workflow instead of raw random keys. Argon2id makes the demo appropriate for explaining how human-entered secrets can be stretched into a 256-bit encryption key.
- Do NOT use it for real data protection or as a standardized interchange format. The JSON payload and demo wiring are suitable for a lab environment, not a substitute for established, audited application protocols.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-iron-serpent](https://systemslibrarian.github.io/crypto-lab-iron-serpent/)**

The live demo lets you enter a passphrase and plaintext, produce an encrypted JSON payload, and decrypt that payload back in the browser. A **Load example** button seeds a sample message, and **Send this payload to Decrypt** wires the encrypt output straight into the decrypt panel for a one-click round trip. It also includes Base64 and Hex output controls, a benchmark panel with Data size and Iterations controls, an Argon2id parameters panel that shows the KDF settings used for key derivation, and a security-margin visualization.

Passphrase guidance reports input length and warns about a small list of public
examples. It does not infer entropy or predict crack time from typed characters:
the generation process and attacker guess rate are unknown. A long repeated or
random-looking string is not automatically certified strong. See
[NIST SP 800-63B-4, Appendix A](https://pages.nist.gov/800-63-4/sp800-63b.html#appA).
Argon2id adds cost per guess without creating password entropy.

The demo is organized as a set of exhibits:

1. **Encrypt / Decrypt** — the full password-based authenticated-encryption round trip. An expandable **Pipeline** diagram traces the real flow (passphrase → Argon2id with salt → masterKey → HKDF splits into encKey + macKey → Serpent-256-CTR keystream XOR → HMAC-SHA256), and labels which stage produces each `salt`, `nonce`, `ciphertext`, and `mac` field in the JSON output.
2. **Tamper lab** — after a clean authenticated decrypt, one-click buttons flip a single bit of the ciphertext (or of the MAC tag) and re-run decryption, so you *watch* the `✗ Authentication Failed` badge fire. This shows why we verify-then-decrypt (encrypt-then-MAC): the HMAC catches the change before Serpent ever runs.
3. **Security Margin Visualization** — round counts and unbroken margins for Serpent-256 vs AES, framed honestly: the coloured prefix is the deepest *reduced-round* academic result, **not** a countdown to being broken. No cipher shown here has a practical attack on the full cipher; a wider margin is a hedge against future analysis, not a measure of how close a cipher is to failing.
4. **Avalanche Effect** — flips one input bit and counts the output bits that change for that pair. The strict avalanche criterion concerns the probability for each input/output bit pair over uniformly sampled input blocks at a fixed key. Uses a deliberately public demo key: secrecy isn't the point here, diffusion is.
5. **CTR Mode explainer** — byte-level counter/keystream/plaintext/ciphertext rows, plus a **reuse-this-nonce toggle** that encrypts two messages under the same nonce and shows `CT1 ⊕ CT2 = PT1 ⊕ PT2` — the shared keystream cancelling out, making the nonce-reuse danger demonstrable instead of merely asserted.
6. **Performance Comparison** — Serpent-256-CTR (WASM plus JavaScript CTR framing and byte conversion) vs AES-256-GCM (native Web Crypto) throughput, with the caveat that this compares browser implementations, not algorithmic speed or practical security.

## What Can Go Wrong

- CTR mode provides no integrity on its own. Skipping or mis-ordering the HMAC check lets an attacker flip ciphertext bits and silently flip the corresponding plaintext bits.
- Counter/nonce reuse under the same key is catastrophic in CTR. XORing two ciphertexts produced with the same keystream cancels the keystream and leaves `CT1 ⊕ CT2 = PT1 ⊕ PT2` — not the keystream, and not either plaintext on its own, though any crib or known structure then peels both apart.
- Weak Argon2id parameters undermine everything. Low memory or iteration counts make passphrase-derived keys cheap to brute-force offline, regardless of how strong Serpent is.
- Verify-then-decrypt matters. Checking the HMAC before decrypting (encrypt-then-MAC) avoids feeding attacker-controlled ciphertext into the cipher.
- A larger cipher security margin does not fix protocol mistakes. The usual breaks come from mode, nonce, KDF, or MAC errors, not from the Serpent block cipher itself.

## Real-World Usage

- Serpent was an AES candidate (1998) and one of the five finalists (1999), placing second to Rijndael; it is valued for its conservative 32-round design and large security margin.
- Serpent ships in disk-encryption tools such as VeraCrypt (and the former TrueCrypt), including cascade modes that chain it with AES and Twofish.
- Argon2id is the recommended password-hashing/KDF function (Password Hashing Competition winner) for stretching passphrases into encryption keys.
- HMAC-SHA-256 is a widely standardized MAC used to authenticate ciphertexts in encrypt-then-MAC constructions across many protocols.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-iron-serpent
cd crypto-lab-iron-serpent/demos/iron-serpent
npm install
npm run dev
```

## Testing

Run the test suite (Serpent-256 official AES test vectors, CTR round-trips, tamper detection, the interactive tamper lab, the CTR nonce-reuse cancellation, KDF/HMAC, the avalanche property, and automated axe-core accessibility checks in both light and dark themes) with:

```bash
npm test
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Serpent submission specification.** Ross Anderson, Eli Biham, Lars Knudsen. Serpent: A Proposal for the Advanced Encryption Standard. AES submission, 1998. [Author-hosted specification](https://www.cl.cam.ac.uk/archive/rja14/Papers/serpent.pdf). The submission specification already cited by the implementation; author order follows its title page.
- **Differential-linear attack on 12-round Serpent.** Orr Dunkelman, Sebastiaan Indesteege, Nathan Keller. A Differential-Linear Attack on 12-Round Serpent. Progress in Cryptology – INDOCRYPT 2008, Springer, 2008, pp. 308–321. [doi:10.1007/978-3-540-89754-5_24](https://doi.org/10.1007/978-3-540-89754-5_24). A differential-linear attack on Serpent reduced to 12 of its 32 rounds: a reduced-round result of the kind that Serpent's 12-round bar in the Security Margin exhibit marks, not an attack on the full cipher.
- **Keystream-reuse attack on two-time pads.** Joshua Mason, Kathryn Watkins, Jason Eisner, Adam Stubblefield. A Natural Language Approach to Automated Cryptanalysis of Two-time Pads. Proceedings of the 13th ACM Conference on Computer and Communications Security (CCS 2006), ACM, 2006, pp. 235–244. [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435). Recovers messages encrypted under the same keystream automatically, knowing only the type of each message, with a statistical language model: why the reused nonce in the CTR Mode exhibit is catastrophic once CT1 ⊕ CT2 = PT1 ⊕ PT2 is exposed.
- **Argon2 password derivation.** Alex Biryukov, Daniel Dinu, Dmitry Khovratovich, Simon Josefsson. Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications. RFC 9106, 2021. [doi:10.17487/RFC9106](https://doi.org/10.17487/RFC9106). Reference for Argon2id in the password-to-master-key step.
- **HKDF key separation.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Reference for deriving separate encryption and authentication keys.
- **SHA-256 hash function.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defining standard for the SHA-256 component used by the Web Crypto operations.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The HMAC construction specifies the authentication layer instantiated here with SHA-256 around the Serpent-CTR ciphertext. It complements Argon2id password derivation and HKDF key separation; the complete envelope remains a lab-local format.
- **Generic composition of encryption and MAC.** Mihir Bellare, Chanathip Namprempre. Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm. Advances in Cryptology – ASIACRYPT 2000, Springer, 2000, pp. 531–545. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Relates the notions of authenticated encryption and analyses the generic composition paradigm, the ways of building it from an encryption scheme and a MAC: the background to the encrypt-then-MAC order whose verify-then-decrypt check the Tamper lab shows refusing a flipped bit.

<!-- END GENERATED FURTHER READING -->

The page and these lists share `demos/iron-serpent/src/reading.json` and `demos/iron-serpent/src/related.json`. Run `npm run reading:write` in the application directory after editing them; the build runs `npm run reading:check`. [The verification record](demos/iron-serpent/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [World Ciphers](https://systemslibrarian.github.io/crypto-lab-world-ciphers/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
