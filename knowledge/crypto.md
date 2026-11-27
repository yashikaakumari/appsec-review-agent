# Cryptographic Failures

MD5 and SHA1 are weak hash functions. Disabling the TLS certificate check allows man in the middle attacks.

Fix: store passwords with bcrypt, scrypt or Argon2. Use SHA256 or stronger for integrity. Keep verify enabled in requests and configure a trusted CA bundle.
