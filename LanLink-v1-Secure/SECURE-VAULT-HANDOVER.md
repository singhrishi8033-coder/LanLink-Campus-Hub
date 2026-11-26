# Vault operations

- Files are stored as `LLV2`: 4-byte magic, 8-byte nonce prefix, then 64 KiB AES-256-GCM chunks. Each chunk's nonce includes its index and the final-chunk flag is authenticated, so truncation, reordering and bit flips fail decryption. Downloads verify before streaming.
- Master key: `keys/lanlink.vault.masterkey` (32 bytes). Set `LANLINK_VAULT_PASSPHRASE` before first start to store it wrapped (`LLK2`: PBKDF2 + AES-GCM). Without the passphrase a wrapped key cannot be opened — **losing it means losing the files**.
- Audit key and anchor: `keys/` and `data/audit.head`. Back up `keys/` separately from `data/`.
- v1.0 data is migrated on start: LLV1/plaintext files become LLV2; an unkeyed audit chain is archived as `audit.legacy-*.log` and a `CHAIN_START` entry records its old head.
- Rotating the master key is not automated. Restore = copy `data/` and `keys/` back together.
