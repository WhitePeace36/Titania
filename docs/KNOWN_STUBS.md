# Known Intentional Stubs

Intentional lightweight stubs in Titania that satisfy application probes without implementing a hardware or kernel backend. Replace only when a real application or game requires the full backend.

| Area | Location | Current Behavior | Upgrade Trigger |
|---|---|---|---|
| `Microsoft Platform Crypto Provider` (`MS_PLATFORM_CRYPTO_PROVIDER`) | `src/crypto_ncrypt.inc` (`tt_NCryptOpenStorageProvider`) | Lightweight Proton-matching stub (no `/dev/tpmrm0` TPM 2.0 backend). Opening, querying standard provider properties (`Name`, `Version`, `Impl Type` = `NCRYPT_IMPL_HARDWARE_FLAG`, `Max Name Length`, `Security Descr Support`), `NCryptIsAlgSupported`, `NCryptEnumAlgorithms`, `NCryptEnumStorageProviders`, and `NCryptFreeObject` succeed. `NCryptEnumKeys` returns `NTE_NO_MORE_ITEMS`, `NCryptOpenKey` returns `NTE_BAD_KEYSET`, and hardware TPM operations (`NCRYPT_PCP_*` properties, `NCryptCreatePersistedKey`, `NCryptImportKey`, `NCryptCreateClaim`/`NCryptVerifyClaim`) return `NTE_NOT_SUPPORTED` (never fabricating fake TPM quotes/attestations). | Implement a real `/dev/tpmrm0` TPM 2.0 backend only if an app or game requires hardware TPM 2.0 key storage or attestation quotes. |
