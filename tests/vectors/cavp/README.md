# NIST CAVP Triple-DES test vectors

These `.rsp` files are copied **unmodified** (CRLF line endings kept, see
`.gitattributes`) from the NIST Cryptographic Algorithm Validation Program.
`tests/test_cavp.c` parses them at run time.

| Archive | URL | SHA-256 (downloaded 2026-12-03) |
|---|---|---|
| `KAT_TDES.zip` | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/KAT_TDES.zip | `19d8841f84ae3415350b069a4768bd416c05a0533ee43e905ab099adb8ccb374` |
| `tdesmmt.zip` | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/tdesmmt.zip | `04db93728ebf994330b0ba4555d397f8f03c29fd8547d9d586219fabe00e8c78` |

## Files used

For each of the modes this library supports (`ECB`, `CBC`, `CFB64`, `OFB`):

| File | What it is |
|---|---|
| `T<mode>vartext.rsp` | Known-answer test: variable plaintext (NIST SP 800-17 Table B.1) |
| `T<mode>invperm.rsp` | Inverse permutation (SP 800-17 Table B.2) |
| `T<mode>varkey.rsp` | Variable key (SP 800-17 Table B.3) |
| `T<mode>permop.rsp` | Permutation operation (SP 800-17 Table B.4) |
| `T<mode>subtab.rsp` | Substitution table (SP 800-17 Table B.5) |
| `T<mode>MMT2.rsp` | Multi-block message test, 2-key TDEA (KEY3 = KEY1) |
| `T<mode>MMT3.rsp` | Multi-block message test, 3-key TDEA |

The known-answer files give one key (`KEYs`) used as K1 = K2 = K3, which
makes TDEA the same as single DES, so the tests run them through both the
DES and TDEA code paths.

Not included: CFB-1, CFB-8, the pipelined (`CFBP`) and interleaved (`CBCI`,
`OFBI`) variants, and the Monte Carlo tests. The library does not implement
those modes.
