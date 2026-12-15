# Poseidon constants provenance

- Source: https://github.com/mdehoog/poseidon, `constants/bn254.go` and `constants/bls12_381.go`
- Pinned commit: `ba6c393a580244523ff5738c05a522b9d464c64a`
- Fetched from `https://raw.githubusercontent.com/mdehoog/poseidon/ba6c393a580244523ff5738c05a522b9d464c64a/constants/<file>`

| File | sha256 |
| --- | --- |
| `bn254.go` | `4a578d245cd66df44ee25e4f96335afbb4d7d2f183ad6fd1cf822d3072661183` |
| `bls12_381.go` | `5209db6e25af4e4b4906adf5edcb41479b219bcf2f37bfe539c8886c9d607a16` |

Licence: Apache-2.0 (full text in `LICENSE.apache-2.0` beside this file). Apache-2.0 is one-way compatible with this repository's
GPL-3.0: Apache-2.0 code may be included in a GPL-3.0 work, not the reverse.

The files are data only; they are parsed as text by `scripts/gen-poseidon-constants.js`
and never compiled or run. The BN254 file is used to prove the extraction is
faithful (it must reproduce `circomlibjs/src/poseidon_constants_opt.json`
value-for-value); the BLS12-381 file produces
`test/host/constants/poseidon_bls12381.json`.
