module test

go 1.18

require (
	github.com/iden3/go-iden3-core/v2 v2.1.0
	github.com/iden3/go-iden3-crypto v0.0.16
	github.com/iden3/go-merkletree-sql/bls12381/v2 v2.0.0
	github.com/iden3/go-merkletree-sql/v2 v2.0.6
	github.com/iden3/go-schema-processor/v2 v2.3.3
	github.com/stretchr/testify v1.10.0
)

require github.com/iden3/go-iden3-crypto/v2 v2.0.0

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/dchest/blake512 v1.0.0 // indirect
	github.com/ethereum/go-ethereum v1.13.15
	github.com/holiman/uint256 v1.2.4 // indirect
	github.com/mr-tron/base58 v1.2.0 // indirect
	github.com/piprate/json-gold v0.5.1-0.20230111113000-6ddbe6e6f19f // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/pquerna/cachecontrol v0.2.0 // indirect
	golang.org/x/crypto v0.32.0 // indirect
	golang.org/x/sys v0.29.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// TEMPORARY. The BLS12-381 support lives on the local, unpublished
// feat/bls12381 branches of these four modules. Drop these replaces, and pin
// published versions above, once the branches are published.
replace github.com/iden3/go-iden3-core/v2 => /home/david/dev/iden3/go-iden3-core

replace github.com/iden3/go-iden3-crypto/v2 => /home/david/dev/iden3/go-iden3-crypto

replace github.com/iden3/go-merkletree-sql/v2 => /home/david/dev/iden3/go-merkletree-sql

replace github.com/iden3/go-merkletree-sql/bls12381/v2 => /home/david/dev/iden3/go-merkletree-sql/bls12381
