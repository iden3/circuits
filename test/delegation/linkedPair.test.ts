// Linked pairs: credentialAtomicQueryV3 + AgentDelegationV1 (spec 008, FR-832,
// FR-833; US3 scenarios 1 and 6; task T018).
//
// Each pair file (testvectorgen/delegation/testdata/linked/<pair>.json, format in
// contracts/agent-delegation-v1.md, "Linked pairs") holds V3 inputs and
// AgentDelegationV1 inputs made with the same link nonce and timestamp. The
// verifier links the two proofs by linkID and userID, and recomputes the query
// hash from V3's public signals; this test does the same over the witnesses.
//
// Query hash cross-check (T031, FR-806, FR-839, 2026-12-07): js-sdk 1.47.0
// calculateQueryHashV3(values as requested, unpadded; merklized = 1;
// verifierID = nullifierSessionID = 0) equals the mandate's queryHash in the
// eq, in, sd, noop, between and exists pairs (agent-passport-spec,
// specs/008-agent-action-delegation/tools/jssdk-query-hash-check.js).
//
// Full Groth16 proofs (T034, 2026-12-07; agent-passport-spec,
// specs/008-agent-action-delegation/tools/prove-linked-pairs.js):
// all 16 pairs prove and verify, V3 with the production ceremony zkeys
// (credentialAtomicQueryV3, credentialAtomicQueryV3-16-16-64) and wasm compiled
// from this repo with circom --O2 (the ceremony's build: 60,071 wires; the
// default --O1 wasm gives 114,904 and does not fit the zkey), AgentDelegationV1
// with the development keys. linkID equal in the 14 linked pairs and different
// in the 2 negative ones; userID and timestamp equal in all 16. Rerun with the
// same outcome on 2026-12-08, after the mandate field claimHash was renamed
// coreClaimHash (new CORE_CLAIM_HASH_PATH_KEY, new development keys).

import {expect} from "chai";
import {describe} from "mocha";

const path = require("path");
const wasmTester = require("circom_tester").wasm;
const buildPoseidon = require("circomlibjs").buildPoseidonOpt;

const base = "../../testvectorgen/delegation/testdata/linked";

const linked = [
    "noop", "eq", "lt", "gt", "in", "nin", "ne", "lte", "gte",
    "between", "nonbetween", "exists", "sd",
    "eq_16_16_64",
];
const unlinked = [
    "negative_other_credential",
    "negative_other_link_nonce",
];

const load = (name: string) => require(`${base}/${name}.json`);

// circuits/lib/utils/spongeHash.circom, SpongeHash(n, 6).
function spongeHash(poseidon, values: bigint[]): bigint {
    const F = poseidon.F;
    const frame = 6;
    const at = (i: number) => (i < values.length ? values[i] : 0n);
    let h = F.toObject(poseidon([0, 1, 2, 3, 4, 5].map(at)));
    for (let i = frame; i < values.length; i += frame - 1) {
        h = F.toObject(poseidon([h, at(i), at(i + 1), at(i + 2), at(i + 3), at(i + 4)]));
    }
    return h;
}

// circuits/lib/utils/queryHash.circom with verifierID = nullifierSessionID = 0
// (FR-833: the verifier computes it from V3's public signals).
function queryHashV3(poseidon, v3: any, merklized: bigint): bigint {
    const F = poseidon.F;
    const values = v3.value.map((x: string) => BigInt(x));
    const first = F.toObject(poseidon([
        BigInt(v3.claimSchema), BigInt(v3.slotIndex), BigInt(v3.operator),
        BigInt(v3.claimPathKey), merklized, spongeHash(poseidon, values),
    ]));
    return F.toObject(poseidon([
        first, BigInt(v3.valueArraySize), BigInt(v3.isRevocationChecked), 0n, 0n, 0n,
    ]));
}

describe("AgentDelegationV1 linked pairs", function () {

    this.timeout(1800000);

    // Its own directory: mocha runs files in parallel, and agentDelegationV1.test.ts
    // compiles agentDelegationV1.circom into circuits/build.
    const out = path.join(__dirname, "circuits", "build", "linked");
    const circuits: Record<string, any> = {};
    let poseidon;

    before(async () => {
        poseidon = await buildPoseidon();
        for (const name of ["agentDelegationV1", "credentialAtomicQueryV3", "credentialAtomicQueryV3-16-16-64"]) {
            circuits[name] = await wasmTester(
                path.join(__dirname, "../../circuits", `${name}.circom`),
                {output: out, recompile: true},
            );
            await circuits[name].loadSymbols();
        }
    });

    after(async () => {
        for (const c of Object.values(circuits)) {
            c.release();
        }
    });

    const signal = (c, w, name: string): bigint => BigInt(w[c.symbols[`main.${name}`].varIdx]);

    async function witnesses(pair) {
        const v3 = circuits[pair.v3Circuit];
        expect(v3, `unknown v3Circuit ${pair.v3Circuit}`).to.not.be.undefined;
        const del = circuits["agentDelegationV1"];
        const wv = await v3.calculateWitness(pair.inputs.v3, true);
        await v3.checkConstraints(wv);
        const wd = await del.calculateWitness(pair.inputs.delegation, true);
        await del.checkConstraints(wd);
        await del.assertOut(wd, pair.expOut);
        return {
            v3: {
                userID: signal(v3, wv, "userID"),
                linkID: signal(v3, wv, "linkID"),
                merklized: signal(v3, wv, "merklized"),
                timestamp: signal(v3, wv, "timestamp"),
            },
            del: {
                userID: signal(del, wd, "userID"),
                linkID: signal(del, wd, "linkID"),
                queryHash: signal(del, wd, "queryHash"),
                timestamp: signal(del, wd, "timestamp"),
            },
        };
    }

    linked.forEach((name) => {
        it(`FR-832 FR-833 scenario 1: ${name}`, async function () {
            const pair = load(name);
            expect(pair.linked).to.equal(true);
            const {v3, del} = await witnesses(pair);
            expect(del.linkID, "linkID").to.equal(v3.linkID);
            expect(del.linkID, "linkID non-zero").to.not.equal(0n);
            expect(del.userID, "userID").to.equal(v3.userID);
            expect(del.timestamp, "timestamp").to.equal(v3.timestamp);
            expect(del.queryHash, "queryHash from V3's public signals")
                .to.equal(queryHashV3(poseidon, pair.inputs.v3, v3.merklized));
        });
    });

    unlinked.forEach((name) => {
        it(`FR-832 scenario 6: ${name}`, async function () {
            const pair = load(name);
            expect(pair.linked).to.equal(false);
            const {v3, del} = await witnesses(pair);
            expect(del.linkID, "linkID must differ").to.not.equal(v3.linkID);
            // Everything else still matches, so linkID alone tells them apart.
            expect(del.userID, "userID").to.equal(v3.userID);
            expect(del.queryHash, "queryHash")
                .to.equal(queryHashV3(poseidon, pair.inputs.v3, v3.merklized));
        });
    });
});
