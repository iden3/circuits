// AgentDelegationV1 (spec 008, FR-829, FR-830; tasks T016, T017).
//
// Vectors come from testvectorgen/delegation (`go test ./delegation/...`,
// offline). Each failure vector changes one thing in a valid one, and its
// expOut is what a circuit without the failing check would output, so a
// circuit that drops a check produces a witness and fails the test
// (contracts/agent-delegation-v1.md, "How failure vectors are built").
//
// Red run on the stub (T019, 2026-12-07, Node 20.20.2, circom 2.2.2):
// 1 passing, 32 failing. The 6 valid vectors fail on outputs (the stub outputs
// 0); the 25 rejected vectors are accepted (every input name and size matches
// the contract); agent_output_mismatch fails on agentID. The passing test is
// FR-830 signal order, which the stub already declares.
//
// Mutation checks (T028, 2026-12-07; node test/delegation/mutation.js): 23
// mutants, every one killed, none failing to compile; T029 needed no new
// vector. The valid vectors pass under every mutant that leaves outputs alone.
// Rerun on 2026-12-08 after the mandate field claimHash was renamed
// coreClaimHash (new CORE_CLAIM_HASH_PATH_KEY): the same table.
//
// | Check | Mutant | Result |
// |---|---|---|
// | C1 | no_schema: schema not forced | killed by other_schema |
// | C2 | no_subject_location: subject location not forced | killed by subject_in_value |
// | C2 | no_merklize_location: merklize location not forced | killed by root_in_value |
// | C3 | no_signature: signature check removed | killed by bad_signature, other_key |
// | C4 | no_auth_schema: auth claim schema not forced | killed by non_auth_claim |
// | C5 | no_auth_claim_inclusion: auth claim inclusion removed | killed by auth_claim_not_in_tree |
// | C6 | no_rev_root_zero: revocation root not forced 0 | killed by non_genesis_state |
// | C6 | no_roots_root_zero: roots root not forced 0 | killed by non_empty_roots_tree |
// | C7 | no_genesis_id: genesis ID not tied to the state | killed by other_genesis_id |
// | C7 | no_id_checksum: ID checksum not forced | killed by bad_id_checksum |
// | C8 | agent_from_v1: agentID from v_1 instead of the subject | killed by valid_single_hash, valid_list_first, valid_list_last, valid_profile_nonce_zero, valid_max_field_values, valid_jssdk_issued, agent_output_mismatch |
// | C9 | no_auth_nonce_inclusion: nonce opening disabled | killed by auth_nonce_wrong_path, auth_nonce_tampered |
// | C9 | user_is_genesis: userID is the genesis ID, nonce ignored | killed by valid_single_hash, valid_list_first, valid_list_last, valid_max_field_values, valid_jssdk_issued, agent_output_mismatch |
// | C10 | no_claim_hash_inclusion: claim hash opening disabled | killed by claim_hash_wrong_path, claim_hash_tampered |
// | C10 | no_link_nonce_nonzero: link nonce not forced non-zero | killed by zero_link_nonce |
// | C11 | no_single_flag_binary: single flag not forced binary | killed by non_boolean_single_flag |
// | C11 | no_query_hash_inclusion: query hash opening disabled | killed by query_hash_absent, query_hash_wrong_path, single_flag_on_list, index_on_single |
// | C11 | key_always_list: key always the list key | killed by valid_single_hash, single_flag_on_list |
// | C11 | key_always_single: key always the single-item key | killed by valid_list_first, valid_list_last, valid_profile_nonce_zero, valid_max_field_values, valid_jssdk_issued, index_on_single, agent_output_mismatch |
// | C12 | no_expiration_flag: expiration flag not forced | killed by not_expirable |
// | C12 | no_timestamp_range: timestamp not range-checked to 64 bits | killed by timestamp_over_64_bits |
// | C12 | no_expiry: expiry comparison not forced | killed by expired, expires_at_timestamp |
// | C12 | expiry_not_strict: LessThan replaced by LessEqThan | killed by expires_at_timestamp |

import {expect} from "chai";
import {describe} from "mocha";

const path = require("path");
const wasmTester = require("circom_tester").wasm;

const base = "../../testvectorgen/delegation/testdata";

const valid = [
    "valid_single_hash",
    "valid_list_first",
    "valid_list_last",
    "valid_profile_nonce_zero",
    "valid_max_field_values",
    "valid_jssdk_issued",
];

// Each must make calculateWitness throw.
const rejected = [
    // C1, C2
    "other_schema",
    "root_in_value",
    "subject_in_value",
    // C3
    "bad_signature",
    "other_key",
    // C4
    "non_auth_claim",
    // C5
    "auth_claim_not_in_tree",
    // C6
    "non_genesis_state",
    "non_empty_roots_tree",
    // C7
    "other_genesis_id",
    "bad_id_checksum",
    // C9
    "auth_nonce_wrong_path",
    "auth_nonce_tampered",
    // C10
    "claim_hash_wrong_path",
    "claim_hash_tampered",
    "zero_link_nonce",
    // C11
    "query_hash_absent",
    "query_hash_wrong_path",
    "single_flag_on_list",
    "index_on_single",
    "non_boolean_single_flag",
    // C12
    "expired",
    "expires_at_timestamp",
    "not_expirable",
    "timestamp_over_64_bits",
];

// The witness computes, but the outputs differ from the expected ones.
const wrongOutput = [
    // C8
    "agent_output_mismatch",
];

const load = (name: string) => require(`${base}/${name}.json`);

describe("AgentDelegationV1", function () {

    this.timeout(600000);

    let circuit;

    before(async () => {
        // The mutation checks (test/delegation/mutation.js) point these at a
        // mutant copy and its own build directory. AGENT_DELEGATION_PREBUILT=1
        // uses a build made by hand (e.g. circom --O2, which circom_tester
        // cannot pass) instead of compiling.
        circuit = await wasmTester(
            process.env.AGENT_DELEGATION_CIRCUIT
                || path.join(__dirname, "../../circuits", "agentDelegationV1.circom"),
            {
                output: process.env.AGENT_DELEGATION_BUILD || path.join(__dirname, "circuits", "build"),
                recompile: process.env.AGENT_DELEGATION_PREBUILT !== "1",
            },
        );
    });

    after(async () => {
        circuit.release();
    });

    valid.forEach((name) => {
        const {desc, inputs, expOut} = load(name);
        it(desc, async function () {
            const w = await circuit.calculateWitness(inputs, true);
            await circuit.assertOut(w, expOut);
            await circuit.checkConstraints(w);
        });
    });

    rejected.forEach((name) => {
        const {desc, inputs} = load(name);
        it(desc, async function () {
            let error;
            await circuit.calculateWitness(inputs, true).catch((err) => {
                error = err;
            });
            expect(error, `${name}: the circuit accepted it`).to.not.be.undefined;
            expect(error.message).to.include("Assert Failed");
        });
    });

    wrongOutput.forEach((name) => {
        const {desc, inputs, expOut} = load(name);
        it(desc, async function () {
            const w = await circuit.calculateWitness(inputs, true);
            await circuit.checkConstraints(w);
            // The outputs are right once agentID is the mandate's subject (i_1),
            // so the failure below comes from agentID alone.
            await circuit.assertOut(w, {...expOut, agentID: inputs.mandateClaim[1]});
            let error;
            await circuit.assertOut(w, expOut).catch((err) => {
                error = err;
            });
            expect(error, `${name}: outputs matched`).to.not.be.undefined;
        });
    });

    it("FR-830 public signals are agentID, userID, linkID, queryHash, timestamp in that order", async function () {
        await circuit.loadSymbols();
        const order = ["agentID", "userID", "linkID", "queryHash", "timestamp"];
        order.forEach((s, i) => {
            expect(circuit.symbols[`main.${s}`].varIdx, `main.${s}`).to.equal(i + 1);
        });
    });
});
