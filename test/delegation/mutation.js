// Mutation checks for AgentDelegationV1 (spec 008, constitution Principle V;
// tasks T028, T029).
//
// Each mutant removes or weakens one check of circuits/delegation/
// agentDelegationV1.circom. The harness writes the mutant under the
// git-ignored build/mutants/<name>/, with includes made absolute, compiles it
// through test/delegation/agentDelegationV1.test.ts (AGENT_DELEGATION_CIRCUIT,
// AGENT_DELEGATION_BUILD), and records which tests fail. A mutant is killed
// when at least one test fails and the circuit compiled; a compile failure is
// reported as such, never as a kill. Mutants run one after another.
//
// Run from the repo root, with Node 20 and circom on PATH:
//   node test/delegation/mutation.js [mutant-name ...]

const fs = require("fs");
const path = require("path");
const {spawnSync} = require("child_process");

const root = path.resolve(__dirname, "../..");
const template = path.join(root, "circuits/delegation/agentDelegationV1.circom");
const vectors = path.join(root, "testvectorgen/delegation/testdata");

// [name, check, what it does, regex (applied once), replacement]
const SMT = (key) => new RegExp(`enabled <== one,(\\s+root <== mandateRoot,\\s+siblings <== \\w+,(?:\\s+\\w+ <== 0,){3}\\s+key <== ${key},)`);
const mutants = [
    ["no_schema", "C1", "schema not forced", /ForceEqualIfEnabled\(\)\(one, \[header\.schema, MANDATE_SCHEMA_HASH\]\);/, ""],
    ["no_subject_location", "C2", "subject location not forced", /ForceEqualIfEnabled\(\)\(one, \[subjectLocation, 2\]\);/, ""],
    ["no_merklize_location", "C2", "merklize location not forced", /ForceEqualIfEnabled\(\)\(one, \[merklizeLocation, 1\]\);/, ""],
    ["no_signature", "C3", "signature check removed", /verifyClaimSignature\(\)\([^;]*\);/, ""],
    ["no_auth_schema", "C4", "auth claim schema not forced", /verifyCredentialSchema\(\)\(one, authHeader\.schema, AUTH_CLAIM_SCHEMA_HASH\);/, ""],
    ["no_auth_claim_inclusion", "C5", "auth claim inclusion removed", /checkClaimExists\(issuerLevels\)\([^;]*\);/, ""],
    ["no_rev_root_zero", "C6", "revocation root not forced 0", /ForceEqualIfEnabled\(\)\(one, \[issuerRevTreeRoot, 0\]\);/, ""],
    ["no_roots_root_zero", "C6", "roots root not forced 0", /ForceEqualIfEnabled\(\)\(one, \[issuerRootsTreeRoot, 0\]\);/, ""],
    ["no_genesis_id", "C7", "genesis ID not tied to the state", /ForceEqualIfEnabled\(\)\(one, \[idParts\.genesis, stateGenesis\]\);/, ""],
    ["no_id_checksum", "C7", "ID checksum not forced", /ForceEqualIfEnabled\(\)\(one, \[idParts\.checksum, checksum\]\);/, ""],
    ["agent_from_v1", "C8", "agentID from v_1 instead of the subject", /agentID <== getClaimSubjectOtherIden\(\)\(mandateClaim, header\.claimFlags\);/, "agentID <== mandateClaim[5]; _ <== header.claimFlags;"],
    ["no_auth_nonce_inclusion", "C9", "nonce opening disabled", SMT("AUTHORIZATION_PROFILE_NONCE_PATH_KEY"), "enabled <== 0,$1"],
    ["user_is_genesis", "C9", "userID is the genesis ID, nonce ignored", /userID <== SelectProfile\(\)\(userGenesisID, authorizationProfileNonce\);/, "userID <== userGenesisID;"],
    ["no_claim_hash_inclusion", "C10", "claim hash opening disabled", SMT("CORE_CLAIM_HASH_PATH_KEY"), "enabled <== 0,$1"],
    ["no_link_nonce_nonzero", "C10", "link nonce not forced non-zero", /ForceEqualIfEnabled\(\)\(one, \[linkNonceIsZero, 0\]\);/, ""],
    ["no_single_flag_binary", "C11", "single flag not forced binary", /queryHashSingle \* \(queryHashSingle - 1\) === 0;/, ""],
    ["no_query_hash_inclusion", "C11", "query hash opening disabled", SMT("queryHashKey"), "enabled <== 0,$1"],
    ["key_always_list", "C11", "key always the list key", /Mux1\(\)\(\[listKey, SINGLE_QUERY_HASH_PATH_KEY\], queryHashSingle\);/, "listKey + 0 * queryHashSingle;"],
    ["key_always_single", "C11", "key always the single-item key", /Mux1\(\)\(\[listKey, SINGLE_QUERY_HASH_PATH_KEY\], queryHashSingle\);/, "SINGLE_QUERY_HASH_PATH_KEY + 0 * listKey + 0 * queryHashSingle;"],
    ["no_expiration_flag", "C12", "expiration flag not forced", /ForceEqualIfEnabled\(\)\(one, \[header\.claimFlags\[3\], 1\]\);/, ""],
    ["no_timestamp_range", "C12", "timestamp not range-checked to 64 bits", /_ <== Num2Bits\(64\)\(timestamp\);/, ""],
    ["no_expiry", "C12", "expiry comparison not forced", /ForceEqualIfEnabled\(\)\(one, \[notExpired, 1\]\);/, ""],
    ["expiry_not_strict", "C12", "LessThan replaced by LessEqThan", /LessThan\(64\)\(\[timestamp, expiration\]\)/, "LessEqThan(64)([timestamp, expiration])"],
];

function caseNames() {
    const byDesc = {};
    for (const f of fs.readdirSync(vectors)) {
        if (f.endsWith(".json")) {
            byDesc[JSON.parse(fs.readFileSync(path.join(vectors, f))).desc] = f.replace(/\.json$/, "");
        }
    }
    return byDesc;
}

function writeMutant(name, re, replacement) {
    const src = fs.readFileSync(template, "utf8");
    const matches = src.match(new RegExp(re.source, "g")) || [];
    if (matches.length !== 1) {
        throw new Error(`${name}: pattern matches ${matches.length} times`);
    }
    const dir = path.join(root, "build/mutants", name);
    fs.rmSync(dir, {recursive: true, force: true});
    fs.mkdirSync(dir, {recursive: true});
    const abs = (inc) => path.resolve(path.dirname(template), inc);
    const mutated = src
        .replace(re, replacement)
        .replace(/include "([^"]+)";/g, (_, inc) => `include "${abs(inc)}";`);
    if (mutated === src) {
        throw new Error(`${name}: no change`);
    }
    fs.writeFileSync(path.join(dir, "template.circom"), mutated);
    const main = fs.readFileSync(path.join(root, "circuits/agentDelegationV1.circom"), "utf8")
        .replace(/include "[^"]+";/, `include "template.circom";`);
    fs.writeFileSync(path.join(dir, "agentDelegationV1.circom"), main);
    return dir;
}

function run(dir) {
    const report = path.join(dir, "mocha.json");
    spawnSync(path.join(root, "node_modules/.bin/mocha"), [
        "--timeout", "5000", "-r", "ts-node/register",
        "test/delegation/agentDelegationV1.test.ts",
        "--reporter", "json", "--reporter-option", `output=${report}`,
    ], {
        cwd: root,
        env: {
            ...process.env,
            AGENT_DELEGATION_CIRCUIT: path.join(dir, "agentDelegationV1.circom"),
            AGENT_DELEGATION_BUILD: path.join(dir, "build"),
        },
        stdio: ["ignore", "ignore", "inherit"],
    });
    return JSON.parse(fs.readFileSync(report, "utf8"));
}

const only = process.argv.slice(2);
const names = caseNames();
const rows = [];
let survivors = 0;
for (const [name, check, what, re, replacement] of mutants) {
    if (only.length && !only.includes(name)) continue;
    const dir = writeMutant(name, re, replacement);
    const r = run(dir);
    const hook = r.failures.find((f) => f.title.includes("hook"));
    const failing = r.failures.map((f) => names[f.title] || f.title);
    let verdict;
    if (hook) {
        verdict = `COMPILE/HOOK FAILURE: ${hook.err.message.split("\n")[0]}`;
        survivors++;
    } else if (failing.length === 0) {
        verdict = "SURVIVED";
        survivors++;
    } else {
        verdict = `killed by ${failing.join(", ")}`;
    }
    const row = `| ${check} | ${name}: ${what} | ${verdict} |`;
    console.log(row);
    rows.push(row);
}
console.log("\n| Check | Mutant | Result |\n|---|---|---|\n" + rows.join("\n"));
console.log(`\n${rows.length} mutants, ${survivors} not killed`);
process.exit(survivors === 0 ? 0 : 1);
