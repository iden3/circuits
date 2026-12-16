const path = require("path");
const tester = require("circom_tester").wasm;
import { expect } from "chai";

export {};

const circuitsDir = path.join(__dirname, "..", "circuits");

describe("idUtils: genesis round-trip through NewID and SplitID", function () {
    this.timeout(300000);

    let bn: any, bls: any;

    before(async () => {
        bn = await tester(path.join(circuitsDir, "idUtils_genesisRoundTrip.circom"), { prime: "bn128" });
        bls = await tester(path.join(circuitsDir, "idUtils_genesisRoundTrip.circom"), { prime: "bls12381" });
    });

    it("reproduces a Go-generated genesis identifier on bn128", async () => {
        const v = require("../../testvectorgen/auth/testdata/userID_genesis.json");
        const id = BigInt(v.inputs.genesisID);
        const w = await bn.calculateWitness({ typ: (id & 0xffffn).toString(), state: BigInt(v.inputs.state).toString() });
        await bn.checkConstraints(w);
        await bn.assertOut(w, { id: id.toString(), genesis: ((id >> 16n) & ((1n << 216n) - 1n)).toString(), typOut: (id & 0xffffn).toString() });
    });

    it("carries a 215-bit genesis through NewID and SplitID on bls12381", async () => {
        const typ = 0x1201n;                       // the fixture's type bytes, not an invented value
        const state = (1n << 254n) + 0x0123456789abcdefn;
        const genesis = state >> 40n;
        expect(genesis >= 1n << 214n, "the genesis must need 215 bits").to.equal(true);
        const w = await bls.calculateWitness({ typ: typ.toString(), state: state.toString() });
        await bls.checkConstraints(w);
        await bls.assertOut(w, { genesis: genesis.toString(), typOut: typ.toString() });
    });
});
