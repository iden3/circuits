pragma circom 2.1.1;

include "../../circuits/lib/utils/idUtils.circom";

// state -> genesis -> identifier -> genesis, the path authV3 compares across
// (circuits/auth/authV3.circom:152) and stateTransition asserts on
// (circuits/lib/stateTransition.circom:50).
template GenesisRoundTrip() {
    signal input typ;
    signal input state;
    signal output id;
    signal output genesis;
    signal output typOut;

    signal cut <== cutState()(state);
    id <== NewID()(typ, cut);

    component split = SplitID();
    split.id <== id;
    genesis <== split.genesis;
    typOut <== split.typ;
    _ <== split.checksum;
}

component main = GenesisRoundTrip();
