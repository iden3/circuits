pragma circom 2.1.1;

include "../../circuits/lib/stateTransition.circom";

component main {public [userID,oldUserState,newUserState,isOldStateGenesis]} = StateTransitionV4(32);
