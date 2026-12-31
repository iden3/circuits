pragma circom 2.1.1;

include "../../circuits/auth/authV4.circom";

component main {public [challenge, gistRoot]} = AuthV4(32,32);
