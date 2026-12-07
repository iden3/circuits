pragma circom 2.1.5;

include "delegation/agentDelegationV1.circom";

/*
 public signals, in order (spec 008 FR-830):
 agentID - the mandate's subject: the agent the user delegated to
 userID - the user's DID: the profile of the mandate's genesis issuer with the authorization profile nonce
 linkID - Poseidon(claimHash, linkNonce) of the delegated credential; equals credentialAtomicQueryV3's linkID
 queryHash - hash of the query this proof covers (verifierID = nullifierSessionID = 0)
 timestamp - the proofs' shared timestamp
*/
component main {public [queryHash, timestamp]} = AgentDelegationV1(8, 32); // issuerLevels, mandateLevels
