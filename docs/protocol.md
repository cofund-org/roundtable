# Protocol overview

A founder creates a table on a selected Bitcoin network and invites each participant to a specific seat. The participants authenticate their membership and agree on the network, participant roster, threshold and wallet descriptors. FROST also establishes a shared public key and participant verification shares through distributed key generation. Each participant verifies its recovery material before using the formed FROST wallet.

Wallets use their table secret to find the same relay history and decrypt the relevant artifacts. Within the encrypted payload a member signs its seal with the table member identity. A publisher key signs the outer Nostr relay event. Relays see the outer event metadata. A receiver verifies both layers and validates the artifact against its own history, roster and current table state. Nostr event signatures authenticate communication. Bitcoin spend signatures authorize a transaction under the wallet descriptor.

A proposal fixes the Bitcoin transaction being reviewed. Each participant resolves the previous outputs, checks the destination and change and computes the fee before approval. Incoming partial contributions are independently checked against that proposal. A newly received artifact can advance an eligible proposal, but cannot grant the receiver's approval. The outbox and transaction journal retain work across a reload. After threshold completion, a wallet can broadcast the verified transaction and observe confirmation through its chain backend.

The executable values and bounds are in `crates/roundtable-core`. The negotiation fixtures cover public agreement records, including FROST quorums. Local state, invitations and recovery archives are distinct formats.
