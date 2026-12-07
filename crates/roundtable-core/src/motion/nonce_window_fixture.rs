#[cfg(test)]
pub(crate) fn fixture() -> Descriptor {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    Descriptor {
        scope: Scope {
            wallet: [1; 32],
            configuration: [2; 32],
            owner: SecretKey::from_slice(&[3; 32])
                .unwrap()
                .x_only_public_key(&Secp256k1::new())
                .0
                .serialize(),
            proposer: 0,
            scheme: Scheme::Frost,
        },
        installation: [4; 32],
        generation: 1,
        salt: [5; 32],
        count: 32,
    }
}
