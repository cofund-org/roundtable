//! Chain identity authenticated by a Roundtable invitation and every member.

/// Exact chain, including custom Signets that share Bitcoin's address encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    /// Bitcoin mainnet.
    Bitcoin,
    /// Legacy public testnet.
    Testnet,
    /// Default public Signet.
    Signet,
    /// Local regression-test chain.
    Regtest,
    /// Public testnet generation four.
    Testnet4,
    /// Mutinynet's custom Signet chain.
    Mutinynet,
    /// Shrincsnet's custom Signet chain, with P2MR and SHRINCS active.
    Shrincsnet,
}

impl Network {
    /// Exact formation binding, including the consensus challenge for Signets.
    /// Constants follow Bitcoin Core v31 chainparams and Mutinynet's published
    /// bitcoin.conf challenge (https://faucet.mutinynet.com/).
    pub fn negotiation_chain(self) -> Chain {
        use bitcoin::{hashes::Hash, hex::FromHex};
        let mut genesis = bitcoin::blockdata::constants::genesis_block(self.bitcoin())
            .block_hash()
            .to_byte_array();
        genesis.reverse();
        let challenge = match self {
            Self::Signet => "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae",
            Self::Mutinynet => "512102f7561d208dd9ae99bf497273e16f389bdbd6c4742ddb8e6b216e64fa2928ad8f51ae",
            Self::Shrincsnet => "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae",
            _ => "",
        };
        Chain {
            network: match self {
                Self::Bitcoin => 0,
                Self::Testnet => 1,
                Self::Signet | Self::Mutinynet | Self::Shrincsnet => 2,
                Self::Regtest => 3,
                Self::Testnet4 => 4,
            },
            genesis,
            signet_challenge: Vec::from_hex(challenge).expect("constant challenge"),
        }
    }
    /// Recognize only exact chain configurations implemented by this application.
    pub fn from_negotiation_chain(chain: &Chain) -> Option<Self> {
        [
            Self::Bitcoin,
            Self::Testnet,
            Self::Signet,
            Self::Regtest,
            Self::Testnet4,
            Self::Mutinynet,
            Self::Shrincsnet,
        ]
        .into_iter()
        .find(|n| n.negotiation_chain() == *chain)
    }
    /// Network used for address, descriptor, and key encoding by rust-bitcoin.
    /// This intentionally loses custom-chain identity; never use it for authorization.
    #[must_use]
    pub const fn bitcoin(self) -> bitcoin::Network {
        match self {
            Self::Bitcoin => bitcoin::Network::Bitcoin,
            Self::Testnet => bitcoin::Network::Testnet,
            Self::Signet | Self::Mutinynet | Self::Shrincsnet => bitcoin::Network::Signet,
            Self::Regtest => bitcoin::Network::Regtest,
            Self::Testnet4 => bitcoin::Network::Testnet4,
        }
    }
}

impl From<bitcoin::Network> for Network {
    fn from(value: bitcoin::Network) -> Self {
        match value {
            bitcoin::Network::Bitcoin => Self::Bitcoin,
            bitcoin::Network::Testnet => Self::Testnet,
            bitcoin::Network::Signet => Self::Signet,
            bitcoin::Network::Regtest => Self::Regtest,
            bitcoin::Network::Testnet4 => Self::Testnet4,
        }
    }
}

/// Exact network/genesis/challenge binding; genesis bytes use displayed hash order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chain {
    /// Mainnet=0, testnet3=1, Signet=2, regtest=3, testnet4=4.
    pub network: u8,
    /// The decoded conventional displayed genesis hash.
    pub genesis: [u8; 32],
    /// Exact custom/default Signet challenge; empty on other networks.
    pub signet_challenge: Vec<u8>,
}
