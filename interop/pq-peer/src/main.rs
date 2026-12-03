use aws_lc_rs::{
    digest::{SHA256, digest},
    kem::{EncapsulationKey, ML_KEM_768},
    signature::{KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};

const TEST_MESSAGE: &[u8] = b"Artisan Relay primitive interoperability test";

#[derive(Deserialize)]
struct Input {
    kem_public: Vec<u8>,
    signature_public: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Serialize)]
struct Output {
    ciphertext: Vec<u8>,
    secret_digest: Vec<u8>,
    signature_public: Vec<u8>,
    signature: Vec<u8>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input: Input = serde_json::from_reader(std::io::stdin().lock())?;
    UnparsedPublicKey::new(&ML_DSA_65, input.signature_public)
        .verify(TEST_MESSAGE, &input.signature)?;

    let (ciphertext, shared_secret) =
        EncapsulationKey::new(&ML_KEM_768, &input.kem_public)?.encapsulate()?;
    let identity = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let signature_len = identity.sign(TEST_MESSAGE, &mut signature)?;
    signature.truncate(signature_len);
    serde_json::to_writer(
        std::io::stdout().lock(),
        &Output {
            ciphertext: ciphertext.as_ref().to_vec(),
            secret_digest: digest(&SHA256, shared_secret.as_ref()).as_ref().to_vec(),
            signature_public: identity.public_key().as_ref().to_vec(),
            signature,
        },
    )?;
    Ok(())
}
