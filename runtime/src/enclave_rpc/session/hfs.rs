//! ML-KEM-1024 for Noise hybrid forward secrecy.
use std::sync::Mutex;

use ml_kem::{
    ml_kem_1024::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Decapsulate, Encapsulate, Generate, Key, KeyExport, SharedKey, TryKeyInit,
};
use rand::{
    rngs::{StdRng, SysRng},
    SeedableRng,
};
use snow::{
    params::{BaseChoice, CipherChoice, DHChoice, HashChoice, KemChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
    Builder, Error,
};
use zeroize::Zeroizing;

pub(super) fn builder<'a>() -> Result<Builder<'a>, Error> {
    // snow 0.10 only has a Kyber1024 resolver slot. Use it exclusively with our resolver and
    // the distinct ML-KEM protocol name, which snow hashes into the handshake transcript.
    let params = NoiseParams::new(
        "Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256".to_owned(),
        BaseChoice::Noise,
        "XXhfs".parse()?,
        DHChoice::Curve25519,
        Some(KemChoice::Kyber1024),
        CipherChoice::ChaChaPoly,
        HashChoice::SHA256,
    );
    Ok(Builder::with_resolver(params, Box::new(Resolver)))
}

struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }

    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        match choice {
            KemChoice::Kyber1024 => {
                // Kem::generate cannot return an entropy error. Seed a fresh CSPRNG while
                // resolving each handshake's KEM, when setup can still fail.
                let rng = StdRng::try_from_rng(&mut SysRng).ok()?;
                Some(Box::new(MlKem1024 {
                    rng: Mutex::new(rng),
                    private: None,
                    public: Default::default(),
                }))
            }
        }
    }
}

struct MlKem1024 {
    // Kem is Sync and encapsulate takes a shared reference.
    rng: Mutex<StdRng>,
    private: Option<DecapsulationKey>,
    public: Key<EncapsulationKey>,
}

impl Kem for MlKem1024 {
    fn name(&self) -> &'static str {
        "MLKEM1024"
    }

    fn pub_len(&self) -> usize {
        self.public.len()
    }

    fn ciphertext_len(&self) -> usize {
        size_of::<Ciphertext>()
    }

    fn shared_secret_len(&self) -> usize {
        size_of::<SharedKey>()
    }

    fn generate(&mut self, _rng: &mut dyn Random) {
        let private = DecapsulationKey::generate_from_rng(self.rng.get_mut().unwrap());
        self.public = private.encapsulation_key().to_bytes();
        self.private = Some(private);
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn encapsulate(
        &self,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(usize, usize), Error> {
        let public = EncapsulationKey::new_from_slice(pubkey).map_err(|_| Error::Kem)?;
        let (ciphertext, secret) = public.encapsulate_with_rng(&mut *self.rng.lock().unwrap());
        let secret = Zeroizing::new(secret);
        shared_secret_out.copy_from_slice(&secret);
        ciphertext_out.copy_from_slice(&ciphertext);
        Ok((secret.len(), ciphertext.len()))
    }

    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<usize, Error> {
        let private = self.private.as_ref().ok_or(Error::Kem)?;
        let secret = Zeroizing::new(
            private
                .decapsulate_slice(ciphertext)
                .map_err(|_| Error::Kem)?,
        );
        shared_secret_out.copy_from_slice(&secret);
        Ok(secret.len())
    }
}
