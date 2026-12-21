//! The four-byte tunnel ID is outside the 1024-byte transform.
use crate::Error;
use ghosts_i2p_crypto::{modern::rng::random_array, symmetric::aes::*};
use zeroize::Zeroizing;
pub type Cell = [u8; 1024];
pub struct Layer {
    key: Zeroizing<[u8; 32]>,
    iv: Zeroizing<[u8; 32]>,
}
impl Layer {
    pub fn generate() -> Result<Self, Error> {
        let random = || {
            random_array()
                .map(Zeroizing::new)
                .map_err(|_| Error::Entropy)
        };
        Self::new(random()?, random()?)
    }
    pub fn new(key: Zeroizing<[u8; 32]>, iv: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        if *key == *iv || *key == [0; 32] || *iv == [0; 32] {
            return Err(Error::Key);
        }
        Ok(Self { key, iv })
    }
    pub fn encrypt(&self, cell: &mut Cell) {
        let (head, body) = cell.split_first_chunk_mut::<16>().expect("fixed IV");
        aes256_ecb_encrypt(&self.iv, head);
        aes256_cbc_encrypt(&self.key, head, body).expect("63 complete blocks");
        aes256_ecb_encrypt(&self.iv, head);
    }
    pub fn decrypt(&self, cell: &mut Cell) {
        let (head, body) = cell.split_first_chunk_mut::<16>().expect("fixed IV");
        aes256_ecb_decrypt(&self.iv, head);
        aes256_cbc_decrypt(&self.key, head, body).expect("63 complete blocks");
        aes256_ecb_decrypt(&self.iv, head);
    }
}

/// Per-layer bounded IV history. Do not evict live entries and thereby
/// allow old cells to be replayed under the same keys.
pub(crate) struct ReplayGuard {
    limit: usize,
    seen: std::collections::BTreeSet<[u8; 16]>,
}
impl ReplayGuard {
    pub(crate) fn new(limit: usize) -> Result<Self, Error> {
        if !(1..=1_048_576).contains(&limit) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            limit,
            seen: std::collections::BTreeSet::new(),
        })
    }
    pub(crate) fn accept(&mut self, cell: &Cell) -> Result<(), Error> {
        let iv: [u8; 16] = cell[..16].try_into().expect("cell IV");
        if self.seen.len() >= self.limit {
            return Err(Error::Capacity);
        }
        if !self.seen.insert(iv) {
            return Err(Error::Replay);
        }
        Ok(())
    }
}
