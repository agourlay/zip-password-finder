#[cfg(target_arch = "x86_64")]
mod avx512;

use sha1::block_api::compress;
use sha1::{Digest, Sha1};

const ITERATIONS: u32 = 1000;
const BLOCK_LEN: usize = 64;
const DIGEST_LEN: usize = 20;
const INITIAL_STATE: State = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

type State = [u32; 5];

/// How many passwords [`VerifierKdf::derive`] is best given at a time.
pub const BATCH_SIZE: usize = 16;

/// Derives only the 2-byte WinZip-AES password verifier (the last two bytes of
/// the PBKDF2-HMAC-SHA1 derived key).
///
/// PBKDF2 output blocks are computed independently, and the verifier always sits
/// in the final block, so only that block needs the full 1000-iteration
/// derivation, instead of 2, 3 or 4 SHA-1 blocks for AES-128/192/256.
///
/// This is the whole cost of a candidate, so it drives the SHA-1 compression
/// function directly: past the first iteration every message has the same size
/// and fits in one block, and a generic HMAC spends as much time buffering and
/// padding as hashing.
pub struct VerifierKdf {
    /// Salt followed by the index of the last PBKDF2 block, already padded
    first_block: [u8; BLOCK_LEN],
    /// Offset of the verifier within the last PBKDF2 block
    offset: usize,
}

/// The state of a derivation after its first iteration.
#[derive(Clone, Copy, Default)]
struct Started {
    inner: State,
    outer: State,
    u: State,
}

impl VerifierKdf {
    /// The derived key is `encryption key | HMAC key | verifier`, and the salt is
    /// half as long as either key.
    pub fn new(salt: &[u8], derived_key_len: usize) -> Self {
        let block_index = derived_key_len.div_ceil(DIGEST_LEN);
        let message = [salt, &(block_index as u32).to_be_bytes()].concat();
        Self {
            first_block: padded_block(&message),
            offset: (derived_key_len - 2) - (block_index - 1) * DIGEST_LEN,
        }
    }

    /// Call `on_verifier` with the index and the verifier of each password.
    pub fn derive(&self, passwords: &[Vec<u8>], mut on_verifier: impl FnMut(usize, [u8; 2])) {
        #[allow(unused_mut)]
        let mut done = 0;
        #[cfg(target_arch = "x86_64")]
        if avx512::is_available() {
            let (batches, _) = passwords.as_chunks::<{ avx512::LANES }>();
            for batch in batches {
                let started = batch.each_ref().map(|password| self.start(password));
                // SAFETY: AVX-512 support was just checked
                let results = unsafe {
                    avx512::iterate(
                        &started.map(|s| s.inner),
                        &started.map(|s| s.outer),
                        &started.map(|s| s.u),
                    )
                };
                for t in results {
                    on_verifier(done, self.verifier(&t));
                    done += 1;
                }
            }
        }
        for (index, password) in passwords.iter().enumerate().skip(done) {
            on_verifier(index, self.verifier(&iterate(self.start(password))));
        }
    }

    fn start(&self, password: &[u8]) -> Started {
        let (inner, outer) = hmac_states(password);
        let mut digest = inner;
        compress(&mut digest, &[self.first_block]);
        let mut block = padded_block(&[0; DIGEST_LEN]);
        write_state(&mut block, &digest);
        let mut u = outer;
        compress(&mut u, &[block]);
        Started { inner, outer, u }
    }

    fn verifier(&self, t: &State) -> [u8; 2] {
        let mut last_block = [0; BLOCK_LEN];
        write_state(&mut last_block, t);
        [last_block[self.offset], last_block[self.offset + 1]]
    }
}

/// T = U_1 ^ U_2 ^ ... ^ U_c
fn iterate(
    Started {
        inner,
        outer,
        mut u,
    }: Started,
) -> State {
    let mut t = u;
    let mut block = padded_block(&[0; DIGEST_LEN]);
    for _ in 1..ITERATIONS {
        for start in [inner, outer] {
            write_state(&mut block, &u);
            u = start;
            compress(&mut u, std::slice::from_ref(&block));
        }
        for (t, u) in t.iter_mut().zip(u) {
            *t ^= u;
        }
    }
    t
}

/// SHA-1 states after the first block of the inner and outer hashes, which only
/// depends on the key.
fn hmac_states(key: &[u8]) -> (State, State) {
    let mut key_block = [0; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        key_block[..DIGEST_LEN].copy_from_slice(&Sha1::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let start = |pad: u8| {
        let mut state = INITIAL_STATE;
        compress(&mut state, &[key_block.map(|byte| byte ^ pad)]);
        state
    };
    (start(0x36), start(0x5c))
}

/// The final block of a hash whose first block was the HMAC key.
fn padded_block(message: &[u8]) -> [u8; BLOCK_LEN] {
    let mut block = [0; BLOCK_LEN];
    block[..message.len()].copy_from_slice(message);
    block[message.len()] = 0x80;
    let bits = 8 * (BLOCK_LEN + message.len()) as u64;
    block[BLOCK_LEN - 8..].copy_from_slice(&bits.to_be_bytes());
    block
}

fn write_state(block: &mut [u8; BLOCK_LEN], state: &State) {
    for (bytes, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::Hmac;

    #[test]
    fn matches_the_tail_of_the_full_derivation() {
        // Lengths around the block size, above which the key is hashed first.
        // The count covers full batches and a remainder.
        let passwords: Vec<Vec<u8>> = (0..2 * BATCH_SIZE + 5)
            .map(|i| vec![b'a' + i as u8 % 26; [3, 0, 8, 63, 64, 65, 130][i % 7]])
            .collect();
        for aes_key_len in [16, 24, 32] {
            let salt = &b"0123456789abcdef"[..aes_key_len / 2];
            let mut full = vec![0; 2 * aes_key_len + 2];
            let kdf = VerifierKdf::new(salt, full.len());
            let mut indices = Vec::new();
            kdf.derive(&passwords, |index, verifier| {
                let password = &passwords[index];
                pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, ITERATIONS, &mut full).unwrap();
                assert_eq!(verifier, full[2 * aes_key_len..], "password {index}");
                // whatever the CPU running the tests supports
                assert_eq!(verifier, kdf.verifier(&iterate(kdf.start(password))));
                indices.push(index);
            });
            assert_eq!(indices, (0..passwords.len()).collect::<Vec<_>>());
        }
    }
}
