//! SHA-1 over 16 independent messages at once.
use super::{BLOCK_LEN, DIGEST_LEN, ITERATIONS, State};
use std::arch::x86_64::*;

pub const LANES: usize = 16;

/// Bit length of an HMAC message made of the key block and a digest
const DIGEST_MESSAGE_BITS: u32 = 8 * (BLOCK_LEN + DIGEST_LEN) as u32;

/// One state per lane, transposed: `LaneState[word]` holds that word of every lane.
type LaneState = [__m512i; 5];

pub fn is_available() -> bool {
    is_x86_feature_detected!("avx512f")
}

/// PBKDF2 iterations 2 to [`ITERATIONS`]: `T = U_1 ^ U_2 ^ ... ^ U_c`, from the
/// HMAC states and `U_1` of each lane.
///
/// # Safety
///
/// The CPU must support AVX-512F, see [`is_available`].
#[target_feature(enable = "avx512f")]
pub unsafe fn iterate(
    inner: &[State; LANES],
    outer: &[State; LANES],
    first: &[State; LANES],
) -> [State; LANES] {
    let (inner, outer) = (load(inner), load(outer));
    let mut u = load(first);
    let mut t = u;
    for _ in 1..ITERATIONS {
        for start in [inner, outer] {
            u = compress_digest(start, u);
        }
        for (t, u) in t.iter_mut().zip(u) {
            *t = _mm512_xor_si512(*t, u);
        }
    }
    store(t)
}

#[target_feature(enable = "avx512f")]
fn load(states: &[State; LANES]) -> LaneState {
    std::array::from_fn(|word| {
        let lanes: [u32; LANES] = std::array::from_fn(|lane| states[lane][word]);
        // SAFETY: `lanes` is 64 readable bytes, and no alignment is required
        unsafe { _mm512_loadu_si512(lanes.as_ptr().cast()) }
    })
}

#[target_feature(enable = "avx512f")]
fn store(state: LaneState) -> [State; LANES] {
    let mut states = [[0; 5]; LANES];
    for (word, vector) in state.into_iter().enumerate() {
        let mut lanes = [0u32; LANES];
        // SAFETY: `lanes` is 64 writable bytes, and no alignment is required
        unsafe { _mm512_storeu_si512(lanes.as_mut_ptr().cast(), vector) };
        for (state, value) in states.iter_mut().zip(lanes) {
            state[word] = value;
        }
    }
    states
}

/// The SHA-1 compression of a digest padded as the last block of an HMAC hash.
#[target_feature(enable = "avx512f")]
#[inline]
fn compress_digest(start: LaneState, digest: LaneState) -> LaneState {
    let mut w = [_mm512_setzero_si512(); 16];
    w[..5].copy_from_slice(&digest);
    w[5] = _mm512_set1_epi32(0x8000_0000_u32.cast_signed());
    w[15] = _mm512_set1_epi32(DIGEST_MESSAGE_BITS.cast_signed());

    let [mut a, mut b, mut c, mut d, mut e] = start;
    // Ternary logic tables of the three SHA-1 round functions
    const CHOOSE: i32 = 0xCA;
    const PARITY: i32 = 0x96;
    const MAJORITY: i32 = 0xE8;

    macro_rules! rounds {
        ($range:expr, $function:expr, $constant:expr) => {
            let constant = _mm512_set1_epi32($constant.cast_signed());
            for i in $range {
                if i >= 16 {
                    let mixed = _mm512_ternarylogic_epi32::<PARITY>(
                        w[(i + 13) % 16],
                        w[(i + 8) % 16],
                        w[(i + 2) % 16],
                    );
                    w[i % 16] = _mm512_rol_epi32::<1>(_mm512_xor_si512(mixed, w[i % 16]));
                }
                let f = _mm512_ternarylogic_epi32::<$function>(b, c, d);
                let sum = _mm512_add_epi32(_mm512_rol_epi32::<5>(a), f);
                let sum = _mm512_add_epi32(sum, _mm512_add_epi32(e, constant));
                (e, d, c, b, a) = (
                    d,
                    c,
                    _mm512_rol_epi32::<30>(b),
                    a,
                    _mm512_add_epi32(sum, w[i % 16]),
                );
            }
        };
    }
    rounds!(0..20, CHOOSE, 0x5A82_7999_u32);
    rounds!(20..40, PARITY, 0x6ED9_EBA1_u32);
    rounds!(40..60, MAJORITY, 0x8F1B_BCDC_u32);
    rounds!(60..80, PARITY, 0xCA62_C1D6_u32);

    [
        _mm512_add_epi32(start[0], a),
        _mm512_add_epi32(start[1], b),
        _mm512_add_epi32(start[2], c),
        _mm512_add_epi32(start[3], d),
        _mm512_add_epi32(start[4], e),
    ]
}
