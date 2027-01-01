//! Recipes: reconstruct an object from a shared **prior** instead of droplets.
//!
//! A prior is anything deterministic and content-addressed that both ends of
//! a link hold — a planner, a rule engine, a model — and a recipe is a few
//! dozen bytes that the prior turns into a multi-kilobyte body. When the
//! sender and the receiver hold the same prior, the air carries the recipe
//! (one small frame) rather than fountain droplets. The object's identity is
//! still the SHA-256 tag of its **full body**, so the receiver expands the
//! recipe, hashes what it got, and accepts the object only if that equals the
//! tag the frame advertised. Nothing about verification, indirect cells or
//! merge rules changes; a node without the prior falls back to droplets.
//!
//! This only pays when the body really is a function of a shared prior. A
//! body that is not (a sensor reading, a photograph) has no recipe shorter
//! than itself, and droplets are the right way to carry it. See
//! `docs/RECIPES.md`.
//!
//! # Wire form
//!
//! ```text
//! offset  size  field
//! 0       8     prior_tag   little-endian u64: Tag::of(prior definition bytes)
//! 8       1     kind        recipe kind; 0 is invalid
//! 9..     n     params[n]   n <= MAX_PARAMS_LEN
//! ```
//!
//! [`Prior::expand`] receives `kind | params` (the slice from offset 8 on):
//! a prior never sees the prior tag, because the registry has already used
//! it to pick the prior. [`split`] separates the three parts.
//!
//! # The contract for a prior
//!
//! 1. **Deterministic.** `expand` is a pure function of `(prior, recipe)`:
//!    no clock, no randomness, no floating point, no platform-dependent
//!    arithmetic. Integer operations only, so an nRF52 and a 64-bit host
//!    produce bit-identical bodies.
//! 2. **Content-addressed.** [`Prior::tag`] is the SHA-256 tag of the prior's
//!    *definition bytes* — whatever document the implementor vows describes
//!    the function exactly. Change the function, change the definition. A
//!    receiver holding a different prior under the same tag expands to a
//!    different body, the body hash fails and the recipe is rejected: a prior
//!    mismatch can never corrupt state, it wastes one small frame.
//! 3. **Verified by the body hash.** The receiver accepts the object only
//!    when `Tag::of(expanded) == advertised tag`. A recipe is a claim, not a
//!    proof.
//!
//! # Fixed capacity
//!
//! No allocation: a [`Recipe`] owns its bytes in a `[u8; MAX_RECIPE_LEN]`
//! array and a [`PriorTable`] holds `N` entries of `(Tag, &'static dyn
//! Prior)`. A prior is code plus frozen constants, so it lives in a `static`
//! and the table stores a reference to it.

use crate::bytes::{Reader, Writer};
use crate::hash::Tag;
use crate::rng::SplitMix64;

/// Longest `params` section of a recipe, bytes.
pub const MAX_PARAMS_LEN: usize = 48;
/// Longest whole recipe: `prior_tag(8) | kind(1) | params(<= 48)`.
pub const MAX_RECIPE_LEN: usize = 8 + 1 + MAX_PARAMS_LEN;
/// Offset of the `kind` byte within a recipe.
pub const KIND_AT: usize = 8;
/// Length of the fixed header (`prior_tag | kind`).
pub const HEADER_LEN: usize = 9;

/// Why a recipe could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipeError {
    /// Fewer bytes than the fixed header.
    TooShort {
        /// Bytes offered.
        got: usize,
        /// Bytes needed.
        needs: usize,
    },
    /// Longer than [`MAX_RECIPE_LEN`].
    TooLong {
        /// Bytes offered.
        got: usize,
    },
    /// No prior with this tag is registered.
    UnknownPrior {
        /// The prior tag the recipe names.
        tag: Tag,
    },
    /// The `kind` byte is 0 (invalid) or not a kind this prior expands.
    UnknownKind {
        /// The kind byte.
        kind: u8,
    },
    /// The params are not the length this kind needs.
    BadParams {
        /// The kind byte.
        kind: u8,
        /// Params bytes offered.
        got: usize,
    },
    /// A parameter value is out of range (an unknown mode, a zero length, a
    /// stride the mode cannot use).
    BadParam,
    /// The output buffer is shorter than the body the recipe describes.
    OutputTooSmall {
        /// Body length the recipe describes.
        needs: usize,
        /// Buffer length offered.
        got: usize,
    },
}

impl core::fmt::Display for RecipeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecipeError::TooShort { got, needs } => {
                write!(f, "recipe has {got} bytes, needs {needs}")
            }
            RecipeError::TooLong { got } => {
                write!(f, "recipe has {got} bytes, at most {MAX_RECIPE_LEN}")
            }
            RecipeError::UnknownPrior { tag } => write!(f, "no registered prior with tag {tag}"),
            RecipeError::UnknownKind { kind } => write!(f, "unknown recipe kind {kind}"),
            RecipeError::BadParams { kind, got } => {
                write!(f, "recipe kind {kind} has {got} params bytes")
            }
            RecipeError::BadParam => f.write_str("recipe parameter out of range"),
            RecipeError::OutputTooSmall { needs, got } => {
                write!(f, "body is {needs} bytes, buffer has {got}")
            }
        }
    }
}

/// Split a wire recipe into `(prior tag, kind, params)`, with every bound
/// checked: the header must be present, the whole thing at most
/// [`MAX_RECIPE_LEN`] bytes, and `kind` non-zero.
pub fn split(recipe: &[u8]) -> Result<(Tag, u8, &[u8]), RecipeError> {
    if recipe.len() > MAX_RECIPE_LEN {
        return Err(RecipeError::TooLong { got: recipe.len() });
    }
    if recipe.len() < HEADER_LEN {
        return Err(RecipeError::TooShort {
            got: recipe.len(),
            needs: HEADER_LEN,
        });
    }
    let mut r = Reader::new(recipe);
    let tag = Tag(r.u64().ok_or(RecipeError::TooShort {
        got: recipe.len(),
        needs: HEADER_LEN,
    })?);
    let kind = r.u8().ok_or(RecipeError::TooShort {
        got: recipe.len(),
        needs: HEADER_LEN,
    })?;
    if kind == 0 {
        return Err(RecipeError::UnknownKind { kind });
    }
    Ok((tag, kind, r.rest()))
}

/// Write `prior_tag | kind | params` into `out` and return the length.
pub fn build(out: &mut [u8], prior: Tag, kind: u8, params: &[u8]) -> Result<usize, RecipeError> {
    let total = HEADER_LEN + params.len();
    if kind == 0 {
        return Err(RecipeError::UnknownKind { kind });
    }
    if params.len() > MAX_PARAMS_LEN {
        return Err(RecipeError::TooLong { got: total });
    }
    let got = out.len();
    let short = |_| RecipeError::OutputTooSmall { needs: total, got };
    let mut w = Writer::new(out);
    w.u64(prior.0).map_err(short)?;
    w.u8(kind).map_err(short)?;
    w.bytes(params).map_err(short)?;
    Ok(w.len())
}

/// A recipe owned in a fixed-size buffer: `prior_tag | kind | params`.
///
/// Build one with [`Recipe::parse`] (from bytes) or a prior's own encoder
/// ([`SeqPrior::encode`]). The empty recipe is never valid on the air; it is
/// the "no recipe attached" state of a node's object slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipe {
    len: u8,
    bytes: [u8; MAX_RECIPE_LEN],
}

impl Recipe {
    /// The empty (invalid) recipe.
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX_RECIPE_LEN],
    };

    /// Copy `bytes` into an owned recipe after checking the header bounds
    /// (length and a non-zero kind). The prior's own checks — params length,
    /// ranges — happen in [`Prior::expand`].
    pub fn parse(bytes: &[u8]) -> Result<Self, RecipeError> {
        split(bytes)?;
        let mut r = Self::EMPTY;
        r.bytes[..bytes.len()].copy_from_slice(bytes);
        r.len = bytes.len() as u8;
        Ok(r)
    }

    /// Whole recipe bytes: `prior_tag | kind | params`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// The part a prior expands: `kind | params` (empty for the empty recipe).
    pub fn kind_params(&self) -> &[u8] {
        if (self.len as usize) <= KIND_AT {
            return &[];
        }
        &self.bytes[KIND_AT..self.len as usize]
    }

    /// The prior this recipe is written for (`Tag(0)` for the empty recipe).
    pub fn prior_tag(&self) -> Tag {
        if (self.len as usize) < HEADER_LEN {
            return Tag(0);
        }
        Tag(u64::from_le_bytes(
            self.bytes[..8].try_into().unwrap_or([0; 8]),
        ))
    }

    /// The kind byte (0 when empty).
    pub fn kind(&self) -> u8 {
        if (self.len as usize) <= KIND_AT {
            return 0;
        }
        self.bytes[KIND_AT]
    }

    /// Length in bytes (0 for the empty recipe).
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True for the empty recipe.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A shared, frozen function from recipes to object bodies.
///
/// See the module docs for the contract: deterministic, content-addressed
/// and verified by the body hash. Implementations are usually unit structs
/// held in a `static`; see [`SeqPrior`] for the built-in one.
pub trait Prior {
    /// Tag of this prior's definition bytes: `Tag::of(definition)`.
    fn tag(&self) -> Tag;
    /// Reconstruct the body that `recipe` (a `kind | params` slice, as
    /// returned by [`Recipe::kind_params`]) describes into `out`. Returns the
    /// body length, which never exceeds `out.len()`.
    fn expand(&self, recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError>;
}

/// Fixed-capacity registry of priors, looked up by tag.
///
/// A node holds one ([`crate::node::Node::priors`], four entries). Register
/// the priors the firmware ships with, once, at start-up:
///
/// ```
/// use csfl_sync::recipe::{PriorTable, SeqPrior};
/// static SEQ: SeqPrior = SeqPrior;
/// let mut priors = PriorTable::<4>::new();
/// assert!(priors.register(&SEQ));
/// assert!(priors.contains(SeqPrior::TAG));
/// ```
pub struct PriorTable<const N: usize> {
    entries: [Option<Entry>; N],
    len: usize,
}

#[derive(Clone, Copy)]
struct Entry {
    tag: Tag,
    prior: &'static dyn Prior,
}

impl<const N: usize> PriorTable<N> {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
        }
    }

    /// Number of registered priors.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when nothing is registered.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many priors fit.
    pub const fn capacity() -> usize {
        N
    }

    /// Register `prior`. Returns false when the table is full or a prior with
    /// the same tag is already registered: the first registration wins, so
    /// two different priors can never share a tag on one node.
    pub fn register(&mut self, prior: &'static dyn Prior) -> bool {
        let tag = prior.tag();
        if self.contains(tag) {
            return false;
        }
        let Some(slot) = (0..N).position(|i| self.entries[i].is_none()) else {
            return false;
        };
        self.entries[slot] = Some(Entry { tag, prior });
        self.len += 1;
        true
    }

    /// Is a prior with this tag registered?
    pub fn contains(&self, tag: Tag) -> bool {
        self.entries.iter().any(|e| e.is_some_and(|e| e.tag == tag))
    }

    /// The registered prior with this tag.
    pub fn get(&self, tag: Tag) -> Option<&'static dyn Prior> {
        self.entries
            .iter()
            .find_map(|e| e.filter(|e| e.tag == tag).map(|e| e.prior))
    }

    /// Expand a whole wire recipe (`prior_tag | kind | params`): look the
    /// prior up by its tag and hand it the `kind | params` part.
    pub fn expand(&self, recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError> {
        let (tag, _, _) = split(recipe)?;
        let prior = self.get(tag).ok_or(RecipeError::UnknownPrior { tag })?;
        prior.expand(&recipe[KIND_AT..], out)
    }
}

impl<const N: usize> Default for PriorTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// The built-in prior
// ---------------------------------------------------------------------------

/// Recipe kind of [`SeqPrior`].
pub const SEQ_KIND: u8 = 1;
/// Length of a [`SeqPrior`] recipe's params: `seed u64 | len u32 | mode u8 | stride u8`.
pub const SEQ_PARAMS_LEN: usize = 14;
/// [`SeqPrior`] mode 0: the raw byte stream.
pub const SEQ_MODE_STREAM: u8 = 0;
/// [`SeqPrior`] mode 1: values reduced modulo a base.
pub const SEQ_MODE_MODULO: u8 = 1;
/// [`SeqPrior`] mode 2: run lengths over a small alphabet.
pub const SEQ_MODE_RUNS: u8 = 2;
/// Longest run [`SeqPrior`] mode 2 emits: `1 + next_below(SEQ_MAX_RUN)`.
pub const SEQ_MAX_RUN: u32 = 32;

/// The built-in prior: bodies are a pure function of
/// `params = seed u64 | len u32 | mode u8 | stride u8`.
///
/// The generator is [`SplitMix64`] seeded with `seed`, the crate's own
/// wire-stable mixer, so both ends expand bit-identically.
///
/// | mode | name    | body                                                                  | `stride`          |
/// |-----:|---------|-----------------------------------------------------------------------|-------------------|
/// | 0    | STREAM  | the little-endian bytes of successive `next_u64()` outputs, cut at `len` | must be 0   |
/// | 1    | MODULO  | `len` values, each `next_below(stride)`                               | base, `2..=255`   |
/// | 2    | RUNS    | runs of `symbol = next_below(stride)`, each `1 + next_below(32)` long, cut at `len` | alphabet size, `2..=255` |
///
/// `len` must be in `1..=65535` -- the wire's `u16` object length, so the
/// ceiling is 65,535 bytes, not 64 KiB.
///
/// **What this prior is for.** It demonstrates the mechanism honestly. The
/// bodies are pseudo-random, and the only reason a 4 KiB body costs 23 bytes
/// of recipe on the air is that both ends can run the same function. A real prior is
/// the same contract with a function that produces bodies an application
/// wants — a planner that turns `(seed, count)` into waypoints, a rule
/// engine that turns `(rule id, epoch)` into a schedule. The saving comes
/// from the shared function, never from the data being compressible.
pub struct SeqPrior;

impl SeqPrior {
    /// The definition bytes: the specification of the function, verbatim.
    /// [`SeqPrior::TAG`] is the SHA-256 tag of these bytes (pinned by a test,
    /// so the two can never drift apart).
    pub const DEFINITION: &[u8] = b"csfl-sync prior seq v1\n\
        generator: SplitMix64(seed); successive next_u64() outputs\n\
        recipe: kind=1; params = seed:u64le len:u32le mode:u8 stride:u8\n\
        mode 0 STREAM: little-endian bytes of each output, cut at len; stride must be 0\n\
        mode 1 MODULO: len values, each next_below(stride); stride in 2..=255\n\
        mode 2 RUNS: repeat { symbol = next_below(stride); run = 1 + next_below(32); emit run copies of symbol } cut at len; stride in 2..=255\n\
        len in 1..=65535; all draws in the order listed\n";

    /// `Tag::of(Self::DEFINITION)`, precomputed. `seq_tag_is_the_hash_of_the_definition`
    /// pins it; if you change [`SeqPrior::DEFINITION`], recompute this.
    pub const TAG: Tag = Tag(0xE013_4F0A_90E9_4300);

    /// Encode a recipe for this prior. `len` is the body length, `mode` one of
    /// [`SEQ_MODE_STREAM`], [`SEQ_MODE_MODULO`] or [`SEQ_MODE_RUNS`], and
    /// `stride` the mode's parameter (0 for STREAM). Values are not checked
    /// here; [`SeqPrior::expand_seq`] checks them.
    pub fn encode(seed: u64, len: u32, mode: u8, stride: u8) -> Recipe {
        let mut r = Recipe::EMPTY;
        r.bytes[..8].copy_from_slice(&Self::TAG.0.to_le_bytes());
        r.bytes[KIND_AT] = SEQ_KIND;
        r.bytes[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&seed.to_le_bytes());
        r.bytes[HEADER_LEN + 8..HEADER_LEN + 12].copy_from_slice(&len.to_le_bytes());
        r.bytes[HEADER_LEN + 12] = mode;
        r.bytes[HEADER_LEN + 13] = stride;
        r.len = (HEADER_LEN + SEQ_PARAMS_LEN) as u8;
        r
    }

    /// Expand `kind | params` for this prior. The same function as
    /// [`Prior::expand`] on a `SeqPrior`, without needing a receiver.
    pub fn expand_seq(recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError> {
        let Some(&kind) = recipe.first() else {
            return Err(RecipeError::TooShort { got: 0, needs: 1 });
        };
        if kind != SEQ_KIND {
            return Err(RecipeError::UnknownKind { kind });
        }
        let params = &recipe[1..];
        if params.len() != SEQ_PARAMS_LEN {
            return Err(RecipeError::BadParams {
                kind,
                got: params.len(),
            });
        }
        let seed = u64::from_le_bytes(params[..8].try_into().unwrap());
        let len = u32::from_le_bytes(params[8..12].try_into().unwrap());
        let (mode, stride) = (params[12], params[13]);
        if len == 0 || len > u16::MAX as u32 {
            return Err(RecipeError::BadParam);
        }
        let len = len as usize;
        if out.len() < len {
            return Err(RecipeError::OutputTooSmall {
                needs: len,
                got: out.len(),
            });
        }
        let mut rng = SplitMix64::new(seed);
        let body = &mut out[..len];
        match mode {
            SEQ_MODE_STREAM => {
                if stride != 0 {
                    return Err(RecipeError::BadParam);
                }
                let mut i = 0;
                while i < len {
                    let v = rng.next_u64().to_le_bytes();
                    let n = (len - i).min(8);
                    body[i..i + n].copy_from_slice(&v[..n]);
                    i += n;
                }
            }
            SEQ_MODE_MODULO => {
                if stride < 2 {
                    return Err(RecipeError::BadParam);
                }
                for b in body.iter_mut() {
                    *b = rng.next_below(stride as u32) as u8;
                }
            }
            SEQ_MODE_RUNS => {
                if stride < 2 {
                    return Err(RecipeError::BadParam);
                }
                let mut filled = 0;
                while filled < len {
                    let symbol = rng.next_below(stride as u32) as u8;
                    let run = 1 + rng.next_below(SEQ_MAX_RUN) as usize;
                    let n = run.min(len - filled);
                    body[filled..filled + n].fill(symbol);
                    filled += n;
                }
            }
            _ => return Err(RecipeError::BadParam),
        }
        Ok(len)
    }
}

impl Prior for SeqPrior {
    fn tag(&self) -> Tag {
        Self::TAG
    }

    fn expand(&self, recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError> {
        Self::expand_seq(recipe, out)
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    const SEQ: SeqPrior = SeqPrior;

    fn hex(b: &[u8]) -> std::string::String {
        b.iter().map(|x| std::format!("{x:02x}")).collect()
    }

    /// The pinned tag really is the hash of the definition (computed
    /// independently with Python's hashlib).
    #[test]
    fn seq_tag_is_the_hash_of_the_definition() {
        assert_eq!(SeqPrior::TAG, Tag::of(SeqPrior::DEFINITION));
        assert_eq!(
            hex(&crate::hash::sha256(SeqPrior::DEFINITION)),
            "0043e9900a4f13e0105de602206a5e4161839397c2922d376056cf5b064a8dde"
        );
        assert_eq!(SEQ.tag(), SeqPrior::TAG);
        // The definition is what the tag covers: one byte different, another tag.
        assert_ne!(SeqPrior::TAG, Tag::of(b"csfl-sync prior seq v2\n"));
    }

    /// STREAM mode is the SplitMix64 stream, byte for byte (reference values
    /// from an independent Python implementation), at 8-byte and unaligned
    /// lengths alike.
    #[test]
    fn stream_mode_matches_the_reference_stream() {
        let cases: [(u64, &str); 4] = [
            (0, "afcd1d7b39a820e2f465b9a16a9e786e4f450980185dc406"),
            (1, "c15c0289ec2d0a9167ec8e65a18debbe5e5532fbeea293f8"),
            (42, "956eeb2f2632d7bd03f166b233e3ef28529f0f1357675247"),
            (
                0xDEAD_BEEF_CAFE_F00D,
                "cb72b42f654f1d902745f7406424cea7340d38b9bb0bb419",
            ),
        ];
        for (seed, want) in cases {
            for len in [3usize, 8, 13, 24] {
                let mut out = [0xAA; 64];
                let n = SEQ
                    .expand(
                        SeqPrior::encode(seed, 24, SEQ_MODE_STREAM, 0).kind_params(),
                        &mut out,
                    )
                    .unwrap();
                assert_eq!(n, 24, "seed {seed:#x}");
                assert_eq!(
                    hex(&out[..len]),
                    &want[..len * 2],
                    "seed {seed:#x} first {len} bytes"
                );
                assert_eq!(hex(&out[..24]), want, "seed {seed:#x}");
                assert!(
                    out[24..].iter().all(|&b| b == 0xAA),
                    "nothing written past the body"
                );
            }
        }
    }

    /// MODULO mode: every value below the base, both ends reached, matching
    /// the reference `next_below` sequence.
    #[test]
    fn modulo_mode_stays_below_the_base() {
        let mut out = [0u8; 64];
        let n = SEQ
            .expand(
                SeqPrior::encode(5, 16, SEQ_MODE_MODULO, 7).kind_params(),
                &mut out,
            )
            .unwrap();
        assert_eq!(n, 16);
        assert_eq!(
            &out[..16],
            &[4, 4, 0, 5, 4, 4, 0, 0, 4, 2, 1, 2, 3, 2, 1, 0]
        );
        let mut big = [0u8; 2000];
        SEQ.expand(
            SeqPrior::encode(9, 2000, SEQ_MODE_MODULO, 100).kind_params(),
            &mut big,
        )
        .unwrap();
        assert!(big.iter().all(|&b| b < 100));
        assert_eq!(big.iter().copied().max(), Some(99));
        assert!(big.contains(&0));
    }

    /// RUNS mode: only alphabet symbols, runs between 1 and 32 long, and the
    /// final run cut exactly at `len`.
    #[test]
    fn runs_mode_emits_bounded_runs() {
        let mut out = [0u8; 1024];
        let n = SEQ
            .expand(
                SeqPrior::encode(3, 1000, SEQ_MODE_RUNS, 4).kind_params(),
                &mut out,
            )
            .unwrap();
        assert_eq!(n, 1000);
        assert!(out[..n].iter().all(|&b| b < 4), "only alphabet symbols");
        // The same algorithm, written out independently: symbol draw, then
        // run-length draw, in that order, the last run cut at `len`.
        let mut rng = SplitMix64::new(3);
        let mut want: std::vec::Vec<u8> = std::vec::Vec::new();
        while want.len() < n {
            let symbol = rng.next_below(4) as u8;
            let run = 1 + rng.next_below(SEQ_MAX_RUN) as usize;
            want.extend(core::iter::repeat_n(symbol, run));
        }
        want.truncate(n);
        assert_eq!(&out[..n], &want[..]);
        assert!(
            want.contains(&3) && want.contains(&0),
            "both ends of the alphabet appear"
        );
    }

    /// Expansion is a pure function: the same recipe gives the same body
    /// every time, and two nodes holding the prior agree byte for byte —
    /// which is the whole point.
    #[test]
    fn expansion_is_identical_on_two_nodes() {
        static OTHER: SeqPrior = SeqPrior;
        let mut a_table = PriorTable::<4>::new();
        let mut b_table = PriorTable::<2>::new();
        assert!(a_table.register(&SEQ));
        assert!(b_table.register(&OTHER));
        for mode in [SEQ_MODE_STREAM, SEQ_MODE_MODULO, SEQ_MODE_RUNS] {
            let recipe = SeqPrior::encode(
                0x1234_5678,
                4096,
                mode,
                if mode == SEQ_MODE_STREAM { 0 } else { 9 },
            );
            let (mut a, mut b) = ([0u8; 4096], [0u8; 5000]);
            let na = a_table.expand(recipe.as_bytes(), &mut a).unwrap();
            let nb = b_table.expand(recipe.as_bytes(), &mut b).unwrap();
            assert_eq!((na, nb), (4096, 4096));
            assert_eq!(a[..], b[..4096], "mode {mode}");
            assert_eq!(Tag::of(&a), Tag::of(&b[..4096]));
        }
    }

    /// Every malformed or out-of-range input is refused with the error that
    /// says why; nothing panics and `out` is not written on failure.
    #[test]
    fn every_bad_input_is_refused() {
        let good = SeqPrior::encode(1, 100, SEQ_MODE_STREAM, 0);
        let mut out = [0x55u8; 200];
        let snapshot = out;
        let kp = good.kind_params();
        assert_eq!(
            SEQ.expand(&[], &mut out),
            Err(RecipeError::TooShort { got: 0, needs: 1 })
        );
        assert_eq!(
            SEQ.expand(&[0], &mut out),
            Err(RecipeError::UnknownKind { kind: 0 })
        );
        assert_eq!(
            SEQ.expand(&[9, 0, 0], &mut out),
            Err(RecipeError::UnknownKind { kind: 9 })
        );
        assert_eq!(
            SEQ.expand(&kp[..10], &mut out),
            Err(RecipeError::BadParams {
                kind: SEQ_KIND,
                got: 9
            })
        );
        assert_eq!(
            SEQ.expand(&[kp[0]], &mut out),
            Err(RecipeError::BadParams {
                kind: SEQ_KIND,
                got: 0
            })
        );
        // Output smaller than the body.
        assert_eq!(
            SEQ.expand(kp, &mut out[..99]),
            Err(RecipeError::OutputTooSmall {
                needs: 100,
                got: 99
            })
        );
        // Zero and over-64-KiB lengths.
        assert_eq!(
            SEQ.expand(SeqPrior::encode(1, 0, 0, 0).kind_params(), &mut out),
            Err(RecipeError::BadParam)
        );
        assert_eq!(
            SEQ.expand(
                SeqPrior::encode(1, 65_536, 0, 0).kind_params(),
                &mut [0u8; 70_000]
            ),
            Err(RecipeError::BadParam)
        );
        // Stride misuse and unknown mode.
        assert_eq!(
            SEQ.expand(
                SeqPrior::encode(1, 10, SEQ_MODE_STREAM, 1).kind_params(),
                &mut out
            ),
            Err(RecipeError::BadParam)
        );
        assert_eq!(
            SEQ.expand(
                SeqPrior::encode(1, 10, SEQ_MODE_MODULO, 1).kind_params(),
                &mut out
            ),
            Err(RecipeError::BadParam)
        );
        assert_eq!(
            SEQ.expand(
                SeqPrior::encode(1, 10, SEQ_MODE_RUNS, 0).kind_params(),
                &mut out
            ),
            Err(RecipeError::BadParam)
        );
        assert_eq!(
            SEQ.expand(SeqPrior::encode(1, 10, 3, 2).kind_params(), &mut out),
            Err(RecipeError::BadParam)
        );
        assert_eq!(out, snapshot, "a refused expansion writes nothing");
        // 65 535 is the largest accepted length.
        let mut big = [0u8; 65_535];
        assert_eq!(
            SEQ.expand(
                SeqPrior::encode(1, 65_535, SEQ_MODE_STREAM, 0).kind_params(),
                &mut big
            ),
            Ok(65_535)
        );
    }

    /// Recipe bytes round-trip through `parse`, `split` and `build`, and the
    /// header bounds are enforced.
    #[test]
    fn recipe_roundtrips_and_bounds_are_enforced() {
        let r = SeqPrior::encode(0xDEAD_BEEF, 4096, SEQ_MODE_MODULO, 10);
        assert_eq!(r.len(), HEADER_LEN + SEQ_PARAMS_LEN);
        assert_eq!(r.prior_tag(), SeqPrior::TAG);
        assert_eq!(r.kind(), SEQ_KIND);
        let again = Recipe::parse(r.as_bytes()).unwrap();
        assert_eq!(again, r);
        assert_eq!(again.kind_params(), r.kind_params());
        let (tag, kind, params) = split(r.as_bytes()).unwrap();
        assert_eq!(
            (tag, kind, params.len()),
            (SeqPrior::TAG, SEQ_KIND, SEQ_PARAMS_LEN)
        );
        let mut buf = [0u8; MAX_RECIPE_LEN];
        assert_eq!(
            build(&mut buf, SeqPrior::TAG, SEQ_KIND, params).unwrap(),
            r.len()
        );
        assert_eq!(&buf[..r.len()], r.as_bytes());

        assert_eq!(
            Recipe::parse(&[]),
            Err(RecipeError::TooShort {
                got: 0,
                needs: HEADER_LEN
            })
        );
        assert_eq!(
            Recipe::parse(&[1; 8]),
            Err(RecipeError::TooShort {
                got: 8,
                needs: HEADER_LEN
            })
        );
        assert_eq!(
            Recipe::parse(&[0; HEADER_LEN]),
            Err(RecipeError::UnknownKind { kind: 0 })
        );
        let too_long = [7u8; MAX_RECIPE_LEN + 1];
        assert_eq!(
            Recipe::parse(&too_long),
            Err(RecipeError::TooLong {
                got: MAX_RECIPE_LEN + 1
            })
        );
        assert_eq!(
            split(&too_long),
            Err(RecipeError::TooLong {
                got: MAX_RECIPE_LEN + 1
            })
        );
        // The longest recipe parses; kind params keep every byte.
        let longest = [9u8; MAX_RECIPE_LEN];
        let r = Recipe::parse(&longest).unwrap();
        // `kind_params` is `kind | params`: one byte more than the params.
        assert_eq!(r.kind_params().len(), 1 + MAX_PARAMS_LEN);
        assert_eq!(
            build(&mut buf, SeqPrior::TAG, 1, &[0; MAX_PARAMS_LEN + 1]),
            Err(RecipeError::TooLong {
                got: MAX_RECIPE_LEN + 1
            })
        );
        assert_eq!(
            build(&mut buf, SeqPrior::TAG, 0, &[]),
            Err(RecipeError::UnknownKind { kind: 0 })
        );
        let mut tiny = [0u8; HEADER_LEN];
        assert_eq!(
            build(&mut tiny, SeqPrior::TAG, 1, &[0; 2]),
            Err(RecipeError::OutputTooSmall {
                needs: HEADER_LEN + 2,
                got: HEADER_LEN
            })
        );
        // The empty recipe is recognisable and never claims a prior.
        assert!(Recipe::EMPTY.is_empty());
        assert_eq!(
            (
                Recipe::EMPTY.len(),
                Recipe::EMPTY.prior_tag(),
                Recipe::EMPTY.kind()
            ),
            (0, Tag(0), 0)
        );
        assert_eq!(Recipe::EMPTY.kind_params(), &[]);
    }

    /// The registry: lookup by tag, capacity, duplicates refused, and
    /// expansion through the table equals expansion through the prior.
    #[test]
    fn prior_table_registers_and_looks_up_by_tag() {
        let mut t = PriorTable::<2>::new();
        assert!(t.is_empty());
        assert!(t.get(SeqPrior::TAG).is_none());
        assert!(!t.contains(SeqPrior::TAG));
        let r = SeqPrior::encode(7, 50, SEQ_MODE_STREAM, 0);
        let mut out = [0u8; 50];
        assert_eq!(
            t.expand(r.as_bytes(), &mut out),
            Err(RecipeError::UnknownPrior { tag: SeqPrior::TAG })
        );
        assert!(t.register(&SEQ));
        assert_eq!(t.len(), 1);
        assert!(t.contains(SeqPrior::TAG));
        assert!(t.get(SeqPrior::TAG).is_some());
        // A second registration of the same tag is refused, not replaced.
        static SEQ2: SeqPrior = SeqPrior;
        assert!(!t.register(&SEQ2));
        assert_eq!(t.len(), 1);
        // A prior that differs only in its definition has another tag, so it
        // registers alongside; the table then tells them apart by tag.
        static ALT: AltPrior = AltPrior;
        assert_ne!(AltPrior::TAG, SeqPrior::TAG);
        assert!(t.register(&ALT));
        assert_eq!(t.len(), 2);
        assert!(!t.register(&ALT), "full");
        assert_eq!(t.expand(r.as_bytes(), &mut out), Ok(50));
        let mut direct = [0u8; 50];
        SEQ.expand(r.kind_params(), &mut direct).unwrap();
        assert_eq!(
            out[..],
            direct[..],
            "through the table equals through the prior"
        );
        assert_eq!(t.expand(AltPrior::encode().as_bytes(), &mut out), Ok(3));
        assert_eq!(&out[..3], b"alt");
        assert_eq!(
            t.expand(&[0u8; HEADER_LEN], &mut out),
            Err(RecipeError::UnknownKind { kind: 0 })
        );
        assert_eq!(
            t.expand(&[1; 8], &mut out),
            Err(RecipeError::TooShort {
                got: 8,
                needs: HEADER_LEN
            })
        );
    }

    /// A minimal second prior, to show the contract from the implementor's
    /// side: three bytes, a tag over its own definition.
    struct AltPrior;
    impl AltPrior {
        const TAG: Tag = Tag(0xABCD_0000_0000_0001);
        fn encode() -> Recipe {
            let mut r = Recipe::EMPTY;
            r.bytes[..8].copy_from_slice(&Self::TAG.0.to_le_bytes());
            r.bytes[KIND_AT] = 1;
            r.len = HEADER_LEN as u8;
            r
        }
    }
    impl Prior for AltPrior {
        fn tag(&self) -> Tag {
            Self::TAG
        }
        fn expand(&self, recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError> {
            if recipe != [SEQ_KIND] {
                return Err(RecipeError::UnknownKind {
                    kind: recipe.first().copied().unwrap_or(0),
                });
            }
            out[..3].copy_from_slice(b"alt");
            Ok(3)
        }
    }
}
