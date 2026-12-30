//! OTG `Flow.Size`: the lengths of a flow's frames.

use anyhow::{Result, bail, ensure};
use rand::{Rng, RngExt, seq::SliceRandom};

use crate::{backend::max_frame_len, config::MAX_MTU, daemon::otg::model, proto::ether::FCS_LEN};

/// Largest size any port can send: the longest frame of the largest MTU.
pub const MAX_SIZE: u32 = (max_frame_len(MAX_MTU) + FCS_LEN) as u32;

/// The defaults of OTG's size fields.
const DEFAULT_SIZE: u32 = 64;
const DEFAULT_LARGEST: u32 = 1518;

/// The predefined distributions of OTG, as (size, weight).
const IMIX: &[(u32, f32)] = &[(64, 7.0), (570, 4.0), (1518, 1.0)];
const IPSEC_IMIX: &[(u32, f32)] = &[(90, 58.67), (92, 2.0), (594, 23.66), (1418, 15.67)];
const IPV6_IMIX: &[(u32, f32)] = &[(60, 58.67), (496, 2.0), (594, 23.66), (1518, 15.67)];
const STANDARD_IMIX: &[(u32, f32)] = &[(58, 58.67), (62, 2.0), (594, 23.66), (1518, 15.67)];
const TCP_IMIX: &[(u32, f32)] = &[(90, 58.67), (92, 2.0), (594, 23.66), (1518, 15.67)];

/// A validated `Flow.size`. All sizes include the FCS.
#[derive(Debug, Clone, PartialEq)]
pub enum FrameSize {
    Fixed(u32),
    /// `start`, `start + step`, ... not beyond `end`, then again from `start`.
    Increment {
        start: u32,
        end: u32,
        step: u32,
    },
    /// Uniform, both ends included.
    Random {
        min: u32,
        max: u32,
    },
    /// Sizes with their weights, all of which are above 0.
    WeightPairs(Vec<(u32, f32)>),
}

impl FrameSize {
    /// The smallest size that can occur.
    pub fn min(&self) -> u32 {
        match self {
            Self::Fixed(size) => *size,
            Self::Increment { start, .. } => *start,
            Self::Random { min, .. } => *min,
            Self::WeightPairs(pairs) => pairs.iter().map(|&(size, _)| size).min().unwrap_or(0),
        }
    }

    /// The largest size that can occur.
    pub fn max(&self) -> u32 {
        match self {
            Self::Fixed(size) => *size,
            Self::Increment { start, end, step } => end - (end - start) % step,
            Self::Random { max, .. } => *max,
            Self::WeightPairs(pairs) => pairs.iter().map(|&(size, _)| size).max().unwrap_or(0),
        }
    }
}

impl FrameSize {
    /// Number of frames after which the sizes repeat; `None` if they are
    /// drawn at random.
    pub fn period(&self) -> Option<u64> {
        match *self {
            Self::Increment { start, end, step } => Some(increment_count(start, end, step)),
            Self::Fixed(_) => Some(1),
            Self::Random { .. } | Self::WeightPairs(_) => None,
        }
    }

    /// Sum of the sizes of a table of `len` frames, computed without building
    /// it: exact, but for random sizes, where it is an upper bound.
    pub fn total(&self, len: usize) -> u64 {
        let len_u64 = len as u64;
        match *self {
            Self::Fixed(size) => u64::from(size) * len_u64,
            Self::Increment { start, end, step } => {
                let count = increment_count(start, end, step);
                // The sum of the first `n` sizes.
                let first = |n: u64| {
                    let steps = n * n.saturating_sub(1) / 2;
                    n * u64::from(start) + steps * u64::from(step)
                };
                len_u64 / count * first(count) + first(len_u64 % count)
            }
            Self::Random { max, .. } => u64::from(max) * len_u64,
            Self::WeightPairs(ref pairs) => pairs
                .iter()
                .zip(shares(len, pairs))
                .map(|(&(size, _), count)| u64::from(size) * count as u64)
                .sum(),
        }
    }

    /// The size of each of the `len` frames of a frame table.
    pub fn sizes<R: Rng + ?Sized>(&self, len: usize, rng: &mut R) -> Vec<u32> {
        match *self {
            Self::Increment { start, end, step } => {
                let count = increment_count(start, end, step);
                (0..len as u64)
                    // At most `end`, so it fits.
                    .map(|i| start + (i % count) as u32 * step)
                    .collect()
            }
            Self::Fixed(size) => vec![size; len],
            Self::Random { min, max } => (0..len).map(|_| rng.random_range(min..=max)).collect(),
            Self::WeightPairs(ref pairs) => {
                let mut sizes: Vec<u32> = pairs
                    .iter()
                    .zip(shares(len, pairs))
                    .flat_map(|(&(size, _), count)| std::iter::repeat_n(size, count))
                    .collect();
                sizes.shuffle(rng);
                sizes
            }
        }
    }
}

/// Number of sizes of an increment, for `start <= end` and `step >= 1`.
fn increment_count(start: u32, end: u32, step: u32) -> u64 {
    u64::from((end - start) / step) + 1
}

/// How many of `len` frames each pair gets, by the largest remainder method:
/// each within one frame of its exact share, and `len` in total.
fn shares(len: usize, pairs: &[(u32, f32)]) -> Vec<usize> {
    let total: f64 = pairs.iter().map(|&(_, w)| f64::from(w)).sum();
    let exact: Vec<f64> = pairs
        .iter()
        .map(|&(_, w)| len as f64 * f64::from(w) / total)
        .collect();
    let mut counts: Vec<usize> = exact.iter().map(|&e| e as usize).collect();
    let remainder = |i: usize| exact[i] - exact[i].floor();
    let mut by_remainder: Vec<usize> = (0..pairs.len()).collect();
    // Stable, so that equal remainders are served in the order of the pairs.
    by_remainder.sort_by(|&a, &b| remainder(b).total_cmp(&remainder(a)));
    let left = len.saturating_sub(counts.iter().sum());
    for &i in by_remainder.iter().take(left) {
        counts[i] += 1;
    }
    counts
}

/// Fewest frames of a table whose sizes are drawn at random, so that the sizes
/// are well mixed.
const MIN_DRAWN_TABLE_LEN: u64 = 4096;

/// Number of frames of a table whose sizes are drawn at random, for headers
/// that repeat every `header_period` frames.
pub fn drawn_table_len(header_period: u64) -> u64 {
    header_period * MIN_DRAWN_TABLE_LEN.div_ceil(header_period)
}

impl TryFrom<model::Size> for FrameSize {
    type Error = anyhow::Error;

    fn try_from(size: model::Size) -> Result<Self> {
        Ok(match size.choice.as_str() {
            "fixed" => Self::Fixed(within_limit("fixed", size.fixed.unwrap_or(DEFAULT_SIZE))?),
            "increment" => {
                let v = size.increment.unwrap_or_default();
                let start = v.start.unwrap_or(DEFAULT_SIZE);
                let end = within_limit("increment.end", v.end.unwrap_or(DEFAULT_LARGEST))?;
                let step = v.step.unwrap_or(1);
                ensure!(
                    start <= end,
                    "size.increment.start ({start}) must not exceed size.increment.end ({end})"
                );
                ensure!(step >= 1, "size.increment.step must be at least 1");
                Self::Increment { start, end, step }
            }
            "random" => {
                let v = size.random.unwrap_or_default();
                let min = v.min.unwrap_or(DEFAULT_SIZE);
                let max = within_limit("random.max", v.max.unwrap_or(DEFAULT_LARGEST))?;
                ensure!(
                    min <= max,
                    "size.random.min ({min}) must not exceed size.random.max ({max})"
                );
                Self::Random { min, max }
            }
            "weight_pairs" => Self::WeightPairs(weight_pairs(size.weight_pairs)?),
            other => bail!("flow size choice {other:?} is not supported"),
        })
    }
}

fn within_limit(field: &str, size: u32) -> Result<u32> {
    ensure!(
        size <= MAX_SIZE,
        "size.{field} ({size}) exceeds the limit of {MAX_SIZE}"
    );
    Ok(size)
}

fn weight_pairs(pairs: Option<model::SizeWeightPairs>) -> Result<Vec<(u32, f32)>> {
    let Some(pairs) = pairs else {
        return Ok(IMIX.to_vec());
    };
    match pairs.choice.as_str() {
        "predefined" => Ok(match pairs.predefined.as_deref().unwrap_or("imix") {
            "imix" => IMIX,
            "ipsec_imix" => IPSEC_IMIX,
            "ipv6_imix" => IPV6_IMIX,
            "standard_imix" => STANDARD_IMIX,
            "tcp_imix" => TCP_IMIX,
            other => bail!("size.weight_pairs.predefined {other:?} is not supported"),
        }
        .to_vec()),
        "custom" => custom_pairs(pairs.custom.unwrap_or_default()),
        other => bail!("size.weight_pairs choice {other:?} is not supported"),
    }
}

/// Validates custom pairs, leaving out those of weight 0.
fn custom_pairs(custom: Vec<model::SizeWeightPair>) -> Result<Vec<(u32, f32)>> {
    ensure!(
        !custom.is_empty(),
        "size.weight_pairs.custom must not be empty"
    );
    let pairs = custom
        .into_iter()
        .map(|pair| {
            let size = within_limit(
                "weight_pairs.custom.size",
                pair.size.unwrap_or(DEFAULT_SIZE),
            )?;
            let weight = pair.weight.unwrap_or(1.0);
            ensure!(
                weight.is_finite() && weight >= 0.0,
                "size.weight_pairs.custom weight ({weight}) must be a finite number of at least 0"
            );
            Ok((size, weight))
        })
        .collect::<Result<Vec<_>>>()?;
    let used: Vec<_> = pairs.into_iter().filter(|&(_, w)| w > 0.0).collect();
    ensure!(
        !used.is_empty(),
        "size.weight_pairs.custom needs a weight above 0"
    );
    Ok(used)
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};
    use serde_json::json;

    use super::*;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(1)
    }

    fn parse(size: serde_json::Value) -> Result<FrameSize> {
        FrameSize::try_from(serde_json::from_value::<model::Size>(size).unwrap())
    }

    fn weight_pairs(pairs: &[(u32, f32)]) -> FrameSize {
        FrameSize::WeightPairs(pairs.to_vec())
    }

    #[test]
    fn parsing_reads_every_choice_and_its_defaults() {
        use FrameSize::{Fixed, Increment, Random};
        let increment = |start, end, step| Increment { start, end, step };
        for (size, expected) in [
            (json!({}), Fixed(64)),
            (json!({"choice": "fixed", "fixed": 100}), Fixed(100)),
            (json!({"choice": "increment"}), increment(64, 1518, 1)),
            (
                json!({"choice": "increment", "increment": {}}),
                increment(64, 1518, 1),
            ),
            (
                json!({"choice": "increment", "increment": {"start": 70, "end": 90, "step": 5}}),
                increment(70, 90, 5),
            ),
            (json!({"choice": "random"}), Random { min: 64, max: 1518 }),
            (
                json!({"choice": "random", "random": {"min": 80, "max": 80}}),
                Random { min: 80, max: 80 },
            ),
        ] {
            assert_eq!(parse(size.clone()).unwrap(), expected, "{size}");
        }
    }

    #[test]
    fn parsing_reads_the_predefined_weight_pairs() {
        let imix = weight_pairs(&[(64, 7.0), (570, 4.0), (1518, 1.0)]);
        for pairs in [
            json!(null),
            json!({}),
            json!({"choice": "predefined"}),
            json!({"predefined": "imix"}),
        ] {
            let size = json!({"choice": "weight_pairs", "weight_pairs": pairs});
            assert_eq!(parse(size).unwrap(), imix, "{pairs}");
        }
        for (name, expected) in [
            (
                "ipsec_imix",
                [(90, 58.67), (92, 2.0), (594, 23.66), (1418, 15.67)],
            ),
            (
                "ipv6_imix",
                [(60, 58.67), (496, 2.0), (594, 23.66), (1518, 15.67)],
            ),
            (
                "standard_imix",
                [(58, 58.67), (62, 2.0), (594, 23.66), (1518, 15.67)],
            ),
            (
                "tcp_imix",
                [(90, 58.67), (92, 2.0), (594, 23.66), (1518, 15.67)],
            ),
        ] {
            let size = json!({"choice": "weight_pairs", "weight_pairs": {"predefined": name}});
            assert_eq!(parse(size).unwrap(), weight_pairs(&expected), "{name}");
        }
    }

    fn custom(pairs: serde_json::Value) -> serde_json::Value {
        json!({"choice": "weight_pairs", "weight_pairs": {"choice": "custom", "custom": pairs}})
    }

    #[test]
    fn parsing_reads_custom_weight_pairs_dropping_those_of_weight_0() {
        let size = custom(json!([{}, {"size": 100, "weight": 0}, {"size": 200, "weight": 2.5}]));
        assert_eq!(parse(size).unwrap(), weight_pairs(&[(64, 1.0), (200, 2.5)]));
    }

    #[test]
    fn increment_sizes_go_from_start_again_before_passing_the_end() {
        let increment = |end| FrameSize::Increment {
            start: 64,
            end,
            step: 3,
        };
        assert_eq!(increment(70).period(), Some(3));
        assert_eq!(increment(70).sizes(5, &mut rng()), [64, 67, 70, 64, 67]);
        assert_eq!(increment(69).period(), Some(2));
        assert_eq!(increment(69).sizes(4, &mut rng()), [64, 67, 64, 67]);
    }

    #[test]
    fn the_largest_size_of_an_increment_is_the_last_one_before_the_end() {
        let size = FrameSize::Increment {
            start: 100,
            end: 200,
            step: 30,
        };
        assert_eq!(size.max(), 190);
    }

    #[test]
    fn the_total_of_increment_sizes_counts_whole_and_partial_cycles() {
        let size = FrameSize::Increment {
            start: 64,
            end: 70,
            step: 3,
        };
        // Cycles of 201 bytes, then 64 and 67 of the next one.
        for (len, expected) in [(2, 131), (9, 603), (11, 734)] {
            assert_eq!(size.total(len), expected, "{len}");
            let built: u64 = size.sizes(len, &mut rng()).into_iter().map(u64::from).sum();
            assert_eq!(built, expected, "{len}");
        }
    }

    #[test]
    fn increment_arithmetic_does_not_overflow() {
        let increment = |step| FrameSize::Increment {
            start: 0,
            end: u32::MAX,
            step,
        };
        assert_eq!(increment(1).period(), Some(1 << 32));
        assert_eq!(increment(1).sizes(3, &mut rng()), [0, 1, 2]);
        assert_eq!(increment(u32::MAX).period(), Some(2));
        assert_eq!(increment(u32::MAX).sizes(3, &mut rng()), [0, u32::MAX, 0]);
        assert_eq!(increment(u32::MAX).max(), u32::MAX);
    }

    #[test]
    fn a_table_of_drawn_sizes_holds_at_least_4096_frames_in_whole_header_cycles() {
        for (header_period, expected) in [
            (1, 4096),
            (5, 4100),
            (4095, 8190),
            (4096, 4096),
            (5000, 5000),
            (65536, 65536),
        ] {
            assert_eq!(drawn_table_len(header_period), expected, "{header_period}");
        }
    }

    #[test]
    fn random_sizes_reach_both_ends_and_stay_between_them() {
        let size = FrameSize::Random { min: 64, max: 67 };
        assert_eq!(size.period(), None);
        let mut drawn = size.sizes(4096, &mut rng());
        assert_eq!(drawn.len(), 4096);
        drawn.sort();
        drawn.dedup();
        assert_eq!(drawn, [64, 65, 66, 67]);
    }

    fn counts(sizes: &[u32], of: &[u32]) -> Vec<usize> {
        of.iter()
            .map(|size| sizes.iter().filter(|&s| s == size).count())
            .collect()
    }

    #[test]
    fn weighted_sizes_have_exact_shares_in_a_random_order() {
        let imix = FrameSize::WeightPairs(IMIX.to_vec());
        assert_eq!(imix.period(), None);
        let mut rng = rng();
        let sizes = imix.sizes(4096, &mut rng);

        // Exact shares: 2389.33, 1365.33 and 341.33.
        let counted = counts(&sizes, &[64, 570, 1518]);
        assert_eq!(counted.iter().sum::<usize>(), 4096);
        for (count, share) in counted.into_iter().zip([2389, 1365, 341]) {
            assert!((share..=share + 1).contains(&count), "{count}, {share}");
        }
        // Neither grouped by size nor the same the next time.
        let changes = sizes.windows(2).filter(|w| w[0] != w[1]).count();
        assert!(changes > 1000, "{changes} changes of size");
        assert_ne!(sizes, imix.sizes(4096, &mut rng));
    }

    #[test]
    fn the_frames_left_by_rounding_down_go_to_the_largest_remainders() {
        // Exact shares of 10 frames: 1.25, 6.25 and 2.5.
        let size = FrameSize::WeightPairs(vec![(64, 1.0), (65, 5.0), (66, 2.0)]);
        let sizes = size.sizes(10, &mut rng());
        assert_eq!(counts(&sizes, &[64, 65, 66]), [1, 6, 3]);

        // Exact shares of 2.5, 6.25 and 1.25: the largest remainder first.
        let size = FrameSize::WeightPairs(vec![(64, 2.0), (65, 5.0), (66, 1.0)]);
        let sizes = size.sizes(10, &mut rng());
        assert_eq!(counts(&sizes, &[64, 65, 66]), [3, 6, 1]);
    }

    #[test]
    fn parsing_rejects_a_size_that_cannot_be_generated() {
        let increment = |v| json!({"choice": "increment", "increment": v});
        let random = |v| json!({"choice": "random", "random": v});
        for (size, expected) in [
            (
                increment(json!({"start": 101, "end": 100})),
                "must not exceed",
            ),
            (increment(json!({"step": 0})), "step must be at least 1"),
            (random(json!({"min": 101, "max": 100})), "must not exceed"),
            (custom(json!([])), "custom must not be empty"),
            (custom(json!(null)), "custom must not be empty"),
            (custom(json!([{"weight": -1}])), "weight (-1)"),
            (custom(json!([{"weight": 1e39}])), "weight (inf)"),
            (custom(json!([{"weight": 0}])), "a weight above 0"),
            (json!({"choice": "auto"}), "\"auto\" is not supported"),
            (
                json!({"choice": "weight_pairs", "weight_pairs": {"choice": "other"}}),
                "\"other\" is not supported",
            ),
            (
                json!({"choice": "weight_pairs", "weight_pairs": {"predefined": "my_imix"}}),
                "\"my_imix\" is not supported",
            ),
        ] {
            let msg = parse(size.clone())
                .expect_err(&size.to_string())
                .to_string();
            assert!(msg.contains(expected), "{size}: {msg}");
        }
    }

    #[test]
    fn parsing_rejects_a_size_no_port_can_send() {
        // 14022 is the longest frame at the largest MTU, with its FCS.
        let largest = |size: u32| {
            [
                json!({"choice": "fixed", "fixed": size}),
                json!({"choice": "increment", "increment": {"end": size}}),
                json!({"choice": "random", "random": {"max": size}}),
                custom(json!([{"size": 64}, {"size": size}])),
            ]
        };
        for size in largest(14022) {
            parse(size.clone()).unwrap_or_else(|e| panic!("{size}: {e}"));
        }
        for too_large in [14023, u32::MAX] {
            for size in largest(too_large) {
                let msg = parse(size.clone())
                    .expect_err(&size.to_string())
                    .to_string();
                assert!(msg.contains(&format!("({too_large})")), "{msg}");
                assert!(msg.contains("limit of 14022"), "{msg}");
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use std::convert::Infallible;

    use rand::TryRng;

    use super::*;
    use crate::daemon::otg::pattern::MAX_PATTERN_PERIOD;

    /// Increments draw nothing.
    struct NoRng;

    impl TryRng for NoRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unreachable!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unreachable!()
        }

        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
            unreachable!()
        }
    }

    // Sizes as parsing accepts them: start <= end <= MAX_SIZE and step >= 1.
    fn any_increment() -> FrameSize {
        let end: u32 = kani::any_where(|e| *e <= MAX_SIZE);
        let start: u32 = kani::any_where(|s| *s <= end);
        let step: u32 = kani::any_where(|s| *s >= 1);
        FrameSize::Increment { start, end, step }
    }

    // Bounded to tables of 4 frames, which covers cycles shorter than the
    // table (a partial one included) and longer than it. A symbolic length is
    // too slow with the full size range.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn the_total_of_increment_sizes_is_the_sum_of_the_table() {
        let size = any_increment();
        let len: usize = 4;
        let mut sum = 0u64;
        for s in size.sizes(len, &mut NoRng) {
            assert!(size.min() <= s && s <= size.max());
            sum += u64::from(s);
        }
        assert_eq!(size.total(len), sum);
    }

    // Three pairs with weights 1..=7 over the shortest table that drawn sizes
    // have. Arbitrary float weights are too slow to prove. Each size of the
    // table is taken from these counts, so a sum other than the length would
    // make `expand` index out of bounds.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn weighted_shares_fill_the_table() {
        let weight = || f32::from(kani::any_where(|w: &u8| *w >= 1 && *w <= 7));
        let pairs = [(64, weight()), (128, weight()), (256, weight())];
        const LEN: usize = 4096;

        let counts = shares(LEN, &pairs);

        assert_eq!(counts.len(), 3);
        assert_eq!(counts[0] + counts[1] + counts[2], LEN);
    }

    // Header cycles as `combine_period` limits them.
    #[kani::proof]
    fn a_drawn_table_holds_whole_header_cycles() {
        let h: u64 = kani::any_where(|h| *h >= 1 && *h <= MAX_PATTERN_PERIOD);
        let len = drawn_table_len(h);
        assert!(len % h == 0);
        assert!(len >= 4096);
        assert!(if h >= 4096 { len == h } else { len < 8192 });
    }
}
