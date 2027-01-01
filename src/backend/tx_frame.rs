//! A frame to send, kept without its long runs of zeros, and the writing of it
//! into a buffer that is reused for one frame after the other.

use std::ops::Range;

/// A frame as it is sent: its first bytes (the head), and its last bytes before
/// any long run of zeros at its end (the tail). All other bytes are zero, as
/// most of a payload is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFrame {
    /// The head followed by the tail, in one allocation.
    bytes: Box<[u8]>,
    len: u32,
    head_len: u32,
    /// Where the tail starts in the frame.
    tail_start: u32,
}

/// Shortest run of zeros that a [`TxFrame`] leaves out. Writing a few more
/// zeros is cheaper than a second copy, and a short frame is then written in
/// one go.
const MIN_ZERO_RUN: usize = 64;

impl From<Vec<u8>> for TxFrame {
    /// Leaves out the trailing zeros and the longest run of zeros before them,
    /// each if it has at least [`MIN_ZERO_RUN`] bytes.
    fn from(frame: Vec<u8>) -> Self {
        let len = u32::try_from(frame.len()).expect("a frame is shorter than 4 GiB");
        let last_set = frame.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
        let end = if frame.len() - last_set >= MIN_ZERO_RUN {
            last_set
        } else {
            frame.len()
        };
        let mut gap = longest_zero_run(&frame[..end]);
        if gap.len() < MIN_ZERO_RUN {
            gap = end..end;
        }
        Self {
            bytes: [&frame[..gap.start], &frame[gap.end..end]]
                .concat()
                .into_boxed_slice(),
            len,
            // Neither is above `len`.
            head_len: gap.start as u32,
            tail_start: gap.end as u32,
        }
    }
}

/// The first of the longest runs of zeros in `bytes`, empty at the end if there
/// is none.
fn longest_zero_run(bytes: &[u8]) -> Range<usize> {
    let mut longest = bytes.len()..bytes.len();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b != 0 {
            start = i + 1;
        } else if i + 1 - start > longest.len() {
            longest = start..i + 1;
        }
    }
    longest
}

/// Where the head and the tail of the frame last written into a buffer are.
/// All zeros, as DPDK leaves the private area of a new mbuf, mean that nothing
/// was written.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Written {
    head_end: u32,
    tail_start: u32,
    tail_end: u32,
}

/// A frame that is longer than the buffer to write it into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTooLong;

/// Zeros what is left in `buf` of the frame that `old` records, apart from the
/// first `head_end` bytes and `tail`, which are about to be written.
#[cold]
#[inline(never)]
fn zero_previous(buf: &mut [u8], old: Written, head_end: usize, tail: &Range<usize>) {
    for range in [0..old.head_end, old.tail_start..old.tail_end] {
        let start = (range.start as usize).max(head_end);
        let end = range.end as usize;
        for part in [start..end.min(tail.start), start.max(tail.end)..end] {
            if !part.is_empty() {
                buf[part].fill(0);
            }
        }
    }
}

impl TxFrame {
    /// Writes the frame to the start of `buf`, which holds zeros but for what
    /// `written` records, and updates the record. Afterwards `buf` holds the
    /// frame and zeros behind it. A frame longer than `buf` changes neither.
    #[inline]
    pub fn write_into(&self, buf: &mut [u8], written: &mut Written) -> Result<(), FrameTooLong> {
        if self.len() > buf.len() {
            return Err(FrameTooLong);
        }
        let (head, tail) = self.parts();
        let new = Written {
            head_end: self.head_len,
            tail_start: self.tail_start,
            // At most the length of the frame.
            tail_end: self.tail_start + tail.len() as u32,
        };
        let tail_range = new.tail_start as usize..new.tail_end as usize;
        // Frames that differ only in their bytes are written over each other.
        // Zeroing is out of line and an empty tail is not copied, which keeps
        // the path for equal ranges short (7 % at 64 bytes).
        if *written != new {
            zero_previous(buf, *written, head.len(), &tail_range);
            *written = new;
        }
        buf[..head.len()].copy_from_slice(head);
        if !tail.is_empty() {
            buf[tail_range].copy_from_slice(tail);
        }
        Ok(())
    }

    /// The head and the tail.
    fn parts(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.head_len as usize)
    }

    /// Length of the frame.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Bytes of the frame that are kept.
    #[cfg(test)]
    pub fn stored_len(&self) -> usize {
        self.bytes.len()
    }

    /// All bytes of the frame.
    #[cfg(test)]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut frame = vec![0; self.len()];
        self.write_into(&mut frame, &mut Written::default())
            .expect("the buffer is as long as the frame");
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_gives_back_the_bytes_it_was_made_of() {
        for frame in [
            vec![],
            vec![0; 60],
            vec![0; 200],
            vec![7; 60],
            vec![7; 200],
            // Only the last byte set, and only the first.
            frame(200, &[(199..200, 1)]),
            frame(200, &[(0..1, 1)]),
            // Short runs of zeros inside, which are kept.
            vec![1, 2, 0, 0, 0, 3, 0, 4, 0, 0],
            // Long runs inside and at the end.
            frame(400, &[(0..2, 1), (100..101, 3), (300..302, 4)]),
            // A typical frame.
            frame(200, &[(0..14, 0xab), (194..200, 0xcd)]),
        ] {
            let tx = TxFrame::from(frame.clone());
            assert_eq!(tx.len(), frame.len(), "{frame:?}");
            assert_eq!(tx.to_bytes(), frame);
        }
    }

    /// Bytes that are kept of `frame`.
    fn kept(frame: Vec<u8>) -> usize {
        TxFrame::from(frame).stored_len()
    }

    #[test]
    fn the_zeros_of_a_payload_are_not_kept() {
        // Headers of 34 bytes with some zeros among them, a payload of zeros
        // and a signature of 6 bytes.
        let mut frame = vec![0; 1518];
        frame[..34].fill(0x11);
        frame[20..22].fill(0);
        frame[1512..].fill(0xcd);

        // The 2 zeros in the headers are kept.
        assert_eq!(kept(frame.clone()), 40);
        assert_eq!(TxFrame::from(frame.clone()).to_bytes(), frame);
        // Without a signature nothing is left behind the headers.
        frame[1512..].fill(0);
        assert_eq!(kept(frame), 34);
        assert_eq!(kept(vec![0; 64]), 0);
        // One allocation, and little besides it for each of 65536 frames.
        assert!(size_of::<TxFrame>() <= 32);
    }

    #[test]
    fn only_a_run_of_at_least_64_zeros_is_left_out() {
        // At the end, after 10 other bytes.
        for (run, stored) in [(63, 73), (64, 10)] {
            let trailing = frame(10 + run, &[(0..10, 1)]);
            assert_eq!(kept(trailing), stored, "{run}");
        }
        // Inside, between 10 and 6 other bytes.
        for (run, stored) in [(63, 79), (64, 16)] {
            let inner = frame(16 + run, &[(0..10, 1), (10 + run..16 + run, 2)]);
            assert_eq!(kept(inner.clone()), stored, "{run}");
            assert_eq!(TxFrame::from(inner.clone()).to_bytes(), inner, "{run}");
        }
        // A frame of the smallest size is written in one go.
        assert_eq!(kept(frame(60, &[(0..14, 1), (54..60, 2)])), 60);
    }

    #[test]
    fn the_longest_run_of_zeros_is_left_out_when_a_shorter_one_follows() {
        // Headers, a payload and a signature with a zero in it.
        let mut signed = frame(1518, &[(0..34, 1), (1512..1518, 2)]);
        signed[1514] = 0;
        assert_eq!(kept(signed), 40);
        // Also a following run that is long enough to be left out itself.
        let two_runs = frame(200, &[(0..1, 1), (101..102, 2), (172..173, 3)]);
        assert_eq!(longest_zero_run(&two_runs[..173]), 1..101);
    }

    #[test]
    fn the_zeros_of_a_run_are_counted_exactly() {
        for run in 64..=67 {
            let inner = frame(16 + run, &[(0..10, 1), (10 + run..16 + run, 2)]);
            assert_eq!(longest_zero_run(&inner), 10..10 + run);
            assert_eq!(kept(inner), 16, "{run}");
        }
    }

    #[test]
    fn writing_into_a_zeroed_buffer_gives_the_frame_and_zeros_behind_it() {
        // With a head, a long run, a tail and zeros at the end.
        let frame = frame(100, &[(0..2, 1), (80..82, 3)]);
        let mut buf = [0; 128];

        TxFrame::from(frame.clone())
            .write_into(&mut buf, &mut Written::default())
            .unwrap();

        assert_eq!(buf[..100], frame);
        assert_eq!(buf[100..], [0; 28]);
    }

    /// A frame of `len` zeros but for `fill` at each of the `ranges`.
    fn frame(len: usize, ranges: &[(Range<usize>, u8)]) -> Vec<u8> {
        let mut frame = vec![0; len];
        for (range, fill) in ranges {
            frame[range.clone()].fill(*fill);
        }
        frame
    }

    /// Writes `frames` one after the other into one buffer, which has to hold
    /// nothing but the last one afterwards, at every step.
    fn write_in_turn(frames: &[&[u8]]) {
        let mut buf = [0; 512];
        let mut written = Written::default();
        for (i, frame) in frames.iter().enumerate() {
            TxFrame::from(frame.to_vec())
                .write_into(&mut buf, &mut written)
                .unwrap();

            let mut expected = [0; 512];
            expected[..frame.len()].copy_from_slice(frame);
            assert_eq!(buf, expected, "frame {i} of {frames:?}");
        }
    }

    /// Where the head of `frame` ends and where its tail is.
    fn ranges(frame: &[u8]) -> (u32, Range<u32>) {
        let mut written = Written::default();
        TxFrame::from(frame.to_vec())
            .write_into(&mut [0; 512], &mut written)
            .unwrap();
        (written.head_end, written.tail_start..written.tail_end)
    }

    #[test]
    fn nothing_of_an_earlier_frame_is_left_in_the_buffer() {
        let long = frame(300, &[(0..20, 1), (294..300, 2)]);
        let short = frame(160, &[(0..14, 3), (154..160, 4)]);
        // The tail of this one overlaps that of `long`.
        let overlapping = frame(297, &[(0..20, 5), (291..297, 6)]);
        // Their heads reach over the tails of `short` and of `long`.
        let long_head = frame(310, &[(0..170, 7), (304..310, 8)]);
        let longer_head = frame(400, &[(0..305, 9)]);
        let full = frame(512, &[(0..512, 10)]);
        let zeros = frame(200, &[]);
        let only_tail = frame(150, &[(145..150, 11)]);
        // The ranges of `long` with other bytes, as from one frame of a flow
        // to the next: equal records must not keep a frame from being written.
        let same_ranges = frame(300, &[(0..20, 12), (294..300, 13)]);
        // What the frames are meant to exercise.
        assert_eq!(ranges(&long), (20, 294..300));
        assert_eq!(ranges(&short), (14, 154..160));
        assert_eq!(ranges(&overlapping), (20, 291..297));
        assert_eq!(ranges(&long_head), (170, 304..310));
        assert_eq!(ranges(&longer_head), (305, 305..305));
        assert_eq!(ranges(&full), (512, 512..512));
        assert_eq!(ranges(&zeros), (0, 0..0));
        assert_eq!(ranges(&only_tail), (0, 145..150));
        assert_eq!(ranges(&same_ranges), ranges(&long));
        let all = [
            &long,
            &short,
            &overlapping,
            &long_head,
            &longer_head,
            &full,
            &zeros,
            &only_tail,
            &same_ranges,
        ];
        for first in all {
            for second in all {
                write_in_turn(&[first, second]);
                for third in all {
                    write_in_turn(&[first, second, third]);
                }
            }
        }
    }

    #[test]
    fn a_frame_with_other_ranges_writes_only_where_either_frame_is() {
        let first = TxFrame::from(frame(300, &[(0..20, 1), (294..300, 2)]));
        let second = frame(250, &[(0..10, 3), (240..250, 4)]);
        let mut buf = [0; 512];
        let mut written = Written::default();
        first.write_into(&mut buf, &mut written).unwrap();
        // Between head and tail of both frames, and behind both of them.
        buf[20..240].fill(0xee);
        buf[300..].fill(0xee);

        TxFrame::from(second)
            .write_into(&mut buf, &mut written)
            .unwrap();

        assert_eq!(buf[20..240], [0xee; 220]);
        assert_eq!(buf[300..], [0xee; 212]);
    }

    #[test]
    fn the_payload_between_head_and_tail_is_not_written() {
        let tx = TxFrame::from(frame(200, &[(0..14, 1), (194..200, 2)]));
        let mut buf = [0; 256];
        let mut written = Written::default();
        tx.write_into(&mut buf, &mut written).unwrap();
        // Not what the buffer may hold, but shows what a second write leaves.
        buf[14..194].fill(0xee);
        buf[200..].fill(0xee);

        tx.write_into(&mut buf, &mut written).unwrap();

        assert_eq!(buf[14..194], [0xee; 180]);
        assert_eq!(buf[200..], [0xee; 56]);
    }

    #[test]
    fn a_frame_longer_than_the_buffer_is_refused_and_changes_nothing() {
        let mut buf = [0; 64];
        let mut written = Written::default();
        let write = |len, fill, buf: &mut [u8; 64], written: &mut Written| {
            TxFrame::from(frame(len, &[(0..14, fill), (len - 6..len, fill)]))
                .write_into(buf, written)
        };

        assert_eq!(write(64, 1, &mut buf, &mut written), Ok(()));
        assert_eq!(buf[..], frame(64, &[(0..14, 1), (58..64, 1)]));
        let before = (buf, written);

        assert_eq!(write(65, 2, &mut buf, &mut written), Err(FrameTooLong));
        assert_eq!((buf, written), before);
        // Also one whose bytes that are kept would fit.
        let zeros = TxFrame::from(vec![0; 65]);
        assert_eq!(zeros.write_into(&mut buf, &mut written), Err(FrameTooLong));
        assert_eq!((buf, written), before);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Longest buffer, and longest frame beyond it, of the step proof.
    const STEP_BUF: usize = 12;
    const STEP_STORED: usize = 6;

    /// A frame whose head and tail are anywhere in it, also shorter than
    /// `STEP_STORED` or longer than the buffer.
    fn any_frame_of_any_size() -> TxFrame {
        let len: u32 = kani::any_where(|len| *len <= STEP_BUF as u32 + 2);
        let stored: u32 = kani::any_where(|n| *n <= STEP_STORED as u32 && *n <= len);
        let head_len: u32 = kani::any_where(|n| *n <= stored);
        let tail_len = stored - head_len;
        let tail_start: u32 = kani::any_where(|at| *at >= head_len && *at <= len - tail_len);
        let bytes: [u8; STEP_STORED] = kani::any();
        TxFrame {
            bytes: bytes[..stored as usize].into(),
            len,
            head_len,
            tail_start,
        }
    }

    fn recorded(written: Written, at: usize) -> bool {
        at < written.head_end as usize
            || (at >= written.tail_start as usize && at < written.tail_end as usize)
    }

    // One step from any buffer that its record describes truly, so by induction
    // it holds after any number of writes.
    #[kani::proof]
    #[kani::unwind(14)]
    fn a_write_into_any_used_buffer_leaves_only_the_frame() {
        let mut buf: [u8; STEP_BUF] = kani::any();
        let mut written = Written {
            head_end: kani::any_where(|n| *n <= STEP_BUF as u32),
            tail_start: kani::any_where(|n| *n <= STEP_BUF as u32),
            tail_end: kani::any_where(|n| *n <= STEP_BUF as u32),
        };
        let i: usize = kani::any_where(|i| *i < STEP_BUF);
        for j in 0..STEP_BUF {
            // The invariant: only what is recorded may differ from zero.
            if !recorded(written, j) {
                buf[j] = 0;
            }
        }
        let (old_buf, old_written) = (buf, written);
        let frame = any_frame_of_any_size();

        match frame.write_into(&mut buf, &mut written) {
            Ok(()) => {
                assert!(frame.len() <= STEP_BUF);
                let head_len = frame.head_len as usize;
                let tail_start = frame.tail_start as usize;
                let tail_len = frame.bytes.len() - head_len;
                let expected = if i < head_len {
                    frame.bytes[i]
                } else if i >= tail_start && i - tail_start < tail_len {
                    frame.bytes[head_len + i - tail_start]
                } else {
                    0
                };
                assert!(buf[i] == expected);
                // The invariant for the next write.
                assert!(recorded(written, i) || buf[i] == 0);
                assert!(written.head_end <= STEP_BUF as u32);
                assert!(written.tail_start <= STEP_BUF as u32);
                assert!(written.tail_end <= STEP_BUF as u32);
            }
            Err(FrameTooLong) => {
                assert!(frame.len() > STEP_BUF);
                assert!(buf[i] == old_buf[i]);
                assert!(written == old_written);
            }
        }
        kani::cover!(old_written != written);
        kani::cover!(frame.len() < STEP_STORED);
        kani::cover!(frame.len() > STEP_BUF);
    }
}
