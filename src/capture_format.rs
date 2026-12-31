//! The capture file formats that pktflow writes and reads.

use std::{
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    time::Duration,
};

use anyhow::{Context, Result, ensure};

/// Format of a capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    Pcap,
    Pcapng,
}

impl CaptureFormat {
    /// The extension of the names of files of this format.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Pcapng => "pcapng",
        }
    }
}

/// Length of the header of a pcap file.
pub const PCAP_HEADER_LEN: usize = 24;

/// Length of the header of a record of a pcap file.
const PCAP_RECORD_HEADER_LEN: usize = 16;

/// First bytes of a little-endian pcap file with microsecond time stamps.
/// Microseconds, unlike nanoseconds, are known to every reader.
const PCAP_MAGIC: [u8; 4] = 0xa1b2_c3d4_u32.to_le_bytes();

const PCAP_VERSION: (u16, u16) = (2, 4);

/// The link type of Ethernet frames.
const LINKTYPE_ETHERNET: u32 = 1;

/// The header of a pcap file of Ethernet frames of which at most `snaplen`
/// bytes are kept.
pub fn pcap_file_header(snaplen: u32) -> [u8; PCAP_HEADER_LEN] {
    let mut header = [0; PCAP_HEADER_LEN];
    header[..4].copy_from_slice(&PCAP_MAGIC);
    header[4..6].copy_from_slice(&PCAP_VERSION.0.to_le_bytes());
    header[6..8].copy_from_slice(&PCAP_VERSION.1.to_le_bytes());
    // thiszone and sigfigs stay 0.
    header[16..20].copy_from_slice(&snaplen.to_le_bytes());
    header[20..].copy_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    header
}

/// Appends to `out` the record of a frame of `original_len` bytes, of which
/// `data` was captured `time` after the Unix epoch.
pub fn encode_pcap_record(out: &mut Vec<u8>, time: Duration, original_len: u32, data: &[u8]) {
    // The format has 32 bits for the seconds, which last until 2106, and for
    // the length, which no frame comes near.
    for field in [
        time.as_secs() as u32,
        time.subsec_micros(),
        data.len() as u32,
        original_len,
    ] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// A captured frame, to be written to a pcap file.
pub struct PcapRecord<'a> {
    /// Since the Unix epoch.
    pub time: Duration,
    pub original_len: u32,
    pub data: &'a [u8],
}

/// Writes a pcap file.
pub struct PcapWriter<W> {
    out: W,
    /// Where a batch is encoded, kept for its allocation.
    buffer: Vec<u8>,
    /// Set after a failed write, which may have left part of a record behind.
    failed: bool,
}

impl<W: Write> PcapWriter<W> {
    /// Writes the file header.
    pub fn new(mut out: W, snaplen: u32) -> io::Result<Self> {
        out.write_all(&pcap_file_header(snaplen))?;
        Ok(Self {
            out,
            buffer: Vec::new(),
            failed: false,
        })
    }

    /// Appends the records of `batch` with one write. After a failed write
    /// every later one fails too, because what follows an incomplete record
    /// cannot be read.
    pub fn write_records<'a>(
        &mut self,
        batch: impl IntoIterator<Item = PcapRecord<'a>>,
    ) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "an earlier write to the capture file failed",
            ));
        }
        self.buffer.clear();
        for record in batch {
            encode_pcap_record(
                &mut self.buffer,
                record.time,
                record.original_len,
                record.data,
            );
        }
        let written = self.out.write_all(&self.buffer);
        self.failed = written.is_err();
        written
    }
}

/// A run of packets of a capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    /// Position of the first packet, counted from 1.
    pub start: NonZeroU64,
    /// The most packets.
    pub count: NonZeroU64,
}

/// What of a capture file makes up a capture file of a [`Slice`] of it: `head`
/// followed by the `len` bytes of the file from `offset`.
#[derive(Debug, PartialEq, Eq)]
pub struct Excerpt {
    pub head: Vec<u8>,
    pub offset: u64,
    pub len: u64,
}

/// Finds `slice` in a capture file, reading no packet data. An incomplete
/// record at the end, as a full disk leaves behind, is left out.
pub fn locate(file: impl Read + Seek, format: CaptureFormat, slice: Slice) -> Result<Excerpt> {
    let mut file = Records::new(file)?;
    match format {
        CaptureFormat::Pcap => locate_pcap(&mut file, slice),
        CaptureFormat::Pcapng => locate_pcapng(&mut file, slice),
    }
}

/// A capture file, read from front to back.
struct Records<R> {
    file: BufReader<R>,
    /// Of the next byte to read.
    position: u64,
    /// The length of the file when it was opened.
    len: u64,
}

impl<R: Read + Seek> Records<R> {
    fn new(mut file: R) -> Result<Self> {
        let len = file
            .seek(SeekFrom::End(0))
            .context("failed to find the end of the capture file")?;
        file.rewind()
            .context("failed to go to the start of the capture file")?;
        Ok(Self {
            file: BufReader::new(file),
            position: 0,
            len,
        })
    }

    /// Whether the file holds `len` more bytes.
    fn holds(&self, len: u64) -> bool {
        len <= self.len - self.position
    }

    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.file.read_exact(&mut bytes).with_context(|| {
            format!("failed to read the capture file at byte {}", self.position)
        })?;
        self.position += N as u64;
        Ok(bytes)
    }

    /// Appends the next `len` bytes, which the file must hold, to `out`.
    fn read_into(&mut self, out: &mut Vec<u8>, len: u32) -> Result<()> {
        let at = out.len();
        out.resize(at + len as usize, 0);
        self.file.read_exact(&mut out[at..]).with_context(|| {
            format!("failed to read the capture file at byte {}", self.position)
        })?;
        self.position += u64::from(len);
        Ok(())
    }

    fn skip(&mut self, len: u32) -> Result<()> {
        self.file.seek_relative(len.into()).with_context(|| {
            format!("failed to read the capture file at byte {}", self.position)
        })?;
        self.position += u64::from(len);
        Ok(())
    }
}

/// Which packets, counted from 0, a slice takes of those of a file.
struct Wanted {
    first: u64,
    end: u64,
    /// Packets passed so far.
    passed: u64,
    /// Where the first packet of the slice starts, and where the last one so
    /// far ends.
    found: Option<(u64, u64)>,
}

impl Wanted {
    fn new(slice: Slice) -> Self {
        let first = slice.start.get() - 1;
        Self {
            first,
            end: first.saturating_add(slice.count.get()),
            passed: 0,
            found: None,
        }
    }

    fn has_more(&self) -> bool {
        self.passed < self.end
    }

    /// Counts the packet from `start` to `end` of the file.
    fn pass(&mut self, start: u64, end: u64) {
        if self.passed >= self.first {
            let first_start = self.found.map_or(start, |(first_start, _)| first_start);
            self.found = Some((first_start, end));
        }
        self.passed += 1;
    }

    /// The excerpt of `head` and the packets found.
    fn excerpt(self, head: Vec<u8>) -> Excerpt {
        let head_len = head.len() as u64;
        let (offset, end) = self.found.unwrap_or((head_len, head_len));
        Excerpt {
            head,
            offset,
            len: end - offset,
        }
    }
}

fn locate_pcap(file: &mut Records<impl Read + Seek>, slice: Slice) -> Result<Excerpt> {
    ensure!(
        file.holds(PCAP_HEADER_LEN as u64),
        "the capture file has no whole pcap header at byte 0"
    );
    let head: [u8; PCAP_HEADER_LEN] = file.read()?;
    ensure!(
        head.starts_with(&PCAP_MAGIC),
        "wrong pcap magic at byte 0 of the capture file"
    );
    let mut wanted = Wanted::new(slice);
    while wanted.has_more() && file.holds(PCAP_RECORD_HEADER_LEN as u64) {
        let start = file.position;
        let header: [u8; PCAP_RECORD_HEADER_LEN] = file.read()?;
        let data_len = le_u32(&header, 8);
        if !file.holds(data_len.into()) {
            break;
        }
        file.skip(data_len)?;
        wanted.pass(start, file.position);
    }
    Ok(wanted.excerpt(head.to_vec()))
}

/// Type and total length, which every pcapng block starts with.
const BLOCK_START_LEN: usize = 8;
/// The shortest block: its start, and the total length again.
const MIN_BLOCK_LEN: u32 = 12;
const SECTION_HEADER_BLOCK: u32 = 0x0a0d_0d0a;
const INTERFACE_BLOCK: u32 = 1;
const STATISTICS_BLOCK: u32 = 5;
const PACKET_BLOCK: u32 = 6;
/// Follows the start of a section header block in a little-endian section.
const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;

/// The total length of the block that starts at `position`, if it can be one.
fn block_len(start: &[u8], position: u64) -> Result<u32> {
    let len = le_u32(start, 4);
    ensure!(
        len >= MIN_BLOCK_LEN && len.is_multiple_of(4),
        "block of invalid length {len} at byte {position} of the capture file"
    );
    Ok(len)
}

/// Appends the section header block, which the file starts with, to `head`.
fn read_section_header(file: &mut Records<impl Read + Seek>, head: &mut Vec<u8>) -> Result<()> {
    const NONE: &str = "the capture file has no whole pcapng section header at byte 0";
    ensure!(file.holds(MIN_BLOCK_LEN.into()), NONE);
    let start: [u8; MIN_BLOCK_LEN as usize] = file.read()?;
    ensure!(le_u32(&start, 0) == SECTION_HEADER_BLOCK, NONE);
    ensure!(
        le_u32(&start, BLOCK_START_LEN) == BYTE_ORDER_MAGIC,
        "wrong pcapng byte-order magic at byte {BLOCK_START_LEN} of the capture file"
    );
    let rest = block_len(&start, 0)? - MIN_BLOCK_LEN;
    ensure!(file.holds(rest.into()), NONE);
    head.extend_from_slice(&start);
    file.read_into(head, rest)
}

fn locate_pcapng(file: &mut Records<impl Read + Seek>, slice: Slice) -> Result<Excerpt> {
    // All blocks before the first packet or the statistics.
    let mut head = Vec::new();
    read_section_header(file, &mut head)?;
    let mut in_head = true;
    let mut has_interface = false;
    let mut wanted = Wanted::new(slice);
    while wanted.has_more() && file.holds(BLOCK_START_LEN as u64) {
        let position = file.position;
        let start: [u8; BLOCK_START_LEN] = file.read()?;
        let block_type = le_u32(&start, 0);
        let rest = block_len(&start, position)? - BLOCK_START_LEN as u32;
        if !file.holds(rest.into()) {
            break;
        }
        in_head &= !matches!(block_type, PACKET_BLOCK | STATISTICS_BLOCK);
        if in_head {
            has_interface |= block_type == INTERFACE_BLOCK;
            head.extend_from_slice(&start);
            file.read_into(&mut head, rest)?;
        } else {
            ensure!(
                has_interface,
                "no pcapng interface description before byte {position} of the capture file"
            );
            file.skip(rest)?;
            if block_type == PACKET_BLOCK {
                wanted.pass(position, file.position);
            }
        }
    }
    ensure!(
        has_interface,
        "the capture file has no whole pcapng interface description at byte {}",
        head.len()
    );
    Ok(wanted.excerpt(head))
}

/// The little-endian number at `at`, which `bytes` must hold.
fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io::Cursor};

    use super::*;

    #[test]
    fn the_pcap_file_header_has_the_bytes_of_the_format() {
        assert_eq!(
            pcap_file_header(0x0001_0802),
            [
                0xd4, 0xc3, 0xb2, 0xa1, // magic, microseconds
                0x02, 0x00, 0x04, 0x00, // version 2.4
                0x00, 0x00, 0x00, 0x00, // thiszone
                0x00, 0x00, 0x00, 0x00, // sigfigs
                0x02, 0x08, 0x01, 0x00, // snaplen
                0x01, 0x00, 0x00, 0x00, // Ethernet
            ]
        );
    }

    #[test]
    fn a_pcap_record_has_the_bytes_of_the_format() {
        let mut out = vec![0xee];
        // Whole, then truncated to 2 of 0x0102 bytes.
        encode_pcap_record(&mut out, Duration::new(0x0102_0304, 5_999), 3, &[7, 8, 9]);
        encode_pcap_record(
            &mut out,
            Duration::new(1, 999_999_999),
            0x0102,
            &[0xaa, 0xbb],
        );
        assert_eq!(
            out,
            [
                0xee, // kept
                0x04, 0x03, 0x02, 0x01, // ts_sec
                0x05, 0x00, 0x00, 0x00, // ts_usec
                0x03, 0x00, 0x00, 0x00, // incl_len
                0x03, 0x00, 0x00, 0x00, // orig_len
                7, 8, 9, //
                0x01, 0x00, 0x00, 0x00, // ts_sec
                0x3f, 0x42, 0x0f, 0x00, // ts_usec 999999
                0x02, 0x00, 0x00, 0x00, // incl_len
                0x02, 0x01, 0x00, 0x00, // orig_len
                0xaa, 0xbb,
            ]
        );
    }

    /// Keeps what each write call passes, and fails them all while `broken`,
    /// after keeping half of it, as a full disk does.
    #[derive(Default)]
    struct Disk {
        writes: Vec<Vec<u8>>,
        broken: bool,
    }

    struct Handle<'a>(&'a RefCell<Disk>);

    impl Write for Handle<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut disk = self.0.borrow_mut();
            if disk.broken {
                disk.writes.push(buf[..buf.len() / 2].to_vec());
                return Err(io::Error::other("disk full"));
            }
            disk.writes.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn record(data: &[u8]) -> PcapRecord<'_> {
        PcapRecord {
            time: Duration::new(1, 2000),
            original_len: 100,
            data,
        }
    }

    #[test]
    fn the_pcap_writer_writes_the_header_and_each_batch_at_once() {
        let disk: RefCell<Disk> = Default::default();
        let mut writer = PcapWriter::new(Handle(&disk), 2048).unwrap();
        writer
            .write_records([record(&[1, 2]), record(&[3])])
            .unwrap();
        writer.write_records([record(&[4])]).unwrap();

        let writes = &disk.borrow().writes;
        let mut batch = Vec::new();
        encode_pcap_record(&mut batch, Duration::new(1, 2000), 100, &[1, 2]);
        encode_pcap_record(&mut batch, Duration::new(1, 2000), 100, &[3]);
        let mut second = Vec::new();
        encode_pcap_record(&mut second, Duration::new(1, 2000), 100, &[4]);
        assert_eq!(*writes, [pcap_file_header(2048).to_vec(), batch, second]);
    }

    #[test]
    fn after_a_failed_write_the_pcap_writer_writes_nothing_more() {
        let disk: RefCell<Disk> = Default::default();
        let mut writer = PcapWriter::new(Handle(&disk), 2048).unwrap();
        disk.borrow_mut().broken = true;
        let error = writer.write_records([record(&[1])]).unwrap_err();
        assert_eq!(error.to_string(), "disk full");
        // There is room again, but the file ends in part of a record.
        disk.borrow_mut().broken = false;
        for _ in 0..2 {
            let error = writer.write_records([record(&[2])]).unwrap_err();
            assert!(error.to_string().contains("an earlier write"), "{error}");
        }
        assert_eq!(disk.borrow().writes.len(), 2);

        // A header that cannot be written fails the writer at once.
        disk.borrow_mut().broken = true;
        assert!(PcapWriter::new(Handle(&disk), 2048).is_err());
    }

    fn slice(start: u64, count: u64) -> Slice {
        Slice {
            start: NonZeroU64::new(start).unwrap(),
            count: NonZeroU64::new(count).unwrap(),
        }
    }

    const PCAP_HEAD: [u8; 24] = [
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 1, 0, 0, 0,
    ];

    /// A pcap record of `len` bytes: `16 + len` bytes.
    fn pcap_record(len: u8) -> Vec<u8> {
        let mut record = vec![
            9, 0, 0, 0, 8, 0, 0, 0, // time
            len, 0, 0, 0, // incl_len
            200, 0, 0, 0, // orig_len
        ];
        record.extend(vec![len; len.into()]);
        record
    }

    /// Records of 17, 18, and 19 bytes, at 24, 41, and 59.
    fn pcap_file() -> Vec<u8> {
        [
            PCAP_HEAD.to_vec(),
            pcap_record(1),
            pcap_record(2),
            pcap_record(3),
        ]
        .concat()
    }

    fn found(file: &[u8], format: CaptureFormat, start: u64, count: u64) -> Excerpt {
        locate(Cursor::new(file), format, slice(start, count)).unwrap()
    }

    fn excerpt(head: &[u8], offset: u64, len: u64) -> Excerpt {
        Excerpt {
            head: head.to_vec(),
            offset,
            len,
        }
    }

    #[test]
    fn a_slice_of_a_pcap_file_is_its_header_and_a_run_of_records() {
        let file = pcap_file();
        for (start, count, offset, len) in [
            (1, 1, 24, 17),
            (1, 2, 24, 35),
            (2, 1, 41, 18),
            (2, 2, 41, 37),
            // Fewer than asked for.
            (3, 5, 59, 19),
            (1, u64::MAX, 24, 54),
            // None: only the header.
            (4, 1, 24, 0),
            (u64::MAX, u64::MAX, 24, 0),
        ] {
            assert_eq!(
                found(&file, CaptureFormat::Pcap, start, count),
                excerpt(&PCAP_HEAD, offset, len),
                "{count} from {start}"
            );
        }
        assert_eq!(
            found(&PCAP_HEAD, CaptureFormat::Pcap, 1, 100),
            excerpt(&PCAP_HEAD, 24, 0)
        );
    }

    #[test]
    fn an_incomplete_record_at_the_end_of_a_pcap_file_is_left_out() {
        let file = pcap_file();
        // Cut within the header and within the data of the third record.
        for end in (59..file.len()).rev() {
            assert_eq!(
                found(&file[..end], CaptureFormat::Pcap, 1, 100),
                excerpt(&PCAP_HEAD, 24, 35),
                "cut at {end}"
            );
            assert_eq!(
                found(&file[..end], CaptureFormat::Pcap, 3, 1),
                excerpt(&PCAP_HEAD, 24, 0),
                "cut at {end}"
            );
        }
        // A length far beyond the file.
        let mut huge = file;
        huge[59 + 8..59 + 12].copy_from_slice(&[0xff; 4]);
        assert_eq!(
            found(&huge, CaptureFormat::Pcap, 1, 100),
            excerpt(&PCAP_HEAD, 24, 35)
        );
    }

    fn locate_error(file: &[u8], format: CaptureFormat) -> String {
        format!(
            "{:#}",
            locate(Cursor::new(file), format, slice(1, 100)).unwrap_err()
        )
    }

    #[test]
    fn a_file_that_is_no_pcap_file_is_an_error() {
        for len in [0, 4, 23] {
            let msg = locate_error(&PCAP_HEAD[..len], CaptureFormat::Pcap);
            assert!(msg.contains("byte 0"), "{msg}");
            assert!(msg.contains("header"), "{msg}");
        }
        let mut file = pcap_file();
        // Nanosecond time stamps, which are never written.
        file[..4].copy_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
        let msg = locate_error(&file, CaptureFormat::Pcap);
        assert!(msg.contains("byte 0"), "{msg}");
        assert!(msg.contains("magic"), "{msg}");
    }

    const SECTION_HEADER: [u8; 28] = [
        0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, // type, length
        0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, // byte-order magic, version 1.0
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // section length
        28, 0, 0, 0,
    ];
    const INTERFACE: [u8; 20] = [
        1, 0, 0, 0, 20, 0, 0, 0, // type, length
        1, 0, 0, 0, 0, 8, 0, 0, // Ethernet, snaplen
        20, 0, 0, 0,
    ];
    const STATISTICS: [u8; 24] = [
        5, 0, 0, 0, 24, 0, 0, 0, // type, length
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // interface, time
        24, 0, 0, 0,
    ];

    /// An Enhanced Packet Block of `len` bytes of data.
    fn packet_block(len: u8) -> Vec<u8> {
        let padded = usize::from(len).next_multiple_of(4);
        let total = [32 + padded as u8, 0, 0, 0];
        let mut data = vec![len; len.into()];
        data.resize(padded, 0);
        [
            &[6, 0, 0, 0][..],
            &total,
            &[0; 12], // interface, time
            &[len, 0, 0, 0, 200, 0, 0, 0],
            &data,
            &total,
        ]
        .concat()
    }

    fn pcapng_head() -> Vec<u8> {
        [&SECTION_HEADER[..], &INTERFACE].concat()
    }

    /// Packet blocks of 36, 40, and 44 bytes, at 48, 84, and 124, followed by
    /// statistics at 168.
    fn pcapng_file() -> Vec<u8> {
        [
            pcapng_head(),
            packet_block(1),
            packet_block(5),
            packet_block(9),
            STATISTICS.to_vec(),
        ]
        .concat()
    }

    #[test]
    fn a_slice_of_a_pcapng_file_is_its_head_and_a_run_of_packet_blocks() {
        let file = pcapng_file();
        assert_eq!(file.len(), 192);
        let head = pcapng_head();
        for (start, count, offset, len) in [
            (1, 1, 48, 36),
            (1, 2, 48, 76),
            (2, 1, 84, 40),
            // The statistics of the whole capture are left out.
            (2, 2, 84, 84),
            (3, 5, 124, 44),
            (1, u64::MAX, 48, 120),
            (4, 1, 48, 0),
            (u64::MAX, u64::MAX, 48, 0),
        ] {
            assert_eq!(
                found(&file, CaptureFormat::Pcapng, start, count),
                excerpt(&head, offset, len),
                "{count} from {start}"
            );
        }
        for empty in [head.clone(), [&head[..], &STATISTICS].concat()] {
            assert_eq!(
                found(&empty, CaptureFormat::Pcapng, 1, 100),
                excerpt(&head, 48, 0)
            );
        }
    }

    #[test]
    fn an_incomplete_block_at_the_end_of_a_pcapng_file_is_left_out() {
        let file = pcapng_file();
        for end in (124..168).rev() {
            assert_eq!(
                found(&file[..end], CaptureFormat::Pcapng, 1, 100),
                excerpt(&pcapng_head(), 48, 76),
                "cut at {end}"
            );
        }
        // A length far beyond the file.
        let mut huge = file;
        huge[128..132].copy_from_slice(&[0xfc, 0xff, 0xff, 0xff]);
        assert_eq!(
            found(&huge, CaptureFormat::Pcapng, 1, 100),
            excerpt(&pcapng_head(), 48, 76)
        );
    }

    #[test]
    fn a_bad_pcapng_block_length_is_an_error() {
        for (at, length) in [(0, 0u8), (28, 8), (48, 0), (84, 8), (124, 13), (168, 0)] {
            let mut file = pcapng_file();
            file[at + 4..at + 8].copy_from_slice(&[length, 0, 0, 0]);
            let msg = locate_error(&file, CaptureFormat::Pcapng);
            assert!(msg.contains(&format!("length {length} ")), "{msg}");
            assert!(msg.contains(&format!("byte {at}")), "{msg}");
        }
    }

    #[test]
    fn a_pcapng_file_without_a_whole_head_is_an_error() {
        let head = pcapng_head();
        for len in 0..head.len() {
            let msg = locate_error(&head[..len], CaptureFormat::Pcapng);
            let at = if len < 28 { "byte 0" } else { "byte 28" };
            assert!(msg.contains(at), "{len}: {msg}");
        }
        // Packets without an interface.
        let msg = locate_error(
            &[&SECTION_HEADER[..], &packet_block(1)].concat(),
            CaptureFormat::Pcapng,
        );
        assert!(msg.contains("interface description"), "{msg}");
        assert!(msg.contains("byte 28"), "{msg}");

        let msg = locate_error(&pcap_file(), CaptureFormat::Pcapng);
        assert!(msg.contains("section header at byte 0"), "{msg}");
        // Big-endian, which is never written.
        let mut big_endian = pcapng_file();
        big_endian[8..12].copy_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d]);
        let msg = locate_error(&big_endian, CaptureFormat::Pcapng);
        assert!(msg.contains("byte-order magic at byte 8"), "{msg}");
    }
}
