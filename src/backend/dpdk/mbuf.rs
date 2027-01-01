use std::{
    ffi::c_void,
    mem::MaybeUninit,
    ops::Index,
    ptr::null_mut,
    slice::{from_raw_parts, from_raw_parts_mut},
};

use anyhow::{Error, Result};

use crate::backend::{
    dpdk::ffi,
    tx_frame::{TxFrame, Written},
};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mbuf {
    ptr: *mut ffi::dpdk_mbuf_t,
}

impl Mbuf {
    pub(super) fn as_ptr(&self) -> *mut ffi::dpdk_mbuf_t {
        self.ptr
    }

    pub fn len(&self) -> usize {
        unsafe { ffi::dpdk_mbuf_data_len(self.ptr) as usize }
    }

    pub fn data(&self) -> &[u8] {
        unsafe {
            let ptr = ffi::dpdk_mbuf_data(self.ptr) as *const u8;
            from_raw_parts(ptr, self.len())
        }
    }
}

#[derive(Debug)]
pub struct MbufBurst<const N: usize> {
    pub(super) ptrs: [MaybeUninit<Mbuf>; N],
    start: usize,
    len: usize,
}

impl<const N: usize> MbufBurst<N> {
    pub fn new() -> Self {
        Self {
            ptrs: [MaybeUninit::uninit(); N],
            start: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn as_mut_ptr(&mut self) -> *mut *mut ffi::dpdk_mbuf_t {
        unsafe { self.ptrs.as_mut_ptr().add(self.start).cast() }
    }

    pub(super) fn set_len(&mut self, n: usize) {
        self.len = n;
    }

    /// Makes `frames`, one for each mbuf, the data of the mbufs, writing only
    /// what differs from the zeros and the recorded frame that an mbuf holds.
    /// After an error the burst must not be sent, as lengths may be set.
    ///
    /// # Safety
    ///
    /// The mbufs must be of a [`super::mempool::TxPool`], just allocated.
    pub(super) unsafe fn write_frames(&mut self, frames: &[&TxFrame]) -> Result<()> {
        // The error for every frame that is too long for an mbuf.
        let too_long = || Error::msg("Frame does not fit in mbuf");
        assert_eq!(frames.len(), self.len, "a burst takes one frame per mbuf");
        let mut lens = [0; N];
        for (len, frame) in lens.iter_mut().zip(frames) {
            *len = u16::try_from(frame.len()).map_err(|_| too_long())?;
        }
        let mut data = [null_mut::<c_void>(); N];
        let mut records = [null_mut::<c_void>(); N];
        // Safety: the burst holds the `len` mbufs, and `len` is at most `N`,
        // the length of each array.
        let room = unsafe {
            ffi::dpdk_mbuf_prepare_tx(
                self.as_mut_ptr(),
                lens.as_ptr(),
                self.len as u16,
                data.as_mut_ptr(),
                records.as_mut_ptr(),
            )
        };
        for ((frame, data), record) in frames.iter().zip(data).zip(records) {
            // Safety: the data of a new mbuf starts its data room behind the
            // headroom, of `room` bytes. The private area of a Tx pool holds a
            // `Written`, apart from the data room.
            let (buf, written) = unsafe {
                (
                    from_raw_parts_mut(data.cast::<u8>(), room.into()),
                    &mut *record.cast::<Written>(),
                )
            };
            frame.write_into(buf, written).map_err(|_| too_long())?;
        }
        Ok(())
    }

    /// Asks the CPU to load the first and the last data byte of every mbuf.
    pub(super) fn prefetch_data(&self) {
        let len = u16::try_from(self.len).expect("a burst holds at most u16::MAX mbufs");
        // Safety: the `len` pointers from `start` are those of the mbufs that
        // the burst holds, and `Mbuf` is a transparent wrapper of one.
        unsafe {
            let ptrs = self.ptrs.as_ptr().add(self.start).cast();
            ffi::dpdk_mbuf_prefetch_data(ptrs, len);
        }
    }

    /// Marks the first `n` mbufs as consumed by DPDK (they must not be freed on Drop).
    pub(super) fn consume(&mut self, n: usize) {
        self.start += n;
        self.len -= n;
    }

    #[allow(unused)]
    pub fn iter(&self) -> Iter<'_, N> {
        Iter {
            burst: self,
            index: 0,
        }
    }
}

impl<const N: usize> Drop for MbufBurst<N> {
    fn drop(&mut self) {
        for i in 0..self.len {
            let idx = self.start + i;
            unsafe {
                let ptr = self.ptrs[idx].assume_init_ref();
                ffi::dpdk_mbuf_free(ptr.ptr);
            }
        }
    }
}

impl<const N: usize> Index<usize> for MbufBurst<N> {
    type Output = Mbuf;

    fn index(&self, index: usize) -> &Self::Output {
        assert!(index < self.len);
        let idx = self.start + index;
        unsafe { self.ptrs[idx].assume_init_ref() }
    }
}

#[allow(unused)]
pub struct Iter<'a, const N: usize> {
    burst: &'a MbufBurst<N>,
    index: usize,
}

impl<'a, const N: usize> Iterator for Iter<'a, N> {
    type Item = &'a Mbuf;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.burst.len {
            return None;
        }
        let ptr = &self.burst[self.index];
        self.index += 1;
        Some(ptr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_frames_rejects_a_length_above_u16_without_calling_dpdk() {
        // DPDK would dereference the null pointer and crash the test.
        let mut burst = MbufBurst::<1>::new();
        burst.ptrs[0].write(Mbuf { ptr: null_mut() });
        burst.set_len(1);
        let frame = TxFrame::from(vec![0; usize::from(u16::MAX) + 1]);

        // Safety: fails before the mbuf is used.
        let err = unsafe { burst.write_frames(&[&frame]) }.unwrap_err();

        assert_eq!(err.to_string(), "Frame does not fit in mbuf");
    }
}
