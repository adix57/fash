/// Fixed-capacity byte ring buffer used to replay recent PTY output on attach.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    buf: Vec<u8>,
    capacity: usize,
    start: usize,
    len: usize,
}

impl RingBuffer {
    /// Create a ring buffer holding at most `capacity` bytes.
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity],
            capacity,
            start: 0,
            len: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append bytes, evicting the oldest bytes when capacity is exceeded.
    pub fn write(&mut self, data: &[u8]) {
        if self.capacity == 0 || data.is_empty() {
            return;
        }
        if data.len() >= self.capacity {
            // Only the newest `capacity` bytes survive.
            let tail = &data[data.len() - self.capacity..];
            self.buf.copy_from_slice(tail);
            self.start = 0;
            self.len = self.capacity;
            return;
        }
        let cap = self.capacity;
        let overflow = (self.len + data.len()).saturating_sub(cap);
        if overflow > 0 {
            self.start = (self.start + overflow) % cap;
            self.len -= overflow;
        }
        let write_pos = (self.start + self.len) % cap;
        let first = (cap - write_pos).min(data.len());
        self.buf[write_pos..write_pos + first].copy_from_slice(&data[..first]);
        let remaining = data.len() - first;
        if remaining > 0 {
            self.buf[..remaining].copy_from_slice(&data[first..]);
        }
        self.len += data.len();
    }

    /// Copy the current contents out in chronological order.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        if self.len == 0 {
            return out;
        }
        let cap = self.capacity;
        let first = (cap - self.start).min(self.len);
        out.extend_from_slice(&self.buf[self.start..self.start + first]);
        let remaining = self.len - first;
        if remaining > 0 {
            out.extend_from_slice(&self.buf[..remaining]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_and_wraparound() {
        let mut r = RingBuffer::new(8);
        assert!(r.is_empty());
        r.write(b"abc");
        assert_eq!(r.snapshot(), b"abc");

        r.write(b"def");
        assert_eq!(r.snapshot(), b"abcdef");
        assert_eq!(r.len(), 6);

        // Overflow by two bytes: "ab" evicted, wraps to buffer start.
        r.write(b"ghij");
        assert_eq!(r.snapshot(), b"cdefghij");
        assert_eq!(r.len(), 8);

        // Single byte wrap several times.
        r.write(b"1");
        assert_eq!(r.snapshot(), b"defghij1");
        r.write(b"2");
        assert_eq!(r.snapshot(), b"efghij12");
        r.write(b"34");
        assert_eq!(r.snapshot(), b"ghij1234");
    }

    #[test]
    fn write_larger_than_capacity_keeps_tail() {
        let mut r = RingBuffer::new(8);
        r.write(b"hello");
        r.write(b"0123456789");
        assert_eq!(r.snapshot(), b"23456789");
        r.write(b"xyz");
        assert_eq!(r.snapshot(), b"56789xyz");
    }

    #[test]
    fn zero_capacity_and_empty_writes_are_noops() {
        let mut r = RingBuffer::new(0);
        r.write(b"abc");
        assert!(r.is_empty());
        assert_eq!(r.snapshot(), b"");

        let mut r = RingBuffer::new(4);
        r.write(b"");
        r.write(b"ab");
        r.write(b"");
        assert_eq!(r.snapshot(), b"ab");
    }

    #[test]
    fn matches_naive_model_under_random_chunks() {
        let mut r = RingBuffer::new(64);
        let mut model: Vec<u8> = Vec::new();
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for step in 0..500 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = (state as usize >> 33) % 40;
            let data: Vec<u8> = (0..len).map(|i| ((step + i) % 251) as u8).collect();
            r.write(&data);
            model.extend_from_slice(&data);
            if model.len() > 64 {
                let excess = model.len() - 64;
                model.drain(..excess);
            }
            assert_eq!(r.snapshot(), model);
            assert_eq!(r.len(), model.len());
        }
    }
}
