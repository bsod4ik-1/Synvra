//! ULEB128 and SLEB128 variable-length integer encoders for the DEX format.

/// Encodes an unsigned 32-bit integer into ULEB128 format and appends to `buf`.
pub fn write_uleb128(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
            buf.push(byte);
        } else {
            buf.push(byte);
            break;
        }
    }
}

/// Encodes a signed 32-bit integer into SLEB128 format and appends to `buf`.
pub fn write_sleb128(buf: &mut Vec<u8>, mut val: i32) {
    let mut more = true;
    while more {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        // Check sign bit
        let sign_bit = (byte & 0x40) != 0;
        if (val == 0 && !sign_bit) || (val == -1 && sign_bit) {
            more = false;
            buf.push(byte);
        } else {
            buf.push(byte | 0x80);
        }
    }
}

/// Computes the encoded byte length of a u32 in ULEB128.
pub fn uleb128_len(mut val: u32) -> usize {
    let mut len = 0;
    loop {
        len += 1;
        val >>= 7;
        if val == 0 {
            break;
        }
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uleb128() {
        let mut buf = Vec::new();
        write_uleb128(&mut buf, 0);
        assert_eq!(buf, vec![0x00]);

        buf.clear();
        write_uleb128(&mut buf, 1);
        assert_eq!(buf, vec![0x01]);

        buf.clear();
        write_uleb128(&mut buf, 0x7F);
        assert_eq!(buf, vec![0x7F]);

        buf.clear();
        write_uleb128(&mut buf, 0x80);
        assert_eq!(buf, vec![0x80, 0x01]);

        buf.clear();
        write_uleb128(&mut buf, 0x3FFF);
        assert_eq!(buf, vec![0xFF, 0x7F]);
    }

    #[test]
    fn test_sleb128() {
        let mut buf = Vec::new();
        write_sleb128(&mut buf, 0);
        assert_eq!(buf, vec![0x00]);

        buf.clear();
        write_sleb128(&mut buf, -1);
        assert_eq!(buf, vec![0x7F]);

        buf.clear();
        write_sleb128(&mut buf, -64);
        assert_eq!(buf, vec![0x40]);
    }
}
