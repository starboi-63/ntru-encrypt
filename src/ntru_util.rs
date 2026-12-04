use crate::convolution_polynomial::*;
use crate::param_gen::digits_per_byte;
use crate::params::NtruParams;

// Message byte length uses a big-endian u32 because zero padding is otherwise ambiguous.
const HEADER_BYTES: usize = 4;

/// Encodes a message as plaintext blocks for provided parameters.
pub fn serialize(message: Vec<u8>, params: NtruParams) -> Vec<ConvPoly> {
    assert!(
        message.len() <= u32::MAX as usize,
        "serialize: message length must fit in a u32 header"
    );

    let digit_count = digits_per_byte(params.p());
    let header_digit_count = HEADER_BYTES * digit_count;

    // Encode length header and message bytes as base-p digits.
    let total_digits = header_digit_count + message.len() * digit_count;
    let mut digits = Vec::with_capacity(total_digits);
    for byte in (message.len() as u32).to_be_bytes() {
        digits.extend(byte_to_digits(byte, params.p(), digit_count));
    }
    for byte in message {
        digits.extend(byte_to_digits(byte, params.p(), digit_count));
    }

    // Split digits into blocks and pad final block with zeros.
    let num_blocks = total_digits.div_ceil(params.n());
    digits.resize(num_blocks * params.n(), 0);

    digits
        .chunks(params.n())
        .map(|chunk| ConvPoly {
            coeffs: chunk.to_vec(),
        })
        .collect()
}

/// Decodes plaintext blocks for provided parameters.
pub fn deserialize(plaintext_blocks: Vec<ConvPoly>, params: NtruParams) -> Vec<u8> {
    let digit_count = digits_per_byte(params.p());
    let header_digit_count = HEADER_BYTES * digit_count;

    // Concatenate block coefficients and restore trailing zeros removed by trim.
    let mut digits = Vec::with_capacity(plaintext_blocks.len() * params.n());
    for block in &plaintext_blocks {
        let mut coeffs = block.coeffs.clone();
        coeffs.resize(params.n(), 0);
        digits.extend_from_slice(&coeffs);
    }

    if digits.len() < header_digit_count {
        return Vec::new();
    }

    // Read big-endian u32 length header.
    let mut len_bytes = [0u8; HEADER_BYTES];
    for (i, byte) in len_bytes.iter_mut().enumerate() {
        let start = i * digit_count;
        *byte = digits_to_byte(&digits[start..start + digit_count], params.p());
    }

    // Clamp message length to available bytes.
    let available = (digits.len() - header_digit_count) / digit_count;
    let message_len = (u32::from_be_bytes(len_bytes) as usize).min(available);

    let mut message = Vec::with_capacity(message_len);
    for i in 0..message_len {
        let start = header_digit_count + i * digit_count;
        message.push(digits_to_byte(
            &digits[start..start + digit_count],
            params.p(),
        ));
    }
    message
}

/// Encodes a byte as center-lifted base-p digits.
fn byte_to_digits(byte: u8, p: i32, digit_count: usize) -> Vec<i32> {
    let mut value = i32::from(byte);
    let mut digits = vec![0; digit_count];
    for slot in digits.iter_mut().rev() {
        *slot = center_lift(value % p, p);
        value /= p;
    }
    digits
}

/// Decodes base-p digits into a byte.
fn digits_to_byte(digits: &[i32], p: i32) -> u8 {
    let mut value: u32 = 0;
    for &d in digits {
        value = value * p as u32 + d.rem_euclid(p) as u32;
    }
    value as u8
}
