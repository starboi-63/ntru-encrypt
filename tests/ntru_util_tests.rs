#[cfg(test)]
mod ntru_util_tests {
    use ntru_encrypt::convolution_polynomial::center_lift;
    use ntru_encrypt::ntru_util::{deserialize, serialize};
    use ntru_encrypt::NtruParams;

    /// Verifies serialize followed by deserialize returns any message unchanged.
    fn assert_roundtrip(message: Vec<u8>) {
        assert_roundtrip_for_params(message, NtruParams::default());
    }

    /// Verifies parameter-aware serialization returns any message unchanged.
    fn assert_roundtrip_for_params(message: Vec<u8>, params: NtruParams) {
        let plaintext_blocks = serialize(message.clone(), params);
        assert_plaintext_blocks(&plaintext_blocks, params);
        assert_eq!(
            deserialize(plaintext_blocks, params),
            message,
            "serialize/deserialize round-trip failed"
        );
    }

    /// Verifies plaintext blocks match provided parameters.
    fn assert_plaintext_blocks(plaintext_blocks: &[ntru_encrypt::ConvPoly], params: NtruParams) {
        assert!(
            !plaintext_blocks.is_empty(),
            "serialize must produce at least one block"
        );
        for block in plaintext_blocks {
            assert_eq!(
                block.coeffs.len(),
                params.n(),
                "each block must be exactly N coeffs"
            );
            assert!(
                block
                    .coeffs
                    .iter()
                    .all(|&coefficient| center_lift(coefficient, params.p()) == coefficient),
                "plaintext block coefficients must be center-lifted mod p"
            );
        }
    }

    #[test]
    fn test_roundtrip_all_byte_values() {
        // Exhaustively covers every byte 0 to 255, including NUL and high bytes.
        assert_roundtrip((0u8..=255).collect());
    }

    #[test]
    fn test_roundtrip_empty() {
        assert_roundtrip(vec![]);
    }

    #[test]
    fn test_roundtrip_text() {
        assert_roundtrip(b"the quick brown fox jumps over the lazy dog".to_vec());
    }

    #[test]
    fn test_roundtrip_embedded_and_trailing_nuls() {
        // Length framing preserves interior and trailing NUL bytes.
        assert_roundtrip(vec![b'a', 0, 0, b'b', 0]);
        assert_roundtrip(vec![0, 0, 0]);
    }

    #[test]
    fn test_roundtrip_multiblock() {
        // Exceeds one block's payload capacity and spans multiple blocks.
        let message: Vec<u8> = (0..500u32).map(|i| (i % 256) as u8).collect();
        let params = NtruParams::default();
        let plaintext_blocks = serialize(message.clone(), params);
        assert!(
            plaintext_blocks.len() > 1,
            "500-byte message should span multiple blocks"
        );
        assert_eq!(deserialize(plaintext_blocks, params), message);
    }

    #[test]
    fn test_roundtrip_custom_params() {
        let params = NtruParams::new(17, 5).unwrap();
        let message: Vec<u8> = (0u8..=255).collect();
        assert_roundtrip_for_params(message, params);
    }

    #[test]
    fn test_deserialize_no_blocks() {
        // Degenerate input (no blocks) decodes to the empty message without panicking.
        assert_eq!(deserialize(vec![], NtruParams::default()), Vec::<u8>::new());
    }
}
