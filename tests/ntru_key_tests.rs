#[cfg(test)]
mod ntru_key_tests {
    use ntru_encrypt::{
        convolution_polynomial::{ternary_polynomial, ConvPoly},
        ntru_key::{NtruKeyPair, NtruPublicKey},
        NtruParams,
    };
    use rand::Rng;

    #[test]
    fn test_poly_byte_roundtrip() {
        // A random ternary polynomial must survive a byte round-trip.
        let n = rand::thread_rng().gen_range(1..=15);
        let num_ones = rand::thread_rng().gen_range(0..=n);
        let num_neg_ones = rand::thread_rng().gen_range(0..=(n - num_ones));
        let poly = ternary_polynomial(n, num_ones, num_neg_ones);

        let bytes = poly.to_be_bytes();
        assert_eq!(
            ConvPoly::from_be_bytes(&bytes),
            poly,
            "polynomial byte round-trip failed"
        );
    }

    #[test]
    fn test_public_key_byte_roundtrip() {
        // The public key must survive a byte round-trip.
        let params = NtruParams::default();
        let key_pair = NtruKeyPair::new(params);
        let bytes = key_pair.public.to_be_bytes();
        let restored = NtruPublicKey::from_be_bytes(&bytes, params);
        assert_eq!(
            restored.to_be_bytes(),
            bytes,
            "public key byte round-trip failed"
        );
    }

    #[test]
    fn test_public_key_byte_roundtrip_with_custom_params() {
        let params = NtruParams::new(17, 3).unwrap();
        let key_pair = NtruKeyPair::new(params);
        let bytes = key_pair.public.to_be_bytes();
        let restored = NtruPublicKey::from_be_bytes(&bytes, params);
        assert_eq!(restored.to_be_bytes(), bytes);
        assert_eq!(restored.params(), params);
    }

    #[test]
    fn test_ntru_encrypt_decrypt() {
        // Fixed messages including an empty message, embedded NULs, and all byte values.
        let messages: Vec<Vec<u8>> = vec![
            b"Hello World".to_vec(),
            vec![],
            b"helloworld".to_vec(),
            vec![0, 0, 0],
            (0u8..=255).collect(),
        ];

        for message in messages {
            let key_pair = NtruKeyPair::new(NtruParams::default());
            let ciphertext_blocks = key_pair.public.encrypt_bytes(message.clone());
            let recovered = key_pair.private.decrypt_to_bytes(ciphertext_blocks);
            assert_eq!(message, recovered, "round-trip failed for {:?}", message);
        }
    }

    #[test]
    fn test_ntru_encrypt_decrypt_serialized() {
        // Ciphertext blocks survive byte serialization before decryption.
        let key_pair = NtruKeyPair::new(NtruParams::default());
        let message = b"helloworld".to_vec();
        let ciphertext_blocks = key_pair.public.encrypt_bytes(message.clone());

        let serialized: Vec<Vec<u8>> = ciphertext_blocks
            .iter()
            .map(|block| block.to_be_bytes())
            .collect();
        let restored: Vec<ConvPoly> = serialized
            .iter()
            .map(|bytes| ConvPoly::from_be_bytes(bytes))
            .collect();

        let recovered = key_pair.private.decrypt_to_bytes(restored);
        assert_eq!(
            message, recovered,
            "serialized ciphertext round-trip failed"
        );
    }

    #[test]
    fn test_ntru_encrypt_decrypt_with_custom_params() {
        for params in [
            NtruParams::new(17, 3).unwrap(),
            NtruParams::new(17, 5).unwrap(),
        ] {
            let key_pair = NtruKeyPair::new(params);
            let message = b"custom parameters".to_vec();
            let ciphertext_blocks = key_pair.public.encrypt_bytes(message.clone());
            let recovered = key_pair.private.decrypt_to_bytes(ciphertext_blocks);

            assert_eq!(recovered, message);
            assert_eq!(key_pair.params(), params);
            assert_eq!(key_pair.public.params(), params);
            assert_eq!(key_pair.private.params(), params);
        }
    }

    #[test]
    fn test_ntru_encrypt_decrypt_random() {
        // Random keys and messages with random lengths and byte values.
        let num_tests = 20;
        let mut rng = rand::thread_rng();

        for _ in 0..num_tests {
            let key_pair = NtruKeyPair::new(NtruParams::default());
            let message_len = rng.gen_range(0..200);
            let message: Vec<u8> = (0..message_len).map(|_| rng.gen::<u8>()).collect();
            let ciphertext_blocks = key_pair.public.encrypt_bytes(message.clone());
            let recovered = key_pair.private.decrypt_to_bytes(ciphertext_blocks);
            assert_eq!(
                message, recovered,
                "random message round-trip failed (len {})",
                message_len
            );
        }
    }
}
