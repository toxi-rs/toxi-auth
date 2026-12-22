//! Tests for the security helpers.

mod totp_guard {
    use crate::security::two_factor::*;
    use totp_rs::{Algorithm, TOTP};

    fn code_for(secret: &str) -> String {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(secret).unwrap();
        TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes).unwrap().generate_current().unwrap()
    }

    fn wrong_code(secret: &str) -> String {
        if verify_code(secret, "000000") { "111111".to_string() } else { "000000".to_string() }
    }

    #[test]
    fn a_code_cannot_be_used_twice() {
        let secret = generate_secret();
        let code = code_for(&secret);
        let guard = TotpGuard::new();

        assert_eq!(guard.check(1, &secret, &code), CodeCheck::Accepted);
        assert_eq!(
            guard.check(1, &secret, &code),
            CodeCheck::Replayed,
            "an intercepted code stays usable for the rest of its window"
        );
    }

    #[test]
    fn the_used_step_is_recorded_per_user() {
        let secret = generate_secret();
        let code = code_for(&secret);
        let guard = TotpGuard::new();

        assert_eq!(guard.check(1, &secret, &code), CodeCheck::Accepted);
        assert_eq!(guard.check(2, &secret, &code), CodeCheck::Accepted);
    }

    #[test]
    fn guessing_runs_out_of_attempts() {
        let secret = generate_secret();
        let guess = wrong_code(&secret);
        let guard = TotpGuard::with_limit(3, 60);

        for _ in 0..3 {
            assert_eq!(guard.check(1, &secret, &guess), CodeCheck::Rejected);
        }
        assert_eq!(
            guard.check(1, &secret, &guess),
            CodeCheck::RateLimited,
            "nothing limits guessing against a 1-in-a-million space"
        );
        assert_eq!(guard.check(1, &secret, &code_for(&secret)), CodeCheck::RateLimited);
    }
}

mod provisioning {
    use crate::security::two_factor::*;
    use totp_rs::{Algorithm, TOTP};

    /// Pull the `secret` parameter out of an otpauth URI.
    fn secret_param(uri: &str) -> String {
        uri.split(['?', '&'])
            .find_map(|p| p.strip_prefix("secret="))
            .expect("the URI carries a secret")
            .to_string()
    }

    /// The whole point of the URI. An authenticator reads the secret as
    /// Base32 and generates codes from it; if those codes do not verify,
    /// nobody can finish enrolling.
    #[test]
    fn a_code_from_the_scanned_secret_verifies() {
        let secret = generate_secret();
        let uri = generate_provisioning_uri(&secret, "ada@example.com", "Acme").unwrap();

        // What an authenticator app does with what it scanned.
        let scanned = secret_param(&uri);
        let bytes = base32::decode(
            base32::Alphabet::Rfc4648 { padding: false },
            &scanned,
        )
        .expect("the URI secret is Base32, as otpauth requires");

        let app = TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes).unwrap();
        let code = app.generate_current().unwrap();

        assert!(
            verify_code(&secret, &code),
            "a code from the provisioned secret did not verify"
        );
    }

    /// Base64 and Base32 overlap enough that a bad URI can look fine. The
    /// bytes have to match.
    #[test]
    fn the_uri_carries_the_same_bytes_as_the_stored_secret() {
        use base64::Engine;

        let secret = generate_secret();
        let uri = generate_provisioning_uri(&secret, "ada@example.com", "Acme").unwrap();

        let stored = base64::engine::general_purpose::STANDARD
            .decode(&secret)
            .unwrap();
        let provisioned = base32::decode(
            base32::Alphabet::Rfc4648 { padding: false },
            &secret_param(&uri),
        )
        .expect("Base32");

        assert_eq!(stored, provisioned);
        assert_eq!(stored.len(), 20);
    }

    /// otpauth has no padding rule everyone agrees on, and some readers
    /// reject `=`. It must not be there.
    #[test]
    fn the_provisioned_secret_is_unpadded_and_uppercase() {
        let secret = generate_secret();
        let uri = generate_provisioning_uri(&secret, "a@b.c", "Acme").unwrap();
        let scanned = secret_param(&uri);

        assert!(!scanned.contains('='), "padded: {scanned}");
        assert!(
            scanned.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
            "not Base32: {scanned}"
        );
    }

    /// The URI says what the verifier actually does, rather than leaving
    /// it to whatever the app assumes.
    #[test]
    fn the_uri_states_the_parameters() {
        let secret = generate_secret();
        let uri = generate_provisioning_uri(&secret, "ada@example.com", "Acme Inc").unwrap();

        assert!(uri.starts_with("otpauth://totp/Acme%20Inc:ada%40example.com?"), "{uri}");
        assert!(uri.contains("algorithm=SHA1"), "{uri}");
        assert!(uri.contains("digits=6"), "{uri}");
        assert!(uri.contains("period=30"), "{uri}");
        assert!(uri.contains("issuer=Acme%20Inc"), "{uri}");
    }

    /// A secret that is not the one this module issues cannot produce a
    /// working URI, so it must not produce one at all.
    #[test]
    fn a_secret_that_is_not_ours_is_refused() {
        assert!(generate_provisioning_uri("not base64 at all!!", "a", "b").is_err());
        assert!(generate_provisioning_uri("", "a", "b").is_err());
    }
}
