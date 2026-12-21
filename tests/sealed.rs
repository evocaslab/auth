//! Files sealed at rest (`auth::sealed`): round trip, tampering, wrong context, and the stored layout.

#![expect(
    clippy::unwrap_used,
    reason = "a failing test should panic with its cause"
)]

use auth::Error;
use auth::sealed::{Context, Sealed, open, seal};
use auth::secret::{Key, NONCE_LEN, OVERHEAD};

const LABEL: &str = "app:file-key:v1";
const PLAIN: &[u8] = b"%PDF-1.7 a private file";

fn context(ids: &[&str]) -> Context {
    Context::new(ids).unwrap()
}

fn here() -> Context {
    context(&["app:file:v1", "account-1", "file-2"])
}

fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= 1;
    bytes
}

#[test]
fn what_is_sealed_opens_again_and_shows_nothing_of_itself() {
    let master = Key::from_bytes([7; 32]);
    let sealed = seal(&master, LABEL, &here(), PLAIN);
    assert_eq!(sealed.key_id, master.id());
    assert_eq!(sealed.content.len(), PLAIN.len() + OVERHEAD);
    assert_eq!(sealed.wrapped_key.len(), 32 + OVERHEAD);
    assert!(!sealed.content.windows(4).any(|part| part == b"%PDF"));
    let opened = open(&master, LABEL, &here(), &sealed).unwrap();
    assert_eq!(opened.as_slice(), PLAIN);
}

#[test]
fn an_empty_file_round_trips() {
    let master = Key::from_bytes([7; 32]);
    let sealed = seal(&master, LABEL, &here(), b"");
    assert!(open(&master, LABEL, &here(), &sealed).unwrap().is_empty());
}

#[test]
fn every_item_has_its_own_key_and_nonces() {
    let master = Key::from_bytes([7; 32]);
    let first = seal(&master, LABEL, &here(), PLAIN);
    let second = seal(&master, LABEL, &here(), PLAIN);
    assert_ne!(first.wrapped_key, second.wrapped_key);
    assert_ne!(first.content, second.content);
    // The content of one does not open under the key of the other, even in the same context.
    let mixed = Sealed {
        content: second.content,
        ..first
    };
    assert_eq!(open(&master, LABEL, &here(), &mixed), Err(Error::Decrypt));
}

#[test]
fn another_master_label_or_context_does_not_open() {
    let master = Key::from_bytes([7; 32]);
    let sealed = seal(&master, LABEL, &here(), PLAIN);
    let refused = [
        open(&Key::from_bytes([8; 32]), LABEL, &here(), &sealed),
        open(&master, "app:file-key:v2", &here(), &sealed),
        open(
            &master,
            LABEL,
            &context(&["app:file:v1", "account-3", "file-2"]),
            &sealed,
        ),
        open(
            &master,
            LABEL,
            &context(&["app:file:v1", "account-1", "file-4"]),
            &sealed,
        ),
        open(
            &master,
            LABEL,
            &context(&["app:file:v1", "file-2", "account-1"]),
            &sealed,
        ),
        open(
            &master,
            LABEL,
            &context(&["app:file:v1", "account-1"]),
            &sealed,
        ),
    ];
    for answer in refused {
        assert_eq!(answer, Err(Error::Decrypt));
    }
}

#[test]
fn a_changed_cut_or_swapped_byte_does_not_open() {
    let master = Key::from_bytes([7; 32]);
    let sealed = seal(&master, LABEL, &here(), PLAIN);
    let mut damaged = Vec::new();
    // A flipped bit in the nonce, the ciphertext and the tag of both parts.
    for at in [0, NONCE_LEN, sealed.content.len() - 1] {
        damaged.push(Sealed {
            content: flipped(&sealed.content, at),
            ..sealed.clone()
        });
    }
    for at in [0, NONCE_LEN, sealed.wrapped_key.len() - 1] {
        damaged.push(Sealed {
            wrapped_key: flipped(&sealed.wrapped_key, at),
            ..sealed.clone()
        });
    }
    for len in [0, 10, NONCE_LEN, OVERHEAD - 1, sealed.content.len() - 1] {
        damaged.push(Sealed {
            content: sealed.content[..len].to_vec(),
            ..sealed.clone()
        });
    }
    damaged.push(Sealed {
        wrapped_key: sealed.content.clone(),
        content: sealed.wrapped_key.clone(),
        ..sealed.clone()
    });
    for row in damaged {
        assert_eq!(open(&master, LABEL, &here(), &row), Err(Error::Decrypt));
    }
}

#[test]
fn a_wrapped_key_that_is_not_32_bytes_does_not_open() {
    let master = Key::from_bytes([7; 32]);
    let sealed = seal(&master, LABEL, &here(), PLAIN);
    // Authentic under the master key and this context, but not a data key.
    let row = Sealed {
        wrapped_key: master.encrypt(LABEL, &[1; 16], b"app:file:v1|account-1|file-2|key"),
        ..sealed
    };
    assert_eq!(open(&master, LABEL, &here(), &row), Err(Error::Decrypt));
}

#[test]
fn a_context_that_could_be_read_two_ways_is_refused() {
    let refused: [&[&str]; 4] = [&[], &[""], &["file", ""], &["account-1|file-2"]];
    for ids in refused {
        assert!(matches!(Context::new(ids), Err(Error::Context(_))));
    }
}

/// Stored rows depend on these bytes: the vector was made with libsodium, not with this crate. The layout is
/// `nonce || ciphertext || tag` for both parts, the wrapped key bound to `<ids joined by |>|key` and the content to
/// `<ids joined by |>|content`.
#[test]
fn the_stored_layout_does_not_change() {
    let master = Key::from_bytes([0x0b; 32]);
    let stored = Sealed {
        key_id: master.id().to_owned(),
        wrapped_key: unhex(
            "111111111111111111111111111111111111111111111111f87b61b9207a81c97fd63d7d69d3e1309ced74e9f173be1c\
             f7f2fa0ed3d615ef522a49e9eb3c177cae7814eb01f7c4e5",
        ),
        content: unhex(
            "222222222222222222222222222222222222222222222222575d1410b2f954e4c50c2a123a05755d37322b7b00adafac\
             c3c554a56bd00183",
        ),
    };
    let opened = open(&master, LABEL, &here(), &stored).unwrap();
    assert_eq!(opened.as_slice(), b"plain file bytes");
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}
