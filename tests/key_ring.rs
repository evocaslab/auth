//! The key ring and its envelope parts: the file format, the data-key wrap, the associated-data framing, and the
//! stored layout.

#![expect(
    clippy::expect_used,
    reason = "a failing test should panic with its cause"
)]

use std::fs;

use auth::key_ring::{self, Error, KeyRing, RingKey, WRAPPED_LEN};
use auth::secret::{KEY_LEN, NONCE_LEN};

fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
        .collect()
}

/// A key whose bytes all equal `byte`, built at run time: a test fixture, not a secret.
fn fill(byte: u8) -> [u8; KEY_LEN] {
    std::array::from_fn(|_| byte)
}

fn line(byte: u8) -> String {
    format!("{byte:02x}").repeat(KEY_LEN)
}

/// Made by the implementation this module was extracted from (key `[7; 32]`, data key `[3; 32]`): stored values
/// keep opening.
#[test]
fn a_stored_value_keeps_opening() {
    let key = RingKey::from_bytes(fill(7));
    assert_eq!(key.id(), "4bb06f8e");
    let wrap_aad = key_ring::associated_data(b"example:wrap:v1", &[b"row-1"]);
    assert_eq!(
        wrap_aad,
        bytes("6578616d706c653a777261703a76310000000005726f772d31")
    );
    let wrapped = bytes(
        "70a4470faa974cd5f1f33c77ef176ead6a8813a100e81b67af1ddc618659e0787426a4d8cc9f71fc\
         8b5f9ba86039327ebd902e59bd6eec9d933cb7490bacc91d183b38bccbda5f3b",
    );
    let data_key = key.unwrap_data_key(&wrapped, &wrap_aad).expect("unwraps");
    assert_eq!(*data_key, [3_u8; KEY_LEN]);
    let plain = key_ring::decrypt(
        &data_key,
        &bytes("da47bc08f30a5cf829eced55eaf4691030632a3daa81deef"),
        &bytes("17a3ad19a24e9b567b8de20840cecfe04c16f46939274b89386d42fa4e5bd1fb24"),
        &key_ring::associated_data(b"example:value:v1", &[b"row-1"]),
    )
    .expect("opens");
    assert_eq!(plain.as_slice(), b"pinned ring value");
}

#[test]
fn a_value_round_trips_and_opens_only_with_its_key_and_data() {
    let key = [9_u8; KEY_LEN];
    let (nonce, ciphertext) = key_ring::encrypt(&key, b"secret value", b"row 1");
    assert_eq!(nonce.len(), NONCE_LEN);
    assert!(!ciphertext.windows(6).any(|w| w == b"secret"));
    let open = |key: &[u8; KEY_LEN], nonce: &[u8], ciphertext: &[u8], aad: &[u8]| {
        key_ring::decrypt(key, nonce, ciphertext, aad).map(|plain| plain.to_vec())
    };
    assert_eq!(
        open(&key, &nonce, &ciphertext, b"row 1"),
        Some(b"secret value".to_vec())
    );
    assert_eq!(open(&key, &nonce, &ciphertext, b"row 2"), None);
    assert_eq!(open(&[8_u8; KEY_LEN], &nonce, &ciphertext, b"row 1"), None);
    assert_eq!(open(&key, &nonce[1..], &ciphertext, b"row 1"), None);
    assert_eq!(open(&key, &nonce, &ciphertext[..3], b"row 1"), None);
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 1;
    assert_eq!(open(&key, &nonce, &tampered, b"row 1"), None);
    let (again, _) = key_ring::encrypt(&key, b"secret value", b"row 1");
    assert_ne!(nonce, again, "fresh nonce");
}

#[test]
fn a_data_key_unwraps_only_under_its_ring_key_and_data() {
    let key = RingKey::from_bytes(fill(1));
    let wrapped = key.wrap(&[2_u8; KEY_LEN], b"row 1");
    assert_eq!(wrapped.len(), WRAPPED_LEN);
    assert_eq!(
        key.unwrap_data_key(&wrapped, b"row 1").as_deref(),
        Some(&[2_u8; KEY_LEN])
    );
    assert!(key.unwrap_data_key(&wrapped, b"row 2").is_none());
    assert!(
        key.unwrap_data_key(&wrapped[1..], b"row 1").is_none(),
        "short"
    );
    let other = RingKey::from_bytes(fill(3));
    assert!(other.unwrap_data_key(&wrapped, b"row 1").is_none());
}

#[test]
fn the_framing_keeps_the_parts_apart() {
    assert_ne!(
        key_ring::associated_data(b"l", &[b"ab", b"c"]),
        key_ring::associated_data(b"l", &[b"a", b"bc"])
    );
}

#[test]
fn a_ring_lists_its_keys_newest_first() {
    let text = format!(
        "# newest first\n{}\n\n  {}  \n",
        line(0xab).to_uppercase(),
        line(2)
    );
    let ring = KeyRing::parse(&text).expect("parses");
    let (first, second) = (
        RingKey::from_bytes(fill(0xab)),
        RingKey::from_bytes(fill(2)),
    );
    assert_eq!(ring.ids(), [first.id(), second.id()]);
    assert_eq!(ring.newest().id(), first.id());
    assert_eq!(ring.get(second.id()).map(RingKey::id), Some(second.id()));
    assert!(ring.get("00000000").is_none());
    assert_eq!(
        ring.to_file_text().as_str(),
        format!("{}\n{}\n", line(0xab), line(2))
    );
    assert_eq!(KeyRing::generate().ids().len(), 1);
    let raw = KeyRing::from_keys(vec![[0xab_u8; KEY_LEN], [2_u8; KEY_LEN]]).expect("ring");
    assert_eq!(raw.ids(), ring.ids());
}

#[test]
fn a_bad_ring_is_refused_without_its_content() {
    let message = |text: &str| KeyRing::parse(text).expect_err("refused").to_string();
    assert_eq!(message("# nothing\n"), "no key");
    let id = RingKey::from_bytes(fill(1)).id().to_owned();
    assert_eq!(
        message(&format!("{0}\n{0}\n", line(1))),
        format!("key {id} is listed twice")
    );
    for bad in [
        "zz".repeat(KEY_LEN),
        "+f".repeat(KEY_LEN),
        line(1)[1..].to_owned(),
    ] {
        let said = message(&format!("{}\n{bad}\n", line(1)));
        assert_eq!(said, "line 2: expected 64 hex characters", "{bad}");
    }
    assert!(matches!(KeyRing::from_keys(Vec::new()), Err(Error::Empty)));
}

#[test]
fn debug_prints_ids_only() {
    let ring = KeyRing::from_keys(vec![[0xab_u8; KEY_LEN]]).expect("ring");
    for text in [format!("{ring:?}"), format!("{:?}", ring.newest())] {
        assert!(text.contains(ring.newest().id()), "{text}");
        assert!(!text.contains(&line(0xab)), "{text}");
        assert!(!text.contains("171"), "no byte list: {text}");
    }
}

#[test]
fn threads_creating_one_file_get_one_winner_and_no_error() {
    const THREADS: usize = 8;
    let dir = tempfile::tempdir().expect("tempdir");
    let text = format!("{}\n", line(1));
    for round in 0..50 {
        let path = dir.path().join(format!("app-{round}.kek"));
        let start = std::sync::Barrier::new(THREADS);
        let written = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        key_ring::create_file(&path, &text).expect("no error")
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("joins"))
                .filter(|&won| won)
                .count()
        });
        assert_eq!(written, 1);
    }
    assert_eq!(
        fs::read_dir(dir.path()).expect("dir").count(),
        50,
        "no staged file is left"
    );
}

#[test]
fn a_new_file_is_private_and_never_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sub").join("app.kek");
    assert!(key_ring::create_file(&path, &format!("{}\n", line(1))).expect("written"));
    assert!(!key_ring::create_file(&path, &format!("{}\n", line(2))).expect("present"));
    assert_eq!(
        key_ring::read_file(&path).expect("read").as_str(),
        format!("{}\n", line(1))
    );
    assert_eq!(
        fs::read_dir(path.parent().expect("parent"))
            .expect("dir")
            .count(),
        1,
        "no staged file is left"
    );
    assert_eq!(KeyRing::load(&path).expect("loads").ids().len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode =
            |p: &std::path::Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("parent")), 0o700);
    }
}

#[test]
fn a_missing_file_is_an_io_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let error = KeyRing::load(&dir.path().join("none")).expect_err("missing");
    assert!(
        matches!(&error, Error::Io(source) if source.kind() == std::io::ErrorKind::NotFound),
        "{error:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_file_open_to_group_or_others_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("app.kek");
    fs::write(&path, format!("{}\n", line(1))).expect("write");
    for open in [0o640, 0o604, 0o620, 0o602] {
        fs::set_permissions(&path, fs::Permissions::from_mode(open)).expect("chmod");
        assert_eq!(
            KeyRing::load(&path).expect_err("refused").to_string(),
            format!("mode {open:04o} is readable by others; run `chmod 600`")
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).expect("chmod");
    assert!(KeyRing::load(&path).is_ok());
}
