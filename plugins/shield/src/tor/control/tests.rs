//! Unit tests for Tor control-port reply framing, hex/quoting helpers, and status parsers.

use super::wire::{
    Bootstrap, ControlError, Reply, auth_methods, hex, parse_bootstrap, quote, read_reply, unhex,
};
use crate::tor::socks::run;

async fn reply_of(text: &[u8]) -> Result<Reply, ControlError> {
    let mut reader = text;
    read_reply(&mut reader).await
}

#[test]
fn a_reply_ends_at_the_line_with_a_space() {
    run(async {
        let reply = reply_of(b"250-first\r\n250-second\r\n250 OK\r\n")
            .await
            .expect("multi-line 250 reply");
        assert_eq!(reply.status, 250);
        assert_eq!(reply.lines, ["first", "second", "OK"]);
        let reply = reply_of(b"515 Authentication failed\r\n")
            .await
            .expect("single-line 515 reply");
        assert_eq!(reply.status, 515);
        assert_eq!(reply.lines, ["Authentication failed"]);
    });
}

#[test]
fn a_data_reply_runs_to_the_lone_dot() {
    run(async {
        let reply = reply_of(b"250+info=\r\nline one\r\nline two\r\n.\r\n250 OK\r\n")
            .await
            .expect("data reply");
        assert_eq!(reply.lines, ["info=", "line one", "line two", "OK"]);
    });
}

#[test]
fn a_lone_line_feed_ends_a_line_like_a_carriage_return_and_line_feed() {
    run(async {
        let reply = reply_of(b"250 OK\n").await.expect("LF-terminated reply");
        assert_eq!(reply.lines, ["OK"]);
    });
}

#[test]
fn replies_that_are_malformed_are_errors() {
    run(async {
        for bad in [
            &b""[..],
            b"250 OK",
            b"25\r\n",
            b"abc OK\r\n",
            b"250xOK\r\n",
            b"250-a\r\n251 b\r\n",
            b"\xff\xfe\r\n",
            b"250-no end\r\n",
        ] {
            assert!(reply_of(bad).await.is_err(), "{bad:?}");
        }
    });
}

#[test]
fn a_reply_that_is_too_long_is_an_error_and_not_an_allocation() {
    run(async {
        let long_line = [b"250 ".to_vec(), vec![b'x'; 100_000], b"\r\n".to_vec()].concat();
        assert!(
            reply_of(&long_line).await.is_err(),
            "overlong line must be rejected"
        );
        let many_lines: Vec<u8> = (0..500).flat_map(|_| b"250-x\r\n".to_vec()).collect();
        assert!(
            reply_of(&many_lines).await.is_err(),
            "too many reply lines must be rejected"
        );
        let endless_data = [b"250+x\r\n".to_vec(), b"y\r\n".repeat(5_000)].concat();
        assert!(
            reply_of(&endless_data).await.is_err(),
            "oversized data reply must be rejected"
        );
    });
}

#[test]
fn hex_round_trips_and_rejects_what_is_not_hex() {
    assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    assert_eq!(unhex("00abFF").expect("valid hex"), [0x00, 0xab, 0xff]);
    assert_eq!(unhex("").expect("empty hex"), Vec::<u8>::new());
    for bad in ["0", "zz", "0g", "00 ", "é"] {
        assert!(unhex(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn a_password_is_quoted_with_backslashes_and_quotes_escaped() {
    assert_eq!(quote("plain").expect("plain password"), "\"plain\"");
    assert_eq!(
        quote("a\"b\\c").expect("escaped password"),
        "\"a\\\"b\\\\c\""
    );
    assert!(
        quote("two\nlines").is_err(),
        "LF in password must be rejected"
    );
    assert!(
        quote("two\rlines").is_err(),
        "CR in password must be rejected"
    );
}

#[test]
fn the_methods_come_from_the_auth_line() {
    let reply = Reply {
        status: 250,
        lines: vec![
            "PROTOCOLINFO 1".into(),
            "AUTH METHODS=COOKIE,SAFECOOKIE,HASHEDPASSWORD COOKIEFILE=\"/run/tor/control.authcookie\""
                .into(),
            "VERSION Tor=\"0.4.8.12\"".into(),
            "OK".into(),
        ],
    };
    assert_eq!(
        auth_methods(&reply),
        ["COOKIE", "SAFECOOKIE", "HASHEDPASSWORD"]
    );
    let none = Reply {
        status: 250,
        lines: vec!["PROTOCOLINFO 1".into(), "OK".into()],
    };
    assert!(
        auth_methods(&none).is_empty(),
        "expected no auth methods when PROTOCOLINFO omits AUTH line"
    );
    let null = Reply {
        status: 250,
        lines: vec!["AUTH METHODS=NULL".into()],
    };
    assert_eq!(auth_methods(&null), ["NULL"]);
}

#[test]
fn the_bootstrap_phase_is_read_from_its_fields() {
    assert_eq!(
        parse_bootstrap("NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\""),
        Some(Bootstrap {
            progress: 100,
            tag: "done".into(),
            summary: "Done".into()
        })
    );
    assert_eq!(
        parse_bootstrap(
            "WARN BOOTSTRAP PROGRESS=10 TAG=conn_pt SUMMARY=\"Connecting to pluggable transport\" WARNING=\"x y\" REASON=NOROUTE"
        ),
        Some(Bootstrap {
            progress: 10,
            tag: "conn_pt".into(),
            summary: "Connecting to pluggable transport".into()
        })
    );
    assert_eq!(
        parse_bootstrap("NOTICE BOOTSTRAP PROGRESS=5 TAG=conn"),
        Some(Bootstrap {
            progress: 5,
            tag: "conn".into(),
            summary: String::new()
        })
    );
    for bad in [
        "",
        "NOTICE BOOTSTRAP TAG=done",
        "NOTICE BOOTSTRAP PROGRESS=abc TAG=done",
        "NOTICE BOOTSTRAP PROGRESS=101 TAG=done",
        "NOTICE BOOTSTRAP PROGRESS=-1",
        "garbage",
    ] {
        assert_eq!(parse_bootstrap(bad), None, "{bad:?}");
    }
}
