use rpc_helper::{parse_request, AllowedRequest};

const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn allowed_ops_construct() {
    for line in [
        r#"{"op":"status"}"#,
        r#"{"op":"screenshot"}"#,
        r#"{"op":"disconnect"}"#,
        r#"{"op":"move","x":10,"y":20}"#,
        r#"{"op":"click","x":1,"y":2,"button":"right","count":2}"#,
        r#"{"op":"drag","x":1,"y":2,"x2":3,"y2":4}"#,
        r#"{"op":"scroll","x":1,"y":2,"dy":-5}"#,
        r#"{"op":"type","text":"hello Lightroom"}"#,
        r#"{"op":"key","chord":"ctrl+s"}"#,
        r#"{"op":"wait-frame","timeout_ms":1000}"#,
    ] {
        assert!(parse_request(line).is_ok(), "{line}");
    }
    let c = format!(
        r#"{{"op":"connect","connect":{{"host":"vm.local","port":3389,"username":"agent","cert_sha256":"{PIN}","width":1600,"height":1000}}}}"#
    );
    match parse_request(&c).unwrap() {
        AllowedRequest::Connect(p) => {
            let props = p.properties();
            assert_eq!(props["redirectclipboard"], "0");
            assert_eq!(props["ironrdp_rdpdr"], "0");
            assert_eq!(props["ironrdp_cert_sha256"], PIN);
            assert!(!props.contains_key("password"));
        }
        _ => panic!("expected connect"),
    }
}

#[test]
fn forbidden_ops_cannot_construct() {
    for op in [
        "now", "rail", "clipboard", "rdpdr", "gw-forward", "cert-trust",
        "trust", "remove-trust", "shell", "exec", "raw", "passthrough",
        "daemon-start", "logoff", "query-logs", "download", "upload",
    ] {
        let line = format!(r#"{{"op":"{op}"}}"#);
        assert!(parse_request(&line).is_err(), "{op} must not construct");
    }
}

#[test]
fn property_smuggling_rejected() {
    // Unknown fields anywhere, including a raw property map or password.
    for line in [
        r#"{"op":"status","properties":{"redirectclipboard":"1"}}"#,
        r#"{"op":"screenshot","path":"/tmp/x.png"}"#,
        r#"{"op":"type","text":"x","argv":["--skip-certificate-check"]}"#,
    ] {
        assert!(parse_request(line).is_err(), "{line}");
    }
    let bad = format!(
        r#"{{"op":"connect","connect":{{"host":"h","port":3389,"username":"u","cert_sha256":"{PIN}","width":1600,"height":1000,"password":"secret"}}}}"#
    );
    assert!(parse_request(&bad).is_err());
    // Missing/short pin, smuggled separators in identity fields.
    for connect in [
        r#"{"host":"h","port":3389,"username":"u","cert_sha256":"abc","width":1600,"height":1000}"#,
        r#"{"host":"h;redirectclipboard:i:1","port":3389,"username":"u","cert_sha256":"PIN","width":1600,"height":1000}"#,
    ] {
        let line = format!(r#"{{"op":"connect","connect":{}}}"#, connect.replace("PIN", PIN));
        assert!(parse_request(&line).is_err(), "{line}");
    }
}

#[test]
fn win_chords_and_bounds_rejected() {
    for line in [
        r#"{"op":"key","chord":"win+r"}"#,
        r#"{"op":"key","chord":"meta+l"}"#,
        r#"{"op":"key","chord":"ctrl+alt+delete+extra"}"#,
        r#"{"op":"move","x":99999,"y":0}"#,
        r#"{"op":"click","x":0,"y":0,"count":99}"#,
        r#"{"op":"wait-frame","timeout_ms":999999}"#,
        "{\"op\":\"type\",\"text\":\"a\\u0003b\"}",
    ] {
        assert!(parse_request(line).is_err(), "{line}");
    }
}
