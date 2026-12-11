//! `[relay]`: the private relay a config names, the relay map it gives an
//! endpoint, and the token staying out of everything printable

use std::{
    error::Error,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use codemode_mcp::{
    companion::{PrivateRelay, Reach, RelayTokenError, RelayUse, Relays, Role},
    config::Config,
};

/// A made-up token, so no real one is ever committed
const TOKEN: &str = "test-relay-token-4f1c9a";

/// A fresh directory with a token file holding `contents` at `mode`
fn token_file(contents: &str, mode: u32) -> Result<PathBuf, Box<dyn Error>> {
    let directory = std::env::temp_dir().join(format!("codemode-relay-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory)?;
    let path = directory.join("relay-token");
    std::fs::write(&path, contents)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;

    Ok(path)
}

fn config_with_relay(url: &str, token_file: &Path) -> Result<Config, Box<dyn Error>> {
    let text = format!(
        "[relay]\nurl = \"{url}\"\ntoken_file = \"{}\"\n",
        token_file.display()
    );

    Ok(Config::parse(&text, Path::new("test.toml"))?)
}

#[test]
fn without_a_relay_section_an_endpoint_uses_n0_alone() -> Result<(), Box<dyn Error>> {
    let config = Config::parse("[secrets]\nop = \"op\"\n", Path::new("test.toml"))?;

    assert!(config.relay.is_none());
    let relays = Relays::load(config.relay.as_ref());
    assert_eq!(relays, Relays::N0);
    assert_eq!(Reach::new(true, relays), Reach::Discovery(Relays::N0));

    Ok(())
}

#[test]
fn a_token_file_adds_the_private_relay_beside_n0s_production_relays() -> Result<(), Box<dyn Error>>
{
    // the trailing newline an editor or `op inject` leaves is not part of it
    let path = token_file(&format!("{TOKEN}\n"), 0o600)?;
    let config = config_with_relay("https://relay.example.com", &path)?;
    let relays = Relays::load(config.relay.as_ref());

    let Relays::Private(relay) = &relays else {
        return Err(format!("expected the private relay, got {relays:?}").into());
    };
    assert_eq!(relay.url().as_str(), "https://relay.example.com/");
    // n0's NA east relay answers QAD for it unless the config names a host
    assert_eq!(relay.qad_host().to_string(), "use1-1.relay.n0.iroh.link");
    let n0 = iroh::defaults::prod::default_relay_map();
    for use_ in [RelayUse::Home, RelayUse::DialOnly] {
        let map = relay.relay_map(use_);
        assert_eq!(map.len(), n0.len() + 1, "{use_:?}");
        // stock iroh probes QAD on only the first 5 entries
        assert!(map.len() <= 5, "{use_:?} has {} entries", map.len());
        let private = map
            .get(relay.url())
            .ok_or("the private relay is not in the map")?;
        assert_eq!(private.auth_token.as_deref(), Some(TOKEN), "{use_:?}");
        match use_ {
            // QAD on the default port of the borrowed host, never the relay's
            RelayUse::Home => {
                let quic = private
                    .quic
                    .as_ref()
                    .ok_or("the private relay has no QAD")?;
                assert_eq!(quic.port, 7842);
                assert_eq!(quic.host.as_ref(), Some(relay.qad_host()));
                assert!(private.borrows_qad());
            }
            // never timed, so never home
            RelayUse::DialOnly => assert_eq!(private.quic, None),
        }
        for url in n0.urls::<Vec<_>>() {
            let entry = map.get(&url).ok_or(format!("{url} is not in the map"))?;
            assert_eq!(entry.auth_token, None, "{url} was given the token");
            match use_ {
                // the private relay is the only one timed between full
                // reports, so it stays home
                RelayUse::Home => assert_eq!(entry.quic, None, "{url} kept QAD"),
                // n0's exactly as `presets::N0` has them
                RelayUse::DialOnly => {
                    assert_eq!(Some(&entry), n0.get(&url).as_ref(), "{url} differs");
                    assert!(entry.quic.is_some(), "{url} lost QAD");
                }
            }
        }
    }
    // only the endpoint no tokenless peer dials homes there
    assert_eq!(RelayUse::of(Role::Companion), RelayUse::Home);
    assert_eq!(RelayUse::of(Role::Gateway), RelayUse::DialOnly);

    // discovery off means known addresses only, private relay or not
    assert_eq!(Reach::new(false, relays.clone()), Reach::Direct);
    assert_eq!(Reach::new(true, relays.clone()), Reach::Discovery(relays));

    Ok(())
}

#[test]
fn the_qad_host_is_a_domain_or_an_ip_address() -> Result<(), Box<dyn Error>> {
    let path = token_file(TOKEN, 0o600)?;
    let section = |qad_host: &str| {
        format!(
            "[relay]\nurl = \"https://relay.example.com\"\ntoken_file = \"{}\"\nqad_host = \"{qad_host}\"\n",
            path.display()
        )
    };

    for host in ["qad.example.com", "192.0.2.10", "[2001:db8::10]"] {
        let config = Config::parse(&section(host), Path::new("test.toml"))?;
        let relay = PrivateRelay::load(config.relay.as_ref().ok_or("no relay section")?)?;
        assert_eq!(relay.qad_host().to_string(), host);
        let map = relay.relay_map(RelayUse::Home);
        let private = map.get(relay.url()).ok_or("no private relay")?;
        let borrowed = private.quic.as_ref().and_then(|quic| quic.host.as_ref());
        assert_eq!(borrowed.map(ToString::to_string).as_deref(), Some(host));
    }
    let error = Config::parse(&section("bad host"), Path::new("test.toml"))
        .err()
        .ok_or("a host with a space was accepted")?
        .to_string();
    assert!(error.contains("qad_host"), "{error}");

    Ok(())
}

#[test]
fn the_token_never_shows_in_debug_output_or_errors() -> Result<(), Box<dyn Error>> {
    let path = token_file(TOKEN, 0o600)?;
    let config = config_with_relay("https://relay.example.com", &path)?;
    let relays = Relays::load(config.relay.as_ref());
    assert!(matches!(relays, Relays::Private(_)));
    let reach = Reach::new(true, relays.clone());
    for printed in [
        format!("{relays:?}"),
        format!("{relays:#?}"),
        format!("{reach:?}"),
        format!("{config:?}"),
    ] {
        assert!(!printed.contains(TOKEN), "the token is in {printed}");
    }
    let Relays::Private(relay) = &relays else {
        return Err("expected the private relay".into());
    };
    assert!(format!("{relay:?}").contains("RelayToken(<redacted>)"));

    // a file others can read is refused, and the machine falls back to n0
    let exposed = token_file(TOKEN, 0o644)?;
    let config = config_with_relay("https://relay.example.com", &exposed)?;
    let section = config.relay.as_ref().ok_or("no relay section")?;
    let error = PrivateRelay::load(section)
        .err()
        .ok_or("an exposed file was read")?;
    assert!(
        matches!(error, RelayTokenError::Exposed { .. }),
        "{error:?}"
    );
    assert!(error.to_string().contains("mode 0600"), "{error}");
    assert_eq!(Relays::load(Some(section)), Relays::N0);

    // a file holding more than one token is named, never quoted
    let malformed = token_file(&format!("{TOKEN} {TOKEN}"), 0o600)?;
    let config = config_with_relay("https://relay.example.com", &malformed)?;
    let section = config.relay.as_ref().ok_or("no relay section")?;
    let error = PrivateRelay::load(section)
        .err()
        .ok_or("a malformed file was read")?;
    assert!(
        matches!(error, RelayTokenError::Malformed { .. }),
        "{error:?}"
    );
    for printed in [error.to_string(), format!("{error:?}")] {
        assert!(!printed.contains(TOKEN), "the token is in {printed}");
    }
    assert_eq!(Relays::load(Some(section)), Relays::N0);

    // a named pipe is refused before it is opened, which would wait for a
    // writer and hold startup
    let pipe = malformed.with_file_name("pipe");
    let made = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&pipe)
        .status()?;
    assert!(made.success(), "mkfifo failed");
    let config = config_with_relay("https://relay.example.com", &pipe)?;
    let section = config.relay.as_ref().ok_or("no relay section")?;
    let error = PrivateRelay::load(section)
        .err()
        .ok_or("a named pipe was read")?;
    assert!(
        matches!(error, RelayTokenError::NotAFile { .. }),
        "{error:?}"
    );
    assert_eq!(Relays::load(Some(section)), Relays::N0);

    // a missing file, such as before a rollout puts it in place, is n0 too
    let missing = malformed.with_file_name("missing");
    let config = config_with_relay("https://relay.example.com", &missing)?;
    assert_eq!(Relays::load(config.relay.as_ref()), Relays::N0);

    Ok(())
}

#[test]
fn the_relay_url_must_keep_the_token_on_tls_or_loopback() -> Result<(), Box<dyn Error>> {
    let path = token_file(TOKEN, 0o600)?;
    let refused = |text: String| -> Result<String, Box<dyn Error>> {
        Ok(Config::parse(&text, Path::new("test.toml"))
            .err()
            .ok_or(format!("accepted {text}"))?
            .to_string())
    };
    let section =
        |url: &str, file: &str| format!("[relay]\nurl = \"{url}\"\ntoken_file = \"{file}\"\n");
    let file = path.display().to_string();

    let error = refused(section("http://relay.example.com", &file))?;
    assert!(
        error.contains("relay.url must be an https:// URL"),
        "{error}"
    );
    let error = refused(section("https://user:pass@relay.example.com", &file))?;
    assert!(error.contains("without a user or password"), "{error}");
    assert!(!error.contains("pass@"), "{error}");
    let error = refused(section("https://relay.example.com", "relay-token"))?;
    assert!(
        error.contains("relay.token_file must be an absolute path"),
        "{error}"
    );
    let error = refused(format!(
        "{}token = \"inline\"\n",
        section("https://relay.example.com", &file)
    ))?;
    assert!(error.contains("unknown field `token`"), "{error}");

    // a relay on this machine may skip TLS
    for url in [
        "http://127.0.0.1:3340",
        "http://[::1]:3340",
        "http://localhost:3340",
    ] {
        let config = Config::parse(&section(url, &file), Path::new("test.toml"))?;
        assert!(config.relay.is_some(), "{url} was dropped");
    }

    Ok(())
}
