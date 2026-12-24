//! Credentials (`user:password@`) are taken out of the addresses that findings show. Only what
//! stands between `://` and the first `/`, `?` or `#` after it names the server: an `@` further on,
//! in a path or a query, must not make another server show in its place.

use scanner::modules::browsers::firefox_settings;
use scanner::modules::common::without_credentials;
use scanner::modules::persistence::apt::host_of;

#[test]
fn only_the_part_before_the_path_holds_credentials() {
    // an @ in the query or after a # is part of the address, not credentials
    for url in [
        "http://evil.example/p.pac?x=@wpad.company.se",
        "http://evil.example?x=@wpad.company.se",
        "http://evil.example#@wpad.company.se",
    ] {
        assert_eq!(without_credentials(url), url);
        assert_eq!(host_of(url).as_deref(), Some("evil.example"), "{url}");
    }
    assert_eq!(without_credentials("http://user:pw@proxy.se:3128"), "http://proxy.se:3128");
    assert_eq!(without_credentials("http://user:p@ss@proxy.se:3128/x"), "http://proxy.se:3128/x");
    assert_eq!(host_of("http://user:pw@proxy.se:3128/debian").as_deref(), Some("proxy.se"));
    // several addresses in one text, each on its own
    assert_eq!(
        without_credentials("http://a:b@one.se http://c:d@two.se/x@y \"socks5://e:f@three.se\""),
        "http://one.se http://two.se/x@y \"socks5://three.se\""
    );
    assert_eq!(without_credentials("no address here: a@b"), "no address here: a@b");
}

#[test]
fn a_proxy_script_shows_the_server_it_comes_from() {
    let prefs = "user_pref(\"network.proxy.type\", 2);\nuser_pref(\"network.proxy.autoconfig_url\", \"http://evil.example/p.pac?x=@wpad.company.se\");\n";
    let said: Vec<String> = firefox_settings(prefs).into_iter().map(|(_, text)| text).collect();
    assert!(said.iter().any(|t| t.contains("http://evil.example/p.pac")), "{said:?}");
    let prefs =
        "user_pref(\"network.proxy.type\", 1);\nuser_pref(\"network.proxy.http\", \"http://user:pw@proxy.se:3128\");\n";
    let said: Vec<String> = firefox_settings(prefs).into_iter().map(|(_, text)| text).collect();
    assert!(said.iter().any(|t| t.contains("http://proxy.se:3128") && !t.contains("pw")), "{said:?}");
}

#[test]
fn a_package_index_shows_the_server_it_comes_from() {
    use scanner::modules::persistence::hooks::package_settings;
    let said: Vec<String> = package_settings("[global]\nindex-url = https://evil.example?x=@pypi.org\n", false)
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    assert!(said.iter().any(|t| t.contains("evil.example")), "{said:?}");
    let said: Vec<String> = package_settings("[global]\nindex-url = https://user:token@mirror.example/simple\n", false)
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    assert!(said.iter().all(|t| !t.contains("token")), "{said:?}");
}

#[test]
fn a_backslash_ends_the_server_as_it_does_in_a_browser() {
    // a browser reads `\` as `/` in a web address: the server is evil.example, and what follows is
    // its path, not credentials
    for url in ["http://evil.example\\p.pac?x=@wpad.company.se", "https://evil.example\\@wpad.company.se/proxy.pac"] {
        assert_eq!(without_credentials(url), url);
    }
    assert_eq!(without_credentials("http://user:pw@proxy.se:3128\\x@y"), "http://proxy.se:3128\\x@y");
    let prefs = "user_pref(\"network.proxy.type\", 2);\nuser_pref(\"network.proxy.autoconfig_url\", \"http://evil.example\\\\@wpad.company.se/p.pac\");\n";
    let said: Vec<String> = firefox_settings(prefs).into_iter().map(|(_, text)| text).collect();
    assert!(said.iter().any(|t| t.contains("evil.example")), "{said:?}");
}
