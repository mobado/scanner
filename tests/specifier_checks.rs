//! The specifiers of systemd in the file names of `EnvironmentFile=`.

use scanner::modules::persistence::fill_specifiers;

#[test]
fn specifiers_are_filled_in_for_a_system_unit() {
    let fill = |text: &str, name: &str, system: bool| fill_specifiers(text, name, "box", system);
    let name = "app@one.service";
    assert_eq!(fill("/etc/%p/%i.env", name, true), "/etc/app/one.env");
    assert_eq!(fill("/run/%n", name, true), "/run/app@one.service");
    assert_eq!(fill("/run/%N", name, true), "/run/app@one");
    assert_eq!(fill("/etc/%P.conf", name, true), "/etc/app.conf");
    assert_eq!(fill("/etc/%H/%u/%U%%", name, true), "/etc/box/root/0%");
    assert_eq!(fill("%t|%S|%C|%L|%E|%h", name, true), "/run|/var/lib|/var/cache|/var/log|/etc|/root");
    // a user's unit: the manager's values are not known, and are left as they are
    assert_eq!(fill("%h/x/%u", name, false), "%h/x/%u");
    assert_eq!(fill("/etc/%p", name, false), "/etc/app");
    // no instance: %i is not filled; an unknown specifier stays
    assert_eq!(fill("%i %z", "plain.service", true), "%i %z");
    // %i and %p as they are written, %I and %P unescaped (systemd-escape -u): "-" is "/", \xNN a character
    assert_eq!(fill("%i|%I", "app@a-b.service", true), "a-b|a/b");
    assert_eq!(fill("%i|%I", "app@a\\x2db.service", true), "a\\x2db|a-b");
    assert_eq!(fill("%p|%P", "my-app@x.service", true), "my-app|my/app");
}
