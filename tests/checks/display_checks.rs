//! Characters that show as nothing (Unicode's Default_Ignorable_Code_Point) are written as escapes.

use scanner::display;

#[test]
fn every_default_ignorable_range_is_hidden() {
    let ranges: [(u32, u32); 17] = [
        (0x00AD, 0x00AD),
        (0x034F, 0x034F),
        (0x061C, 0x061C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0FFF),
    ];
    for (from, to) in ranges {
        for code in [from, to] {
            let c = char::from_u32(code).expect("a character");
            assert!(display::is_hidden(c), "U+{code:04X}");
        }
    }
    // just outside the ranges, and ordinary text
    for code in [0x00AC, 0x00AE, 0x034E, 0x0350, 0x2057, 0x2070, 0xFE10, 0xFFA1, 0xE1000] {
        assert!(!display::is_hidden(char::from_u32(code).expect("a character")), "U+{code:04X}");
    }
    for c in ['a', 'å', ' ', '€', '字'] {
        assert!(!display::is_hidden(c));
    }
}

#[test]
fn hidden_characters_are_shown_as_escapes_and_json_stays_valid() {
    let sneaky = "ad\u{00AD}min\u{034F}\u{FE0F}\u{E0041}x";
    let shown = display::line(sneaky);
    assert!(!shown.chars().any(display::is_hidden), "{shown:?}");
    assert!(shown.contains("\\xad") && shown.contains("\\u{e0041}"), "{shown}");
    // JSON: a character beyond the first plane is written as a surrogate pair, and reads back
    let json = display::json(&serde_json::to_string(&serde_json::json!({ "name": sneaky })).expect("json"));
    assert!(!json.chars().any(|c| c != '\n' && display::is_hidden(c)), "{json}");
    let back: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(back["name"], sneaky);
}
