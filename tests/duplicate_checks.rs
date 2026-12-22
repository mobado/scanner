//! Two findings with the same rule, title and evidence become one, and the one kept has the higher
//! severity of the two, in whichever order they came.

use scanner::scan::merge_duplicates;
use scanner::{Finding, Severity};

fn finding(severity: Severity, subject: &str) -> Finding {
    Finding::new(severity, "test", "TEST-RULE", "The same thing").evidence("the same evidence").about([subject])
}

#[test]
fn the_higher_severity_is_kept_in_either_order() {
    for (first, second) in [(Severity::Low, Severity::High), (Severity::High, Severity::Low)] {
        let once = merge_duplicates(vec![finding(first, "a"), finding(second, "b")]);
        assert_eq!(once.len(), 1);
        assert_eq!(once[0].severity, Severity::High, "{first:?} then {second:?}");
        assert!(once[0].subjects.iter().any(|s| s == "a") && once[0].subjects.iter().any(|s| s == "b"));
    }
}
