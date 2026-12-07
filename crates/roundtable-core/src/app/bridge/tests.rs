use super::*;
use serde_json::Value;

#[test]
fn canonical_scalar_fixtures_refuse_numbers_and_round_trip_every_accepted_string() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/app/bridge-scalars-v1.json"
    ))
    .unwrap();
    for kind in ["signed64", "unsigned64"] {
        for (list, valid) in [("valid", true), ("invalid", false)] {
            for input in fixtures[kind][list].as_array().unwrap() {
                let wire = serde_json::to_string(input).unwrap();
                let output = if kind == "signed64" {
                    serde_json::from_str::<Signed64>(&wire)
                        .map(|v| serde_json::to_value(Signed64::new(v.get())).unwrap())
                } else {
                    serde_json::from_str::<Unsigned64>(&wire)
                        .map(|v| serde_json::to_value(Unsigned64::new(v.get())).unwrap())
                };
                assert_eq!(output.is_ok(), valid, "{kind}: {input}");
                if valid {
                    assert_eq!(output.unwrap(), *input);
                }
            }
        }
    }
}

#[test]
fn signed_and_unsigned_endpoints_and_decimal_boundaries_preserve_integer_values() {
    for value in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        let wire = serde_json::to_string(&Signed64::new(value)).unwrap();
        assert_eq!(wire, format!("\"{value}\""));
        assert_eq!(
            serde_json::from_str::<Signed64>(&wire).unwrap().get(),
            value
        );
    }
    // Check both sides of each decimal length transition using a wider oracle.
    for exponent in 0..=20 {
        for offset in -1..=1 {
            for value in [
                10_i128.pow(exponent) + offset,
                -(10_i128.pow(exponent) + offset),
            ] {
                let text = value.to_string();
                assert_eq!(signed64(&text), i64::try_from(value).ok());
                assert_eq!(unsigned64(&text), u64::try_from(value).ok());
            }
        }
    }
    let wire = serde_json::to_string(&Unsigned64::new(u64::MAX)).unwrap();
    assert_eq!(wire, "\"18446744073709551615\"");
    assert_eq!(
        serde_json::from_str::<Unsigned64>(&wire).unwrap().get(),
        u64::MAX
    );
}

#[test]
fn malformed_scalar_errors_do_not_echo_wire_contents() {
    for wire in ["\"secret-bearer-material\"", "\"-secret-bearer-material\""] {
        assert!(!serde_json::from_str::<Signed64>(wire)
            .unwrap_err()
            .to_string()
            .contains("secret-bearer"));
        assert!(!serde_json::from_str::<Unsigned64>(wire)
            .unwrap_err()
            .to_string()
            .contains("secret-bearer"));
    }
    // Unknown container shapes cannot turn a number into a string.
    for wire in ["{\"value\":\"1\"}", "[\"1\"]", "1.0", "1e0", "-0", "null"] {
        assert!(serde_json::from_str::<Signed64>(wire).is_err());
        assert!(serde_json::from_str::<Unsigned64>(wire).is_err());
    }
}
