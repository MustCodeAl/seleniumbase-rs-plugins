//! Turning the text a page gives into typed values, and guessing the type of
//! a column from a few samples.
//!
//! The rules are small and fixed so a record is predictable: numbers accept
//! `1,234.56`, `1.234,56`, `1 234` and `12%`; money is a number with a
//! currency symbol (`$ € £ ¥ ₹ ₩ ₽ ₺ ₪ ฿ ₫`) or a three-letter code before or
//! after it; dates are ISO 8601 (`2025-03-09`, optionally with a time); URLs
//! are `http` or `https` without spaces.

use serde::{Deserialize, Serialize};
use serde_json::{Number, Value, json};

/// What a field holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FieldType {
    /// Text, whitespace collapsed.
    #[default]
    Text,
    /// A number: `1,234.56`, `1.234,56`, `12%`.
    Number,
    /// An amount with its currency: `{"amount": 19.99, "currency": "USD"}`.
    Money,
    /// An ISO 8601 date, with or without a time.
    Date,
    /// An `http` or `https` address.
    Url,
}

const THOUSANDS_GROUP_LEN: usize = 3;
const CURRENCY_CODE_LEN: usize = 3;
const ISO_DATE_LEN: usize = 10;
const ISO_YEAR_END: usize = 4;
const ISO_MONTH_START: usize = 5;
const ISO_MONTH_END: usize = 7;
const ISO_DAY_START: usize = 8;
const MIN_ISO_YEAR: u32 = 1000;
const MAX_ISO_YEAR: u32 = 9999;
const LEAP_YEAR_DIVISOR: u32 = 4;
const CENTURY_DIVISOR: u32 = 100;
const QUAD_CENTURY_DIVISOR: u32 = 400;
const DAYS_PER_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const DAYS_IN_LEAP_FEBRUARY: u32 = 29;
const MIN_TIME_TAIL_LEN: usize = 6;
const TIME_COLON_OFFSET: usize = 3;
const TIME_MINUTE_START: usize = 4;
const MIN_HTTP_URL_LEN: usize = 8;
const MAX_EXACT_INT_FLOAT: f64 = 1e15;
const ERROR_SNIPPET_MAX_CHARS: usize = 40;

const SYMBOLS: [(char, &str); 11] = [
    ('$', "USD"),
    ('€', "EUR"),
    ('£', "GBP"),
    ('¥', "JPY"),
    ('₹', "INR"),
    ('₩', "KRW"),
    ('₽', "RUB"),
    ('₺', "TRY"),
    ('₪', "ILS"),
    ('฿', "THB"),
    ('₫', "VND"),
];

/// A number written the way people write them.
pub(crate) fn parse_number(text: &str) -> Option<f64> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '\'' && *ch != '\u{2019}')
        .collect();
    let cleaned = cleaned.strip_suffix('%').unwrap_or(&cleaned);
    let (sign, digits) = match cleaned.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, cleaned.strip_prefix('+').unwrap_or(cleaned)),
    };
    if !digits
        .chars()
        .all(|ch| ch.is_ascii_digit() || ch == '.' || ch == ',')
        || !digits.chars().any(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    let decimal = match (digits.rfind('.'), digits.rfind(',')) {
        (Some(dot), Some(comma)) => Some(dot.max(comma)),
        (Some(at), None) | (None, Some(at)) => {
            let mark = digits.as_bytes()[at];
            let repeated = digits.bytes().filter(|byte| *byte == mark).count() > 1;
            let thousands = mark == b',' && digits.len() - at - 1 == THOUSANDS_GROUP_LEN;
            if repeated || thousands {
                None
            } else {
                Some(at)
            }
        }
        (None, None) => None,
    };
    let mut normal = String::with_capacity(digits.len());
    for (at, ch) in digits.char_indices() {
        if ch.is_ascii_digit() {
            normal.push(ch);
        } else if Some(at) == decimal {
            normal.push('.');
        }
    }
    normal
        .parse::<f64>()
        .ok()
        .map(|num| num * sign)
        .filter(|num| num.is_finite())
}

/// An amount with the currency written next to it, if any.
pub(crate) fn parse_money(text: &str) -> Option<(f64, Option<String>)> {
    let mut currency: Option<String> = None;
    let mut rest = String::new();
    for ch in text.chars() {
        match SYMBOLS.iter().find(|(symbol, _)| *symbol == ch) {
            Some((_, code)) => set_currency(&mut currency, code)?,
            None => rest.push(ch),
        }
    }
    let mut rest = rest.trim().to_owned();
    if let Some(code) = rest
        .get(..CURRENCY_CODE_LEN)
        .filter(|candidate| is_code(candidate))
        .map(str::to_owned)
    {
        set_currency(&mut currency, &code)?;
        rest = rest[CURRENCY_CODE_LEN..].trim().to_owned();
    }
    let from = rest.len().saturating_sub(CURRENCY_CODE_LEN);
    if let Some(code) = rest
        .get(from..)
        .filter(|candidate| is_code(candidate))
        .map(str::to_owned)
    {
        set_currency(&mut currency, &code)?;
        rest.truncate(from);
    }
    parse_number(&rest).map(|amount| (amount, currency))
}

fn is_code(text: &str) -> bool {
    text.len() == CURRENCY_CODE_LEN && text.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// Sets the currency, or fails when two different ones are written.
fn set_currency(currency: &mut Option<String>, code: &str) -> Option<()> {
    match currency {
        Some(known) if known != code => None,
        _ => {
            *currency = Some(code.to_owned());
            Some(())
        }
    }
}

/// An ISO 8601 date, optionally followed by a time, as written.
pub(crate) fn parse_date(text: &str) -> Option<String> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < ISO_DATE_LEN || !text.is_char_boundary(ISO_DATE_LEN) {
        return None;
    }
    let digits = |from: usize, to: usize| -> Option<u32> {
        let part = &bytes[from..to];
        if part.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(part).ok()?.parse().ok()
        } else {
            None
        }
    };
    let (year, month, day) = (
        digits(0, ISO_YEAR_END)?,
        digits(ISO_MONTH_START, ISO_MONTH_END)?,
        digits(ISO_DAY_START, ISO_DATE_LEN)?,
    );
    if bytes[ISO_YEAR_END] != b'-'
        || bytes[ISO_MONTH_END] != b'-'
        || !(MIN_ISO_YEAR..=MAX_ISO_YEAR).contains(&year)
    {
        return None;
    }
    let leap = year % LEAP_YEAR_DIVISOR == 0
        && (year % CENTURY_DIVISOR != 0 || year % QUAD_CENTURY_DIVISOR == 0);
    let base_days = *month
        .checked_sub(1)
        .and_then(|idx| usize::try_from(idx).ok())
        .and_then(|idx| DAYS_PER_MONTH.get(idx))?;
    let longest = if month == 2 && leap {
        DAYS_IN_LEAP_FEBRUARY
    } else {
        base_days
    };
    if day < 1 || day > longest {
        return None;
    }
    let tail = &bytes[ISO_DATE_LEN..];
    let time_ok = tail.is_empty()
        || ((tail[0] == b'T' || tail[0] == b' ')
            && tail.len() >= MIN_TIME_TAIL_LEN
            && tail[1..TIME_COLON_OFFSET].iter().all(u8::is_ascii_digit)
            && tail[TIME_COLON_OFFSET] == b':'
            && tail[TIME_MINUTE_START..MIN_TIME_TAIL_LEN]
                .iter()
                .all(u8::is_ascii_digit)
            && tail[MIN_TIME_TAIL_LEN..]
                .iter()
                .all(|byte| byte.is_ascii_digit() || b":.+-Zz".contains(byte)));
    time_ok.then(|| text.to_owned())
}

/// An `http` or `https` address.
pub(crate) fn parse_url(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let has_scheme = lower.starts_with("http://") || lower.starts_with("https://");
    let plain = !text.chars().any(|ch| ch.is_whitespace() || ch.is_control());
    (has_scheme && plain && text.len() > MIN_HTTP_URL_LEN).then(|| text.to_owned())
}

/// The JSON value of `text` as a field of type `kind`; the error says what is
/// wrong with the text.
pub(crate) fn convert(kind: FieldType, text: &str) -> Result<Value, String> {
    match kind {
        FieldType::Text => Ok(Value::String(text.to_owned())),
        FieldType::Number => {
            let value =
                parse_number(text).ok_or_else(|| format!("not a number: `{}`", shorten(text)))?;
            number(value)
        }
        FieldType::Money => {
            let (amount, currency) = parse_money(text)
                .ok_or_else(|| format!("not an amount of money: `{}`", shorten(text)))?;
            let amount = number(amount)?;
            Ok(json!({ "amount": amount, "currency": currency }))
        }
        FieldType::Date => parse_date(text)
            .map(Value::String)
            .ok_or_else(|| format!("not an ISO 8601 date: `{}`", shorten(text))),
        FieldType::Url => parse_url(text)
            .map(Value::String)
            .ok_or_else(|| format!("not an http(s) address: `{}`", shorten(text))),
    }
}

/// Decodes an IEEE-754 `f64` representing an exact integer (`|value| < 2^53`) into `i64`
/// without `as` casts.
fn exact_i64(value: f64) -> Option<i64> {
    const SIGN_BIT: u64 = 1 << 63;
    const MANTISSA_BITS: u32 = 52;
    const EXP_BIAS: u64 = 1023;
    const EXP_MASK: u64 = 0x7ff;
    const MANTISSA_MASK: u64 = (1_u64 << MANTISSA_BITS) - 1;

    let bits = value.to_bits();
    if (bits & !SIGN_BIT) == 0 {
        return Some(0);
    }
    let raw_exp = (bits >> MANTISSA_BITS) & EXP_MASK;
    if raw_exp < EXP_BIAS || raw_exp == EXP_MASK {
        return None;
    }
    let exp = raw_exp - EXP_BIAS;
    if exp > u64::from(MANTISSA_BITS) {
        return None;
    }
    let frac_bits = MANTISSA_BITS - u32::try_from(exp).ok()?;
    let significand = (1_u64 << MANTISSA_BITS) | (bits & MANTISSA_MASK);
    let frac_mask = (1_u64 << frac_bits) - 1;
    if (significand & frac_mask) != 0 {
        return None;
    }
    let magnitude = i64::try_from(significand >> frac_bits).ok()?;
    if (bits & SIGN_BIT) != 0 {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

fn number(value: f64) -> std::result::Result<Value, String> {
    if value.abs() < MAX_EXACT_INT_FLOAT
        && let Some(integer) = exact_i64(value)
    {
        return Ok(Value::Number(Number::from(integer)));
    }
    Number::from_f64(value)
        .map(Value::Number)
        .ok_or_else(|| format!("not a finite JSON number: {value}"))
}

fn shorten(text: &str) -> String {
    text.chars().take(ERROR_SNIPPET_MAX_CHARS).collect()
}

/// The type that fits every sample, `Text` when none does or there are none.
pub(crate) fn infer_type(samples: &[String]) -> FieldType {
    let samples: Vec<&str> = samples
        .iter()
        .map(|sample| sample.trim())
        .filter(|sample| !sample.is_empty())
        .collect();
    if samples.is_empty() {
        return FieldType::Text;
    }
    let all = |check: &dyn Fn(&str) -> bool| samples.iter().all(|sample| check(sample));
    if all(&|sample| parse_money(sample).is_some_and(|(_, currency)| currency.is_some())) {
        FieldType::Money
    } else if all(&|sample| parse_date(sample).is_some()) {
        FieldType::Date
    } else if all(&|sample| parse_url(sample).is_some()) {
        FieldType::Url
    } else if all(&|sample| parse_number(sample).is_some()) {
        FieldType::Number
    } else {
        FieldType::Text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_in_the_usual_notations() {
        for (text, expected) in [
            ("42", 42.0),
            ("-3.5", -3.5),
            ("+7", 7.0),
            ("1,234.56", 1234.56),
            ("1.234,56", 1234.56),
            ("1,234", 1234.0),
            ("1,50", 1.5),
            ("1.234.567", 1_234_567.0),
            ("1 234", 1234.0),
            ("1'234.5", 1234.5),
            ("12%", 12.0),
            (".5", 0.5),
        ] {
            assert_eq!(parse_number(text), Some(expected), "{text}");
        }
        for text in ["", "abc", "1,2,3x", "-", "12-3", "1e5", "."] {
            assert_eq!(parse_number(text), None, "{text}");
        }
    }

    #[test]
    fn money_with_symbols_and_codes() {
        let usd = Some((19.99, Some("USD".to_owned())));
        for text in [
            "$19.99",
            "$ 19.99",
            "19.99 USD",
            "USD 19.99",
            "USD19.99",
            "19.99$",
        ] {
            assert_eq!(parse_money(text), usd, "{text}");
        }
        assert_eq!(
            parse_money("€1.234,50"),
            Some((1234.5, Some("EUR".to_owned())))
        );
        assert_eq!(parse_money("19.99"), Some((19.99, None)));
        assert_eq!(parse_money("$5 EUR"), None, "two currencies");
        assert_eq!(parse_money("free"), None);
    }

    #[test]
    fn dates_are_iso_8601() {
        for text in [
            "2025-03-09",
            "2024-02-29",
            "2025-03-09T10:15:00Z",
            "2025-03-09 10:15",
            "2025-03-09T10:15:00+02:00",
        ] {
            assert_eq!(parse_date(text).as_deref(), Some(text), "{text}");
        }
        for text in [
            "2025-02-29",
            "2025-13-01",
            "09/03/2025",
            "2025-3-9",
            "2025-03-09T",
            "2025-03-09Tab:cd",
            "tomorrow",
            "",
            "2025-0é-09 and more text",
        ] {
            assert_eq!(parse_date(text), None, "{text}");
        }
    }

    #[test]
    fn urls_are_http_without_spaces() {
        assert!(parse_url("https://a.test/x?y=1").is_some());
        assert!(parse_url("HTTP://a.test").is_some());
        for text in [
            "/relative",
            "javascript:alert(1)",
            "https://a.test/a b",
            "https://",
            "ftp://a.test/x",
        ] {
            assert!(parse_url(text).is_none(), "{text}");
        }
    }

    #[test]
    fn a_type_is_inferred_only_when_every_sample_fits() {
        let owned = |items: &[&str]| items.iter().map(|i| (*i).to_owned()).collect::<Vec<_>>();
        assert_eq!(infer_type(&owned(&["$5", "$6.50"])), FieldType::Money);
        assert_eq!(infer_type(&owned(&["5", "6.50"])), FieldType::Number);
        assert_eq!(infer_type(&owned(&["$5", "6.50"])), FieldType::Text);
        assert_eq!(
            infer_type(&owned(&["2025-01-01", "2025-02-03"])),
            FieldType::Date
        );
        assert_eq!(
            infer_type(&owned(&["https://a.test/1", "https://a.test/2"])),
            FieldType::Url
        );
        assert_eq!(infer_type(&owned(&["Widget", "Gadget"])), FieldType::Text);
        assert_eq!(infer_type(&owned(&["", "  "])), FieldType::Text);
        assert_eq!(infer_type(&[]), FieldType::Text);
    }

    #[test]
    fn conversion_gives_whole_numbers_as_integers() {
        assert_eq!(
            convert(FieldType::Number, "12.0").expect("convert integer"),
            json!(12)
        );
        assert_eq!(
            convert(FieldType::Number, "-42.0").expect("convert negative integer"),
            json!(-42)
        );
        assert_eq!(
            convert(FieldType::Number, "0.0").expect("convert zero"),
            json!(0)
        );
        assert_eq!(exact_i64(-0.0), Some(0));
        assert_eq!(exact_i64(1.0), Some(1));
        assert_eq!(exact_i64(-1.0), Some(-1));
        assert_eq!(
            exact_i64(9_007_199_254_740_991.0),
            Some(9_007_199_254_740_991)
        );
        assert_eq!(
            exact_i64(-9_007_199_254_740_991.0),
            Some(-9_007_199_254_740_991)
        );
        assert_eq!(exact_i64(9_007_199_254_740_992.0), None);
        assert_eq!(exact_i64(-9_007_199_254_740_992.0), None);
        assert_eq!(exact_i64(f64::from_bits(1)), None);
        assert_eq!(exact_i64(1.5), None);
        assert_eq!(exact_i64(f64::NAN), None);
        assert_eq!(exact_i64(f64::INFINITY), None);
        assert_eq!(exact_i64(f64::NEG_INFINITY), None);
        assert_eq!(
            convert(FieldType::Number, "12.5").expect("convert fractional"),
            json!(12.5)
        );
        assert_eq!(
            convert(FieldType::Money, "£3").expect("convert money"),
            json!({ "amount": 3, "currency": "GBP" })
        );
        assert!(
            convert(FieldType::Number, "abc")
                .expect_err("reject non-number")
                .contains("not a number")
        );
    }
}
