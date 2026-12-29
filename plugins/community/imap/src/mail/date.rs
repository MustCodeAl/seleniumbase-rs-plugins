//! IMAP `SINCE` date formatting (UTC proleptic Gregorian calendar).

const SECONDS_PER_DAY: u64 = 86_400;
const CIVIL_EPOCH_DAY_SHIFT: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const DAYS_PER_FOUR_YEARS: i64 = 1_460;
const DAYS_PER_CENTURY: i64 = 36_524;
const DAYS_PER_ERA_MINUS_ONE: i64 = 146_096;
const DAYS_PER_COMMON_YEAR: i64 = 365;
const YEARS_PER_LEAP_CYCLE: i64 = 4;
const YEARS_PER_CENTURY: i64 = 100;
const YEARS_PER_ERA: i64 = 400;
const FIVE_MONTH_CYCLE_DAYS: i64 = 153;
const MARCH_CYCLE_MONTHS: i64 = 5;
const MARCH_BASED_MONTH_CUTOFF: i64 = 10;
const MARCH_TO_JAN_OFFSET: i64 = 3;
const JAN_FEB_WRAP_OFFSET: i64 = 9;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A day in the form IMAP's `SINCE` takes (`24-Oct-2026`), in UTC.
///
/// ```
/// use seleniumbase_rs_plugin_imap::imap_date;
///
/// assert_eq!(imap_date(0), "1-Jan-1970");
/// assert_eq!(imap_date(1_767_225_600), "1-Jan-2026");
/// ```
#[must_use]
pub fn imap_date(epoch_secs: u64) -> String {
    let (year, month, day) =
        civil_from_days(i64::try_from(epoch_secs / SECONDS_PER_DAY).unwrap_or(0));
    format!("{day}-{}-{year}", MONTHS[month - 1])
}

/// The proleptic Gregorian date of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, usize, i64) {
    let shifted_days = days + CIVIL_EPOCH_DAY_SHIFT;
    let era = shifted_days.div_euclid(DAYS_PER_ERA);
    let day_of_era = shifted_days.rem_euclid(DAYS_PER_ERA);
    let year_of_era = (day_of_era - day_of_era / DAYS_PER_FOUR_YEARS
        + day_of_era / DAYS_PER_CENTURY
        - day_of_era / DAYS_PER_ERA_MINUS_ONE)
        / DAYS_PER_COMMON_YEAR;
    let day_of_year = day_of_era
        - (DAYS_PER_COMMON_YEAR * year_of_era + year_of_era / YEARS_PER_LEAP_CYCLE
            - year_of_era / YEARS_PER_CENTURY);
    let shifted_month = (MARCH_CYCLE_MONTHS * day_of_year + 2) / FIVE_MONTH_CYCLE_DAYS;
    let day = day_of_year - (FIVE_MONTH_CYCLE_DAYS * shifted_month + 2) / MARCH_CYCLE_MONTHS + 1;
    let month = if shifted_month < MARCH_BASED_MONTH_CUTOFF {
        shifted_month + MARCH_TO_JAN_OFFSET
    } else {
        shifted_month - JAN_FEB_WRAP_OFFSET
    };
    let year = year_of_era + era * YEARS_PER_ERA + i64::from(month <= 2);
    (year, usize::try_from(month).unwrap_or(1), day)
}
