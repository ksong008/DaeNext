use super::*;

pub(super) fn subscription_cron_due_since(
    cron_exp: &str,
    last_unix: u64,
    now_unix: u64,
) -> Result<bool, String> {
    if now_unix <= last_unix {
        return Ok(false);
    }
    let cron = parse_cron_expression(cron_exp)?;
    // Due iff the next cron moment after `last_unix` has already arrived,
    // which is exactly "some scheduled moment fell in (last_unix, now]".
    Ok(next_cron_moment_after(&cron, last_unix, now_unix).is_some())
}

/// Smallest cron moment strictly after `after_unix` that is still <=
/// `horizon_unix`, or None when no such moment exists.  The search walks the
/// cron fields (month/day/hour/minute) instead of probing every minute, so a
/// stale subscription whose `updated_at` sits a year in the past costs a
/// handful of calendar jumps rather than a ~527k-minute window scan per tick.
pub(super) fn next_cron_moment_after(
    cron: &CronExpression,
    after_unix: u64,
    horizon_unix: u64,
) -> Option<u64> {
    let start = ((after_unix / 60) + 1) * 60;
    if start > horizon_unix {
        return None;
    }
    let (mut year, mut month, mut day, mut hour, mut minute) = decompose_unix(start);
    let horizon_year = decompose_unix(horizon_unix).0;
    loop {
        if year > horizon_year {
            return None;
        }
        if !cron.month.matches(month as u8) {
            advance_to_next_matching_month(&mut year, &mut month, &cron.month.values)?;
            day = 1;
            hour = 0;
            minute = i64::from(first_field_value(&cron.minute.values)?);
            continue;
        }
        if !cron_day_matches(cron, year, month, day) {
            if day < days_in_month(year, month) {
                day += 1;
            } else {
                advance_to_next_matching_month(&mut year, &mut month, &cron.month.values)?;
                day = 1;
            }
            hour = 0;
            minute = i64::from(first_field_value(&cron.minute.values)?);
            continue;
        }
        if !cron.hour.matches(hour as u8) {
            match next_field_value(&cron.hour.values, hour as u8) {
                Some(next) => hour = i64::from(next),
                None => {
                    if day < days_in_month(year, month) {
                        day += 1;
                    } else {
                        advance_to_next_matching_month(&mut year, &mut month, &cron.month.values)?;
                        day = 1;
                    }
                    hour = i64::from(first_field_value(&cron.hour.values)?);
                }
            }
            minute = i64::from(first_field_value(&cron.minute.values)?);
            continue;
        }
        if !cron.minute.matches(minute as u8) {
            match next_field_value(&cron.minute.values, minute as u8) {
                Some(next) => minute = i64::from(next),
                None => {
                    match next_field_value(&cron.hour.values, hour as u8) {
                        Some(next) => hour = i64::from(next),
                        None => {
                            if day < days_in_month(year, month) {
                                day += 1;
                            } else {
                                advance_to_next_matching_month(
                                    &mut year,
                                    &mut month,
                                    &cron.month.values,
                                )?;
                                day = 1;
                            }
                            hour = i64::from(first_field_value(&cron.hour.values)?);
                        }
                    }
                    minute = i64::from(first_field_value(&cron.minute.values)?);
                }
            }
            continue;
        }
        // Every field matches: this is the smallest matching moment at or
        // after the start position, and positions only move forward from
        // here, so a candidate beyond the horizon ends the search.
        let candidate = unix_from_components(year, month, day, hour, minute)?;
        return if candidate >= start && candidate <= horizon_unix {
            Some(candidate)
        } else {
            None
        };
    }
}

/// Advance to the next matching month, rolling into the following year when
/// the current year has no later matching month.  Returns None only for an
/// empty month field (defensive; parsing rejects it).
fn advance_to_next_matching_month(
    year: &mut i64,
    month: &mut i64,
    month_values: &BTreeSet<u8>,
) -> Option<()> {
    match next_field_value(month_values, *month as u8) {
        Some(next) => *month = i64::from(next),
        None => {
            *year += 1;
            *month = i64::from(first_field_value(month_values)?);
        }
    }
    Some(())
}

fn decompose_unix(unix: u64) -> (i64, i64, i64, i64, i64) {
    let seconds = unix as i64;
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = product_civil_from_days(days);
    (year, month, day, rem / 3_600, (rem % 3_600) / 60)
}

fn unix_from_components(year: i64, month: i64, day: i64, hour: i64, minute: i64) -> Option<u64> {
    let days = days_from_civil(year, month, day)?;
    Some((days as u64) * 86_400 + (hour * 3_600 + minute * 60) as u64)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn cron_day_matches(cron: &CronExpression, year: i64, month: i64, day: i64) -> bool {
    days_from_civil(year, month, day)
        .map(|days| {
            let day_of_week = (days + 4).rem_euclid(7) as u8;
            cron.matches_day(day as u8, day_of_week)
        })
        .unwrap_or(false)
}

fn first_field_value(values: &BTreeSet<u8>) -> Option<u8> {
    values.iter().next().copied()
}

fn next_field_value(values: &BTreeSet<u8>, current: u8) -> Option<u8> {
    values.iter().find(|value| **value > current).copied()
}

pub(super) fn parse_cron_expression(raw: &str) -> Result<Arc<CronExpression>, String> {
    type CronCache = HashMap<String, (Result<Arc<CronExpression>, String>, u64)>;
    static CACHE: OnceLock<Mutex<CronCache>> = OnceLock::new();
    static TICK: AtomicU64 = AtomicU64::new(1);
    let mutex = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = mutex.lock().unwrap_or_else(|poisoned| {
        let mut cache = poisoned.into_inner();
        cache.clear();
        mutex.clear_poison();
        cache
    });
    let tick = TICK.fetch_add(1, Ordering::Relaxed);
    if let Some((value, used)) = cache.get_mut(raw) {
        *used = tick;
        return value.clone();
    }
    let result = parse_cron_expression_uncached(raw).map(Arc::new);
    if raw.len() <= 4096 {
        if cache.len() >= 128 {
            let oldest = cache
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| key.clone());
            if let Some(key) = oldest {
                cache.remove(&key);
            }
        }
        cache.insert(raw.to_owned(), (result.clone(), tick));
    }
    result
}

fn parse_cron_expression_uncached(raw: &str) -> Result<CronExpression, String> {
    let fields = raw.split_whitespace().collect::<Vec<_>>();
    if fields.len() != 5 {
        return Err(format!(
            "subscription cron expression must have 5 fields; got {}",
            fields.len()
        ));
    }
    Ok(CronExpression {
        minute: parse_cron_field(fields[0], 0, 59, false, "minute")?,
        hour: parse_cron_field(fields[1], 0, 23, false, "hour")?,
        day_of_month: parse_cron_field(fields[2], 1, 31, false, "day-of-month")?,
        month: parse_cron_field(fields[3], 1, 12, false, "month")?,
        day_of_week: parse_cron_field(fields[4], 0, 7, true, "day-of-week")?,
    })
}

fn parse_cron_field(
    raw: &str,
    min: u8,
    max: u8,
    sunday_alias: bool,
    label: &str,
) -> Result<CronField, String> {
    if raw.trim().is_empty() {
        return Err(format!("subscription cron {label} field is empty"));
    }
    let wildcard = raw == "*";
    let mut values = BTreeSet::new();
    for part in raw.split(',') {
        add_cron_part_values(&mut values, part.trim(), min, max, sunday_alias, label)?;
    }
    if values.is_empty() {
        return Err(format!("subscription cron {label} field has no values"));
    }
    Ok(CronField { wildcard, values })
}

fn add_cron_part_values(
    values: &mut BTreeSet<u8>,
    raw: &str,
    min: u8,
    max: u8,
    sunday_alias: bool,
    label: &str,
) -> Result<(), String> {
    let (base, step) = match raw.split_once('/') {
        Some((base, step)) => {
            let step = step
                .parse::<usize>()
                .map_err(|err| format!("subscription cron {label} step is invalid: {err}"))?;
            if step == 0 {
                return Err(format!(
                    "subscription cron {label} step must be greater than 0"
                ));
            }
            (base, step)
        }
        None => (raw, 1),
    };
    let raw_values = if base == "*" {
        (min..=max).collect::<Vec<_>>()
    } else if let Some((from, to)) = base.split_once('-') {
        let from = parse_cron_u8(from, label)?;
        let to = parse_cron_u8(to, label)?;
        if from > to {
            return Err(format!(
                "subscription cron {label} range start must be <= end"
            ));
        }
        (from..=to).collect::<Vec<_>>()
    } else {
        vec![parse_cron_u8(base, label)?]
    };
    for (index, raw_value) in raw_values.into_iter().enumerate() {
        if index % step != 0 {
            continue;
        }
        values.insert(normalize_cron_value(
            raw_value,
            min,
            max,
            sunday_alias,
            label,
        )?);
    }
    Ok(())
}

fn parse_cron_u8(raw: &str, label: &str) -> Result<u8, String> {
    raw.parse::<u8>()
        .map_err(|err| format!("subscription cron {label} value is invalid: {err}"))
}

fn normalize_cron_value(
    value: u8,
    min: u8,
    max: u8,
    sunday_alias: bool,
    label: &str,
) -> Result<u8, String> {
    if sunday_alias && value == 7 {
        return Ok(0);
    }
    if value < min || value > max || (sunday_alias && value > 6) {
        return Err(format!(
            "subscription cron {label} value {value} is outside {min}..={max}"
        ));
    }
    Ok(value)
}

impl CronExpression {
    fn matches_day(&self, day_of_month: u8, day_of_week: u8) -> bool {
        if !self.day_of_month.wildcard && !self.day_of_week.wildcard {
            return self.day_of_month.matches(day_of_month)
                || self.day_of_week.matches(day_of_week);
        }
        self.day_of_month.matches(day_of_month) && self.day_of_week.matches(day_of_week)
    }
}

impl CronField {
    fn matches(&self, value: u8) -> bool {
        self.values.contains(&value)
    }
}
