//! SQLx's time codecs keep the existing SQLite text and PostgreSQL timestamptz
//! representations while the public API continues to use UTC datetimes.
use chrono::{DateTime, Utc};
use sqlx_core::types::time::OffsetDateTime;

pub(crate) fn encode(value: DateTime<Utc>) -> crate::Result<OffsetDateTime> {
    let nanos =
        i128::from(value.timestamp()) * 1_000_000_000 + i128::from(value.timestamp_subsec_nanos());
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|error| sqlx_core::Error::Encode(Box::new(error)).into())
}

pub(crate) fn decode(value: OffsetDateTime) -> DateTime<Utc> {
    DateTime::from_timestamp(value.unix_timestamp(), value.nanosecond())
        .expect("the SQL time codec's year range fits UTC datetimes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx_core::{query::query, row::Row};

    #[tokio::test]
    async fn sqlite_reads_legacy_utc_text_and_preserves_fractional_seconds() {
        let pool = sqlx_sqlite::SqlitePool::connect("sqlite::memory:")
            .await
            .unwrap();
        let instant = DateTime::from_timestamp(-1, 123_456_789).unwrap();
        let row = query("SELECT '1969-12-31T23:59:59.123456789+00:00', ?, NULL")
            .bind(encode(instant).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(decode(row.get(0)), instant);
        assert_eq!(decode(row.get(1)), instant);
        assert_eq!(row.get::<Option<OffsetDateTime>, _>(2), None);
    }
}
