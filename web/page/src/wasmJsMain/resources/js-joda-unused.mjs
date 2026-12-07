// A stand-in for the npm package @js-joda/core, mapped in index.html.
// Material 3 brings kotlinx-datetime, whose browser build imports @js-joda/core
// for its date picker. The Roundtable screens never use a date picker, so no
// date code runs; every name below throws if something does call it. Using
// a Material date picker would need the real package instead.
const unused = (name) => new Proxy(function () {}, {
  get(_, key) { if (key === Symbol.toPrimitive || key === 'then') return undefined; throw new Error('@js-joda/core is not bundled: ' + name + '.' + String(key)); },
  apply() { throw new Error('@js-joda/core is not bundled: ' + name); },
  construct() { throw new Error('@js-joda/core is not bundled: ' + name); },
});
export const ChronoField = unused('ChronoField');
export const ChronoLocalDate = unused('ChronoLocalDate');
export const ChronoLocalDateTime = unused('ChronoLocalDateTime');
export const ChronoUnit = unused('ChronoUnit');
export const ChronoZonedDateTime = unused('ChronoZonedDateTime');
export const Clock = unused('Clock');
export const DateTimeFormatter = unused('DateTimeFormatter');
export const DateTimeFormatterBuilder = unused('DateTimeFormatterBuilder');
export const DayOfWeek = unused('DayOfWeek');
export const DecimalStyle = unused('DecimalStyle');
export const Duration = unused('Duration');
export const Instant = unused('Instant');
export const IsoChronology = unused('IsoChronology');
export const LocalDate = unused('LocalDate');
export const LocalDateTime = unused('LocalDateTime');
export const LocalTime = unused('LocalTime');
export const Month = unused('Month');
export const OffsetDateTime = unused('OffsetDateTime');
export const OffsetTime = unused('OffsetTime');
export const ParsePosition = unused('ParsePosition');
export const Period = unused('Period');
export const ResolverStyle = unused('ResolverStyle');
export const SignStyle = unused('SignStyle');
export const Temporal = unused('Temporal');
export const TemporalAccessor = unused('TemporalAccessor');
export const TemporalAdjuster = unused('TemporalAdjuster');
export const TemporalAmount = unused('TemporalAmount');
export const TemporalField = unused('TemporalField');
export const TemporalQuery = unused('TemporalQuery');
export const TemporalUnit = unused('TemporalUnit');
export const TextStyle = unused('TextStyle');
export const ValueRange = unused('ValueRange');
export const ZoneId = unused('ZoneId');
export const ZoneOffset = unused('ZoneOffset');
export const ZoneOffsetTransition = unused('ZoneOffsetTransition');
export const ZoneRules = unused('ZoneRules');
export const ZonedDateTime = unused('ZonedDateTime');
