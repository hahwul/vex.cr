require "json"
require "./error"

module Vex
  module TimeConverter
    extend self

    # Shapes accepted by `STRICT_PARSERS` / `LENIENT_PARSERS`, anchored at both
    # ends. `Time::Format#parse` stops once the pattern is exhausted and leaves
    # the rest of the string unread, so without this gate a value like
    # `"2025-01-01T00:00:00Zjunk"` parsed as a valid instant. Matching first
    # keeps the parsers from accepting a well-formed prefix of garbage.
    # RFC 3339 §5.6 bounds the offset to `time-hour` (00-23) and
    # `time-minute` (00-59); `Time::Format` would otherwise accept `+24:00`
    # and round-trip it as an invalid `date-time`.
    STRICT_SHAPE  = /\A\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\z/
    LENIENT_SHAPE = /\A\d{4}-\d{2}-\d{2}[T ](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?\z/

    # RFC 3339 variants the spec mandates. These run first.
    STRICT_PARSERS = [
      Time::Format.new("%FT%T.%N%:z"),
      Time::Format.new("%FT%T%:z"),
      Time::Format.new("%FT%T.%NZ"),
      Time::Format.new("%FT%TZ"),
    ]

    # Lenient fallbacks accommodate real-world emitters that drop the
    # timezone or use a space separator. Canonical's Ubuntu Security Notice
    # docs are one such producer (`"2025-07-08 22:59:24.546301"`). When the
    # input has no zone we assume UTC, which matches the most common
    # producer intent and lets these docs interoperate.
    LENIENT_PARSERS = [
      Time::Format.new("%FT%T.%N"),
      Time::Format.new("%FT%T"),
      Time::Format.new("%F %T.%N"),
      Time::Format.new("%F %T"),
    ]

    EMITTER     = Time::Format.new("%FT%T.%N%:z")
    EMITTER_UTC = Time::Format.new("%FT%T.%NZ")

    def from_json(parser : JSON::PullParser) : Time
      parse(parser.read_string)
    end

    def to_json(value : Time, json : JSON::Builder) : Nil
      json.string(format(value))
    end

    def parse(string : String) : Time
      unless string.valid_encoding?
        raise ParseError.new("Could not parse VEX timestamp: invalid UTF-8")
      end

      value = canonicalize(string)

      # A shape-valid string can still carry out-of-range components
      # (`"2025-13-45T99:99:99Z"`). `Time::Format` reports the pattern mismatch
      # as `Time::Format::Error` but lets `Time.local`'s bare `ArgumentError`
      # through, so both are caught and reported as one `ParseError` naming the
      # offending value.
      # The shape checks disambiguate the formats. %:z handles both Z and
      # numeric offsets. Select the parser before parsing the calendar date.
      fractional = value.bytesize > 19 && value.byte_at(19) == '.'.ord
      begin
        if STRICT_SHAPE.matches?(value)
          # Crystal cannot represent :60. Clamp while retaining the zone.
          leap = value.byte_at(17) == '6'.ord
          value = value.sub(17..18, "59") if leap
          time = STRICT_PARSERS[fractional ? 0 : 1].parse(value)
          return time unless leap && !utc_month_end?(time)
        elsif LENIENT_SHAPE.matches?(value)
          index = value.byte_at(10) == ' '.ord ? 2 : 0
          fmt = LENIENT_PARSERS[fractional ? index : index + 1]
          return fmt.parse(value, location: Time::Location::UTC)
        end
      rescue Time::Format::Error | ArgumentError
        # Fall through to the common ParseError with the original input.
      end

      raise ParseError.new("Could not parse VEX timestamp #{string.inspect}")
    end

    # RFC 3339 §5.7 places leap seconds at the end of a UTC month.
    # Check placement independently of the evolving leap-second table.
    private def utc_month_end?(time : Time) : Bool
      utc = time.to_utc
      utc.hour == 23 && utc.minute == 59 && utc.day == Time.days_in_month(utc.year, utc.month)
    end

    # RFC 3339 §5.6 notes that the `T` separator and the `Z` zone designator
    # "may alternatively be lower case". Our format strings spell both in upper
    # case, so fold the lower-case spellings before matching.
    private def canonicalize(string : String) : String
      value = string
      value = value.sub(10, 'T') if value.size > 10 && value[10] == 't'
      value = value.sub(value.size - 1, 'Z') if value.ends_with?('z')
      value
    end

    # Emits `Z` for UTC instants (matching go-vex and the spec example),
    # and the explicit offset like `+09:00` otherwise. Both forms are valid
    # RFC 3339. RFC 3339 offsets have minute resolution, so a time whose
    # offset has a seconds part (a pre-1900 local mean time such as Seoul's
    # +08:27:52, or `Time::Location.fixed(30)`) is emitted in UTC instead:
    # `%:z` would drop the seconds and serialize a different instant.
    def format(time : Time) : String
      # A fixed Crystal location may also exceed RFC 3339's 23:59 limit.
      if time.utc? || time.offset % 60 != 0 || time.offset.abs >= 24 * 3600
        EMITTER_UTC.format(time.to_utc)
      else
        EMITTER.format(time)
      end
    end
  end
end
