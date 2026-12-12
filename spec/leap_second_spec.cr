require "./spec_helper"

describe Vex::TimeConverter do
  it "clamps an RFC 3339 leap second while retaining fractions and offsets" do
    {"2016-12-31T23:59:60.123Z", "2017-01-01t08:59:60.123+09:00", "2016-12-31T15:59:60.123-08:00"}.each do |value|
      time = Vex::TimeConverter.parse(value)
      time.should eq(Time.utc(2016, 12, 31, 23, 59, 59, nanosecond: 123_000_000))
      Vex::TimeConverter.parse(Vex::TimeConverter.format(time)).should eq(time)
    end
    Vex::TimeConverter.parse("2017-01-01T08:59:60+09:00").offset.should eq(9 * 3600)
    Vex::TimeConverter.parse("2015-06-30t23:59:60z").should eq(Time.utc(2015, 6, 30, 23, 59, 59))
  end

  it "rejects misplaced leap seconds, missing zones and seconds over 60" do
    %w[2016-12-30T23:59:60Z 2016-12-31T23:59:60+01:00 2016-12-31T23:58:60Z
      2016-12-31T23:59:61Z 2016-12-31T23:59:60].each do |value|
      expect_raises(Vex::ParseError) { Vex::TimeConverter.parse(value) }
    end
  end
end
