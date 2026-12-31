require "./spec_helper"

describe Vex::TimeConverter do
  it "preserves fractions and offsets in each timestamp form" do
    ["T", " "].each do |sep|
      ["", ".123456789"].each do |frac|
        zones = sep == "T" ? ["Z", "-02:30", ""] : [""]
        zones.each do |zone|
          value = Vex::TimeConverter.parse("2024-02-29#{sep}11:12:13#{frac}#{zone}")
          value.nanosecond.should eq(frac.empty? ? 0 : 123456789)
          value.offset.should eq(zone == "-02:30" ? -9000 : 0)
          value.hour.should eq(11)
        end
      end
    end
  end

  it "rejects impossible dates even when a shorter format could read a prefix" do
    ["2025-02-29T11:12:13.3Z", "2023-04-31 11:12:13", "2025-01-01t13:14:60.123z"].each do |s|
      expect_raises(Vex::ParseError) { Vex::TimeConverter.parse(s) }
    end
  end
end
