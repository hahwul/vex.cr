require "./spec_helper"
require "json"

SPEC_EXAMPLE = <<-JSON
  {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://openvex.dev/docs/example/vex-9fb3463de1b57",
    "author": "Example Author",
    "role": "Document Creator",
    "timestamp": "2023-01-08T18:02:03.647787998-06:00",
    "version": 1,
    "statements": [
      {
        "vulnerability": {
          "name": "CVE-2023-12345"
        },
        "products": [
          {"@id": "pkg:apk/wolfi/git@2.39.0-r1?arch=armv7"}
        ],
        "status": "fixed"
      }
    ]
  }
  JSON

STATUS_WIRE_PAIRS = [
  {Vex::Status::NotAffected, "not_affected"},
  {Vex::Status::Affected, "affected"},
  {Vex::Status::Fixed, "fixed"},
  {Vex::Status::UnderInvestigation, "under_investigation"},
]

JUSTIFICATION_WIRE_PAIRS = [
  {Vex::Justification::ComponentNotPresent, "component_not_present"},
  {Vex::Justification::VulnerableCodeNotPresent, "vulnerable_code_not_present"},
  {Vex::Justification::VulnerableCodeNotInExecutePath, "vulnerable_code_not_in_execute_path"},
  {Vex::Justification::VulnerableCodeCannotBeControlledByAdversary, "vulnerable_code_cannot_be_controlled_by_adversary"},
  {Vex::Justification::InlineMitigationsAlreadyExist, "inline_mitigations_already_exist"},
]

describe Vex::Status do
  STATUS_WIRE_PAIRS.each do |(member, wire)|
    it "round-trips #{wire}" do
      member.wire_value.should eq(wire)
      Vex::Status.parse_wire(wire).should eq(member)
      member.to_json.should eq(%("#{wire}"))
      Vex::Status.from_json(%("#{wire}")).should eq(member)
    end
  end

  it "writes wire value to IO via to_s" do
    io = IO::Memory.new
    Vex::Status::UnderInvestigation.to_s(io)
    io.to_s.should eq("under_investigation")
  end

  it "returns the wire value from the no-arg to_s (string interpolation)" do
    # Verifies the IO overload delegates correctly when the runtime invokes
    # `to_s` with no args (e.g. inside `puts`, `"#{status}"`, `String.build`).
    Vex::Status::NotAffected.to_s.should eq("not_affected")
    "#{Vex::Status::Fixed}".should eq("fixed")
  end

  it "raises on unknown wire value" do
    expect_raises(Vex::ParseError, /invalid VEX status/) do
      Vex::Status.parse_wire("bogus")
    end
  end

  it "raises when deserializing a JSON string with an unknown value" do
    expect_raises(Vex::ParseError, /invalid VEX status/) do
      Vex::Status.from_json(%("bogus"))
    end
  end
end

describe Vex::Justification do
  JUSTIFICATION_WIRE_PAIRS.each do |(member, wire)|
    it "round-trips #{wire}" do
      member.wire_value.should eq(wire)
      Vex::Justification.parse_wire(wire).should eq(member)
      member.to_json.should eq(%("#{wire}"))
      Vex::Justification.from_json(%("#{wire}")).should eq(member)
    end
  end

  it "returns the wire value from the no-arg to_s (string interpolation)" do
    Vex::Justification::ComponentNotPresent.to_s.should eq("component_not_present")
    "#{Vex::Justification::InlineMitigationsAlreadyExist}".should eq("inline_mitigations_already_exist")
  end

  it "raises on unknown wire value" do
    expect_raises(Vex::ParseError, /invalid VEX justification/) do
      Vex::Justification.parse_wire("hand-wave")
    end
  end

  it "raises when deserializing a JSON string with an unknown value" do
    expect_raises(Vex::ParseError, /invalid VEX justification/) do
      Vex::Justification.from_json(%("hand-wave"))
    end
  end
end

describe Vex::TimeConverter do
  it "parses RFC 3339 with nanosecond precision and offset" do
    t = Vex::TimeConverter.parse("2023-01-08T18:02:03.647787998-06:00")
    t.year.should eq(2023)
    t.month.should eq(1)
    t.day.should eq(8)
    t.offset.should eq(-6 * 3600)
  end

  it "parses simple UTC timestamps with Z suffix" do
    t = Vex::TimeConverter.parse("2024-05-10T12:34:56Z")
    t.year.should eq(2024)
    t.offset.should eq(0)
  end

  it "parses second-precision timestamps with numeric offset" do
    t = Vex::TimeConverter.parse("2024-05-10T12:34:56+09:00")
    t.hour.should eq(12)
    t.offset.should eq(9 * 3600)
  end

  it "parses fractional-second UTC timestamps" do
    t = Vex::TimeConverter.parse("2024-05-10T12:34:56.123Z")
    t.year.should eq(2024)
  end

  it "rejects offsets outside RFC 3339's time-hour / time-minute range" do
    %w[+24:00 -24:00 +05:60].each do |off|
      expect_raises(Vex::ParseError) { Vex::TimeConverter.parse("2024-05-10T12:34:56#{off}") }
    end
    Vex::TimeConverter.parse("2024-05-10T12:34:56-23:59").offset.should eq(-(23 * 3600 + 59 * 60))
  end

  it "raises on a non-RFC-3339 string" do
    expect_raises(Vex::ParseError, /Could not parse/) do
      Vex::TimeConverter.parse("not a timestamp")
    end
  end

  it "leniently parses an RFC-3339-ish timestamp with no timezone as UTC" do
    # Some real-world VEX producers (e.g. Canonical's Ubuntu Security Notice
    # documents) emit timestamps without a zone. The spec mandates RFC 3339
    # with a zone, but for interoperability we treat the missing zone as UTC
    # rather than rejecting the document outright.
    t = Vex::TimeConverter.parse("2024-05-10T12:34:56")
    t.offset.should eq(0)
    t.year.should eq(2024)
  end

  it "leniently parses space-separated timestamps as UTC" do
    # Canonical's USN VEX docs use `"2025-07-08 22:59:24.546301"`.
    t = Vex::TimeConverter.parse("2025-07-08 22:59:24.546301")
    t.offset.should eq(0)
    t.year.should eq(2025)
    t.month.should eq(7)
  end

  it "emits UTC timestamps with the Z suffix (matching go-vex byte-for-byte)" do
    # UTC times should render as `...Z`, not `...+00:00`. Both are valid
    # RFC 3339, but the spec's reference example and go-vex's renderer use
    # `Z`. This is what makes our JSON byte-equivalent to go-vex's output.
    rendered = Vex::TimeConverter.format(Time.utc(2024, 5, 1, 12, 0, 0))
    rendered.should end_with("Z")
    rendered.should_not contain("+00:00")
  end

  it "emits non-UTC timestamps with an explicit numeric offset" do
    offset = Time::Location.fixed(-6 * 3600)
    t = Time.local(2024, 5, 1, 12, 0, 0, location: offset)
    rendered = Vex::TimeConverter.format(t)
    rendered.should end_with("-06:00")
  end

  it "normalizes offsets beyond the RFC 3339 range to UTC without losing the instant" do
    {-24, 24}.each do |hours|
      zone = Time::Location.fixed(hours * 3600)
      time = Time.local(2025, 1, 1, 12, 0, 0, nanosecond: 123, location: zone)
      rendered = Vex::TimeConverter.format(time)
      rendered.should end_with("Z")
      Vex::TimeConverter.parse(rendered).should eq(time)
    end
  end

  it "rejects midnight written as hour 24, even without a zone" do
    {"2025-01-01T24:00:00Z", "2025-01-01 24:00:00"}.each do |stamp|
      expect_raises(Vex::ParseError) { Vex::TimeConverter.parse(stamp) }
    end
  end

  it "emits an offset with a seconds part in UTC rather than truncating it" do
    # RFC 3339 offsets stop at minutes; `%:z` dropped the seconds, so the
    # string named a different instant (Seoul's 1900 LMT is +08:27:52).
    [Time::Location.fixed(30), Time::Location.fixed(-30), Time::Location.fixed(8 * 3600 + 27 * 60 + 52)].each do |loc|
      t = Time.local(1900, 1, 1, 0, 0, 0, location: loc)
      rendered = Vex::TimeConverter.format(t)
      rendered.should end_with("Z")
      Vex::TimeConverter.parse(rendered).should eq(t)
    end
  end

  it "rejects a well-formed timestamp with trailing junk" do
    # `Time::Format#parse` stops when the pattern is exhausted and ignores the
    # remainder, so an unguarded parse accepted `...Z` followed by anything.
    # Silently reading a valid instant out of a corrupt field is worse than
    # failing loudly.
    ["2025-01-01T00:00:00Zjunk",
     "2025-01-01T00:00:00Z ",
     "2025-01-01T00:00:00+00:00 (approx)",
     "2025-07-08 22:59:24.546301 UTC"].each do |bad|
      expect_raises(Vex::ParseError, /Could not parse/) do
        Vex::TimeConverter.parse(bad)
      end
    end
  end

  it "reports out-of-range date/time components as a parse error" do
    # `Time::Format` signals a pattern mismatch with `Time::Format::Error`, but
    # a well-shaped string with impossible components reaches `Time.local`,
    # which raised a bare `ArgumentError: Invalid time` straight out of
    # `Document.from_json` — no shard type, no offending value in the message.
    ["2025-13-45T99:99:99Z",
     "2025-02-30T00:00:00Z",
     "2025-01-01T25:00:00Z",
     "2025-01-01T00:60:00-06:00"].each do |bad|
      expect_raises(Vex::ParseError, /Could not parse VEX timestamp/) do
        Vex::TimeConverter.parse(bad)
      end
    end
  end

  it "rejects a timestamp with a leading prefix" do
    expect_raises(Vex::ParseError, /Could not parse/) do
      Vex::TimeConverter.parse("issued 2025-01-01T00:00:00Z")
    end
  end

  it "accepts the lower-case `t` and `z` spellings allowed by RFC 3339" do
    # RFC 3339 §5.6: "the 'T' and 'Z' characters in this syntax may
    # alternatively be lower case 't' or 'z' respectively."
    instant = Time.utc(2025, 1, 1, 0, 0, 0)
    Vex::TimeConverter.parse("2025-01-01t00:00:00Z").should eq(instant)
    Vex::TimeConverter.parse("2025-01-01T00:00:00z").should eq(instant)
    Vex::TimeConverter.parse("2025-01-01t00:00:00z").should eq(instant)
    Vex::TimeConverter.parse("2025-01-01t00:00:00.500z").should eq(
      Time.utc(2025, 1, 1, 0, 0, 0, nanosecond: 500_000_000))
  end

  it "format produces a value that parses back to the same instant" do
    original = Time.utc(2024, 5, 10, 12, 34, 56, nanosecond: 987_654_321)
    rendered = Vex::TimeConverter.format(original)
    Vex::TimeConverter.parse(rendered).should eq(original)
  end

  it "round-trips via JSON converter through Document timestamps" do
    instant = Time.utc(2025, 1, 2, 3, 4, 5, nanosecond: 6_000_000)
    doc = Vex::Document.new(
      id: "https://example.com/vex/ts",
      author: "tester",
      timestamp: instant,
    )
    reparsed = Vex::Document.from_json(doc.to_json)
    reparsed.timestamp.should eq(instant)
  end
end

describe Vex::Document do
  it "parses the spec's minimal example" do
    doc = Vex::Document.from_json(SPEC_EXAMPLE)
    doc.context.should eq("https://openvex.dev/ns/v0.2.0")
    doc.id.should eq("https://openvex.dev/docs/example/vex-9fb3463de1b57")
    doc.author.should eq("Example Author")
    doc.role.should eq("Document Creator")
    doc.version.should eq(1)
    doc.statements.size.should eq(1)

    stmt = doc.statements.first
    stmt.status.should eq(Vex::Status::Fixed)
    stmt.vulnerability.try(&.name).should eq("CVE-2023-12345")
    stmt.products.try(&.first.id).should eq("pkg:apk/wolfi/git@2.39.0-r1?arch=armv7")
  end

  it "round-trips the spec example without dropping or renaming fields" do
    doc = Vex::Document.from_json(SPEC_EXAMPLE)
    rendered = JSON.parse(doc.to_json)
    original = JSON.parse(SPEC_EXAMPLE)

    # Timestamps may re-format (e.g. nanosecond precision), so compare them
    # semantically and strip them from the structural comparison below.
    Vex::TimeConverter.parse(rendered["timestamp"].as_s)
      .should eq(Vex::TimeConverter.parse(original["timestamp"].as_s))

    rendered_h = rendered.as_h.dup
    original_h = original.as_h.dup
    rendered_h.delete("timestamp")
    original_h.delete("timestamp")
    rendered_h.should eq(original_h)
  end

  it "constructs a not_affected statement with justification" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/ex1",
      author: "tester",
    )
    doc.add_statement(
      Vex::Statement.new(
        status: Vex::Status::NotAffected,
        vulnerability: Vex::Vulnerability.new(name: "CVE-2024-0001"),
        products: [Vex::Product.new(id: "pkg:generic/example@1.0.0")],
        justification: Vex::Justification::VulnerableCodeNotInExecutePath,
      ),
    )

    doc.valid?.should be_true

    rendered = doc.to_json
    parsed = JSON.parse(rendered)
    parsed["statements"][0]["status"].should eq("not_affected")
    parsed["statements"][0]["justification"].should eq("vulnerable_code_not_in_execute_path")
    # No action_statement / impact_statement keys should be emitted.
    parsed["statements"][0].as_h.has_key?("action_statement").should be_false
    parsed["statements"][0].as_h.has_key?("impact_statement").should be_false
  end

  it "constructs an affected statement with action_statement" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-0002"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
      action_statement: "Upgrade to 1.1.0",
    )
    stmt.valid?.should be_true
    JSON.parse(stmt.to_json)["action_statement"].should eq("Upgrade to 1.1.0")
  end

  it "accepts not_affected with only impact_statement (no justification)" do
    stmt = Vex::Statement.new(
      status: Vex::Status::NotAffected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-0006"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
      impact_statement: "The vulnerable feature is disabled by default.",
    )
    stmt.valid?.should be_true
    parsed = JSON.parse(stmt.to_json)
    parsed["impact_statement"].should eq("The vulnerable feature is disabled by default.")
    parsed.as_h.has_key?("justification").should be_false
  end

  it "flags not_affected without justification or impact_statement" do
    stmt = Vex::Statement.new(
      status: Vex::Status::NotAffected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-9999"),
    )
    stmt.valid?.should be_false
    stmt.validate.first.should contain("justification or impact_statement")
  end

  it "flags affected without action_statement" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-0003"),
    )
    stmt.valid?.should be_false
  end

  it "flags affected with stray justification" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-0004"),
      action_statement: "Upgrade",
      justification: Vex::Justification::ComponentNotPresent,
    )
    stmt.valid?.should be_false
  end

  it "supports products with subcomponents, identifiers, and hashes" do
    product = Vex::Product.new(
      id: "pkg:generic/parent@1.0.0",
      identifiers: {"purl" => "pkg:generic/parent@1.0.0"},
      hashes: {"sha-256" => "abc123"},
      subcomponents: [
        Vex::Subcomponent.new(id: "pkg:generic/child@0.1.0"),
      ],
    )
    json = product.to_json
    parsed = JSON.parse(json)
    parsed["@id"].should eq("pkg:generic/parent@1.0.0")
    parsed["identifiers"]["purl"].should eq("pkg:generic/parent@1.0.0")
    parsed["hashes"]["sha-256"].should eq("abc123")
    parsed["subcomponents"][0]["@id"].should eq("pkg:generic/child@0.1.0")
  end

  it "resolves effective_statement ties to the last statement in source order" do
    # Matches go-vex behavior (stable sort ascending then iterate from end):
    # when two statements share a timestamp, the one declared later wins,
    # honoring the "newer statements override" model when ts cannot.
    same_ts = Time.utc(2024, 1, 1)
    older = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-T"),
      products: [Vex::Product.new(id: "pkg:t")],
      timestamp: same_ts,
    )
    newer = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-T"),
      products: [Vex::Product.new(id: "pkg:t")],
      timestamp: same_ts,
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/tie",
      author: "t",
      statements: [older, newer],
    )
    doc.effective_statement("pkg:t", "CVE-T").try(&.status).should eq(Vex::Status::Fixed)
  end

  it "computes effective_statement by latest timestamp" do
    older = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-1111"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
      timestamp: Time.utc(2024, 1, 1),
    )
    newer = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-1111"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
      timestamp: Time.utc(2024, 6, 1),
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/ex2",
      author: "tester",
      statements: [older, newer],
    )
    eff = doc.effective_statement("pkg:generic/app@1.0.0", "CVE-2024-1111")
    eff.should_not be_nil
    eff.not_nil!.status.should eq(Vex::Status::Fixed)
  end

  it "round-trips aliases on vulnerabilities" do
    vuln = Vex::Vulnerability.new(
      name: "CVE-2024-0005",
      aliases: ["GHSA-xxxx-yyyy-zzzz"],
      description: "example",
      id: "https://nvd.nist.gov/vuln/detail/CVE-2024-0005",
    )
    parsed = Vex::Vulnerability.from_json(vuln.to_json)
    parsed.name.should eq("CVE-2024-0005")
    parsed.aliases.should eq(["GHSA-xxxx-yyyy-zzzz"])
    parsed.id.should eq("https://nvd.nist.gov/vuln/detail/CVE-2024-0005")
  end

  it "uses sensible defaults from version constants" do
    doc = Vex::Document.new(id: "https://example.com/vex/defaults")
    doc.context.should eq(Vex::CONTEXT)
    doc.context.should eq("https://openvex.dev/ns/v0.2.0")
    doc.author.should eq(Vex::DEFAULT_AUTHOR)
    doc.version.should eq(1)
    doc.statements.should be_empty
    doc.timestamp.should_not be_nil
  end

  it "round-trips all optional document fields" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/full",
      author: "tester",
      role: "Document Creator",
      tooling: "vex.cr/#{Vex::VERSION}",
      timestamp: Time.utc(2025, 3, 1),
      last_updated: Time.utc(2025, 3, 2),
      version: 7,
    )
    reparsed = Vex::Document.from_json(doc.to_json)
    reparsed.role.should eq("Document Creator")
    reparsed.tooling.should eq("vex.cr/#{Vex::VERSION}")
    reparsed.last_updated.should eq(Time.utc(2025, 3, 2))
    reparsed.version.should eq(7)
  end

  it "omits optional document fields when unset" do
    doc = Vex::Document.new(id: "https://example.com/vex/min", author: "x")
    parsed = JSON.parse(doc.to_json).as_h
    parsed.has_key?("role").should be_false
    parsed.has_key?("tooling").should be_false
    parsed.has_key?("last_updated").should be_false
  end

  it "never re-emits an invalid version:0 when round-tripping a version-less document" do
    # A producer may hand us a document that omits `version` (we parse it
    # permissively, defaulting the sentinel to 0). Re-serializing must NOT
    # emit `"version": 0`, which the spec (and our own validate) rejects.
    json = %({"@context":"x","@id":"y","author":"a","statements":[]})
    doc = Vex::Document.from_json(json)
    doc.version.should eq(0)
    parsed = JSON.parse(doc.to_json).as_h
    parsed.has_key?("version").should be_false
    doc.validate.any?(&.includes?("version")).should be_true
  end

  it "never re-emits spec-invalid empty @context/@id/author" do
    # Same reasoning as the version:0 sentinel above: the empty strings are
    # "unset" markers that let us parse permissively. Emitting `"@id": ""`
    # would assert an empty IRI the spec rejects, and would invent keys the
    # input never carried.
    doc = Vex::Document.from_json(%({"statements":[]}))
    doc.context.should eq("")
    doc.id.should eq("")
    doc.author.should eq("")

    parsed = JSON.parse(doc.to_json).as_h
    parsed.has_key?("@context").should be_false
    parsed.has_key?("@id").should be_false
    parsed.has_key?("author").should be_false

    doc.validate.should contain("@context must not be empty")
    doc.validate.should contain("@id must not be empty")
    doc.validate.should contain("author must not be empty")
  end

  it "serializes non-empty @context/@id/author normally" do
    doc = Vex::Document.new(id: "https://example.com/vex/e", author: "a@example.com")
    parsed = JSON.parse(doc.to_json).as_h
    parsed["@context"].should eq(Vex::CONTEXT)
    parsed["@id"].should eq("https://example.com/vex/e")
    parsed["author"].should eq("a@example.com")
  end

  it "serializes a valid version normally" do
    doc = Vex::Document.new(id: "https://example.com/vex/v", author: "x", version: 3)
    JSON.parse(doc.to_json).as_h["version"].should eq(3)
  end

  it "does not declare supplier at the document level (removed in spec 2023-06-01)" do
    # The OpenVEX revision history lists "Removed supplier from the document
    # level (following VEX-WG doc)." Make sure round-tripping a document JSON
    # that still carries `supplier` (some legacy producers do) silently drops
    # it instead of being treated as required output.
    json = %({"@context":"x","@id":"y","author":"a","version":1,"statements":[],"supplier":"https://legacy.example"})
    Vex::Document.from_json(json).to_json.includes?("supplier").should be_false
  end

  it "round-trips all optional statement fields" do
    stmt = Vex::Statement.new(
      id: "https://example.com/vex/full#stmt-1",
      version: 3,
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2024-7777"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
      timestamp: Time.utc(2025, 4, 1),
      last_updated: Time.utc(2025, 4, 2),
      status_notes: "from internal triage",
      action_statement: "Upgrade to 1.0.1",
      action_statement_timestamp: Time.utc(2025, 4, 3),
      supplier: "https://example.com",
    )
    reparsed = Vex::Statement.from_json(stmt.to_json)
    reparsed.id.should eq("https://example.com/vex/full#stmt-1")
    reparsed.version.should eq(3)
    reparsed.last_updated.should eq(Time.utc(2025, 4, 2))
    reparsed.status_notes.should eq("from internal triage")
    reparsed.action_statement_timestamp.should eq(Time.utc(2025, 4, 3))
    reparsed.supplier.should eq("https://example.com")
  end

  it "strips a UTF-8 BOM when reading via from_file" do
    # Windows-emitted JSON commonly carries a UTF-8 BOM. Crystal's JSON
    # parser rejects it; from_file should tolerate it.
    path = File.tempname("vex-bom-", ".json")
    begin
      File.write(path, "\u{FEFF}" + %({"@context": "x", "@id": "y", "author": "a", "version": 1, "statements": []}))
      doc = Vex::Document.from_file(path)
      doc.id.should eq("y")
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  it "writes to and reads back from a file" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/io",
      author: "tester",
    )
    doc.add_statement(
      Vex::Statement.new(
        status: Vex::Status::Fixed,
        vulnerability: Vex::Vulnerability.new(name: "CVE-2024-8888"),
        products: [Vex::Product.new(id: "pkg:generic/app@1.0.1")],
      ),
    )

    path = File.tempname("vex", ".json")
    begin
      doc.write(path)
      File.exists?(path).should be_true
      loaded = Vex::Document.from_file(path)
      loaded.statements.size.should eq(1)
      loaded.statements.first.status.should eq(Vex::Status::Fixed)
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  it "emits indented JSON via to_json_pretty" do
    doc = Vex::Document.new(id: "https://example.com/vex/pp", author: "x")
    doc.to_json_pretty.includes?("\n  ").should be_true
  end

  it "ignores unknown JSON fields for forward compatibility" do
    json = <<-JSON
      {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/fwd",
        "author": "x",
        "version": 1,
        "timestamp": "2025-01-01T00:00:00Z",
        "statements": [],
        "some_future_field": {"x": 1}
      }
      JSON
    doc = Vex::Document.from_json(json)
    doc.id.should eq("https://example.com/vex/fwd")
  end

  it "raises when status is missing from JSON" do
    expect_raises(Vex::ParseError, /status/) do
      Vex::Statement.from_json(%({"vulnerability": {"name": "CVE-1"}}))
    end
  end

  # Real-world fixtures (go-vex testdata/v020-*.vex.json) omit the document
  # `version` field even though the OpenVEX v0.2.0 spec lists it as required.
  # Parsing must succeed; `validate` is the place that surfaces the gap.
  it "parses documents that omit document-level metadata (go-vex-style permissive)" do
    json = <<-JSON
      {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/no-version",
        "author": "John Doe",
        "statements": [
          {
            "timestamp": "2022-12-22T16:36:43-05:00",
            "products": [{"@id": "pkg:apk/wolfi/bash@1.0.0"}],
            "vulnerability": {"name": "CVE-9876-54321"},
            "status": "under_investigation"
          }
        ]
      }
      JSON
    doc = Vex::Document.from_json(json)
    doc.version.should eq(0)
    doc.statements.size.should eq(1)
    doc.validate.any?(&.includes?("version")).should be_true
  end

  it "tolerates missing @context, @id, author with empty-string defaults" do
    doc = Vex::Document.from_json(%({"statements": []}))
    doc.context.should eq("")
    doc.id.should eq("")
    doc.author.should eq("")
    errors = doc.validate
    errors.any?(&.includes?("@context")).should be_true
    errors.any?(&.includes?("@id")).should be_true
    errors.any?(&.includes?("author")).should be_true
  end

  it "tolerates null and missing statements arrays with empty default" do
    Vex::Document.from_json(%({"@context": "x", "@id": "y", "author": "a", "version": 1}))
      .statements.should be_empty
    Vex::Document.from_json(%({"@context": "x", "@id": "y", "author": "a", "version": 1, "statements": null}))
      .statements.should be_empty
  end
end

describe "value equality" do
  it "Vulnerability equality compares fields, not identity" do
    a = Vex::Vulnerability.new(name: "CVE-X", aliases: ["GHSA-1"])
    b = Vex::Vulnerability.new(name: "CVE-X", aliases: ["GHSA-1"])
    c = Vex::Vulnerability.new(name: "CVE-X", aliases: ["GHSA-2"])
    a.should eq(b)
    a.should_not eq(c)
    a.hash.should eq(b.hash)
  end

  it "Component and Product equality" do
    a = Vex::Product.new(id: "pkg:a", subcomponents: [Vex::Subcomponent.new(id: "sub:1")])
    b = Vex::Product.new(id: "pkg:a", subcomponents: [Vex::Subcomponent.new(id: "sub:1")])
    a.should eq(b)
  end

  it "Statement equality" do
    s1 = Vex::Statement.new(status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")])
    s2 = Vex::Statement.new(status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")])
    s1.should eq(s2)
  end

  it "Document equality and round-trip yields equal docs" do
    doc = Vex::Document.new(
      id: "https://x/eq", author: "t", timestamp: Time.utc(2024, 1, 1),
      statements: [Vex::Statement.new(status: Vex::Status::Fixed,
        vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
        products: [Vex::Product.new(id: "pkg:x")])],
    )
    reparsed = Vex::Document.from_json(doc.to_json)
    reparsed.should eq(doc)
  end

  it "supports Set membership" do
    set = Set(Vex::Vulnerability).new
    set << Vex::Vulnerability.new(name: "CVE-X")
    set << Vex::Vulnerability.new(name: "CVE-X")
    set << Vex::Vulnerability.new(name: "CVE-Y")
    set.size.should eq(2)
  end
end

describe "Vex::Vulnerability#validate" do
  it "is valid with a name" do
    Vex::Vulnerability.new(name: "CVE-2024-1").valid?.should be_true
  end

  it "flags a missing name" do
    v = Vex::Vulnerability.new(id: "https://nvd.nist.gov/vuln/detail/CVE-2024-2")
    v.valid?.should be_false
    v.validate.first.should contain("name")
  end

  it "flags an empty name" do
    Vex::Vulnerability.new(name: "").valid?.should be_false
  end
end

describe "Statement#validate vulnerability requirement" do
  it "flags a statement with no vulnerability" do
    stmt = Vex::Statement.new(status: Vex::Status::Fixed)
    stmt.valid?.should be_false
    stmt.validate.any?(&.includes?("vulnerability is required")).should be_true
  end

  it "propagates vulnerability validation errors" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(id: "urn:x"),
    )
    stmt.validate.any?(&.matches?(/vulnerability: name/)).should be_true
  end
end

describe Vex::Vulnerability do
  it "matches by name" do
    v = Vex::Vulnerability.new(name: "CVE-2024-1")
    v.matches?("CVE-2024-1").should be_true
  end

  it "matches by IRI id" do
    v = Vex::Vulnerability.new(
      name: "CVE-2024-2",
      id: "https://nvd.nist.gov/vuln/detail/CVE-2024-2",
    )
    v.matches?("https://nvd.nist.gov/vuln/detail/CVE-2024-2").should be_true
  end

  it "matches by alias" do
    v = Vex::Vulnerability.new(
      name: "CVE-2024-3",
      aliases: ["GHSA-aaaa-bbbb-cccc", "OSV-2024-9"],
    )
    v.matches?("GHSA-aaaa-bbbb-cccc").should be_true
    v.matches?("OSV-2024-9").should be_true
  end

  it "returns false when no identifier matches" do
    v = Vex::Vulnerability.new(name: "CVE-2024-4")
    v.matches?("CVE-9999-9").should be_false
  end
end

describe Vex::Component do
  it "matches by @id" do
    c = Vex::Component.new(id: "pkg:generic/app@1.0.0")
    c.matches?("pkg:generic/app@1.0.0").should be_true
  end

  it "matches by identifier value" do
    c = Vex::Component.new(
      identifiers: {"purl" => "pkg:generic/app@1.0.0", "cpe23" => "cpe:2.3:a:vendor:app:1.0.0:*:*:*:*:*:*:*"},
    )
    c.matches?("pkg:generic/app@1.0.0").should be_true
    c.matches?("cpe:2.3:a:vendor:app:1.0.0:*:*:*:*:*:*:*").should be_true
  end

  it "returns false when nothing matches" do
    c = Vex::Component.new(id: "pkg:generic/app@1.0.0")
    c.matches?("pkg:generic/other@1.0.0").should be_false
  end

  it "does not match an empty or unrelated identifier on a hashes-only component" do
    c = Vex::Component.new(hashes: {"sha-256" => "abc"})
    c.matches?("").should be_false
    c.matches?("anything").should be_false
  end

  it "matches by hash value (hashes are a spec addressing mechanism; go-vex matches them)" do
    c = Vex::Component.new(hashes: {"sha-256" => "deadbeef"})
    c.matches?("deadbeef").should be_true
    doc = Vex::Document.new(id: "https://x/h", statements: [Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-H"),
      products: [Vex::Product.new(hashes: {"sha-256" => "deadbeef"})],
    )])
    doc.effective_statement("deadbeef", "CVE-H").should_not be_nil
  end

  it "matches a versionless product purl against a more specific query (go-vex PurlMatches)" do
    c = Vex::Component.new(id: "pkg:npm/%40scope/app")
    c.matches?("pkg:npm/%40scope/app@1.2.3").should be_true
    c.matches?("pkg:npm/%40scope/app@1.2.3?os=linux#lib").should be_true
    c.matches?("pkg:npm/%40scope/other@1.2.3").should be_false
    c.matches?("pkg:pypi/%40scope/app@1.2.3").should be_false
    # purl.cr normalizes per type (pypi: lowercase, `_`/`.` runs become `-`).
    Vex::Component.new(id: "pkg:pypi/my_package").matches?("pkg:pypi/My.Package@1.0").should be_true
  end

  it "requires the product's version and qualifiers to be present in the query" do
    v = Vex::Component.new(id: "pkg:apk/wolfi/curl@8.1")
    v.matches?("pkg:apk/wolfi/curl@8.1?arch=x86_64").should be_true
    v.matches?("pkg:apk/wolfi/curl@8.2").should be_false
    v.matches?("pkg:apk/wolfi/curl").should be_false

    q = Vex::Component.new(identifiers: {"purl" => "pkg:apk/wolfi/curl?arch=x86_64"})
    q.matches?("pkg:apk/wolfi/curl@8.1?arch=x86_64&distro=wolfi").should be_true
    q.matches?("pkg:apk/wolfi/curl@8.1?arch=aarch64").should be_false
    q.matches?("pkg:apk/wolfi/curl@8.1").should be_false
  end

  it "keeps exact matching for non-purl identifiers and unparsable purls" do
    # Only the purl identifier type gets purl semantics.
    c = Vex::Component.new(identifiers: {"cpe23" => "pkg:apk/wolfi/curl"})
    c.matches?("pkg:apk/wolfi/curl@8.1").should be_false
    c.matches?("pkg:apk/wolfi/curl").should be_true
    Vex::Component.new(id: "pkg:").matches?("pkg:apk/wolfi/curl@8.1").should be_false
    Vex::Component.new(id: "pkg:apk/wolfi/curl").matches?("pkg:").should be_false
    Vex::Component.new(id: "").matches?("").should be_false
    Vex::Component.new(id: "pkg:npm/%FF").matches?("pkg:npm/%FF@1").should be_false
    # Purl semantics need a `pkg:` query on both paths.
    Vex::Component.new(id: "pkg:npm/a").matches?("PKG:npm/a@1").should be_false
    Vex::Component.new(identifiers: {"purl" => "pkg:npm/a"}).matches?("PKG:npm/a@1").should be_false
    # purl.cr enforces ECMA-427 type rules: golang requires a namespace, so
    # this spec-invalid purl only matches exactly (go-vex would match it).
    Vex::Component.new(id: "pkg:golang/stdlib").matches?("pkg:golang/stdlib@1.21.0").should be_false
    Vex::Component.new(id: "pkg:golang/stdlib").matches?("pkg:golang/stdlib").should be_true
    # purl.cr rejects an encoded slash in a subpath segment.
    Vex::Component.new(id: "pkg:npm/a").matches?("pkg:npm/a@1#x%2Fy").should be_false
  end

  it "does not declare supplier on a component (per spec Component fields table)" do
    # Spec lists supplier at the Statement level only. Round-tripping a legacy
    # component carrying `supplier` should drop the field rather than carry
    # it forward.
    parsed = Vex::Component.from_json(%({"@id":"pkg:x","supplier":"https://legacy"}))
    parsed.to_json.includes?("supplier").should be_false
  end
end

describe Vex::Subcomponent do
  it "round-trips standalone (verifies JSON::Serializable inheritance)" do
    sub = Vex::Subcomponent.new(
      id: "pkg:generic/child@0.1.0",
      identifiers: {"purl" => "pkg:generic/child@0.1.0"},
      hashes: {"sha-256" => "deadbeef"},
    )
    parsed = Vex::Subcomponent.from_json(sub.to_json)
    parsed.id.should eq("pkg:generic/child@0.1.0")
    parsed.identifiers.try(&.["purl"]).should eq("pkg:generic/child@0.1.0")
    parsed.hashes.try(&.["sha-256"]).should eq("deadbeef")
  end

  it "supports nested subcomponents (spec lists subcomponents on Component)" do
    # The Component fields table puts `subcomponents` on Component itself, so
    # a Subcomponent may itself nest further components — e.g. a container
    # image embedding a library that embeds a vendored dep.
    leaf = Vex::Subcomponent.new(id: "pkg:generic/leaf@0.0.1")
    mid = Vex::Subcomponent.new(id: "pkg:generic/mid@0.0.1", subcomponents: [leaf])
    parsed = Vex::Subcomponent.from_json(mid.to_json)
    parsed.subcomponents.try(&.first.id).should eq("pkg:generic/leaf@0.0.1")
  end

  it "matches a subcomponent query against direct subcomponents, only under the product" do
    leaf = Vex::Subcomponent.new(id: "pkg:generic/leaf@0.0.1")
    mid = Vex::Subcomponent.new(id: "pkg:generic/mid@0.0.1", subcomponents: [leaf])
    parent = Vex::Product.new(id: "pkg:generic/parent@1.0.0", subcomponents: [mid])
    # go-vex Product.Matches: a subcomponent alone never matches the product.
    parent.matches?("pkg:generic/leaf@0.0.1").should be_false
    parent.matches?("pkg:generic/mid@0.0.1").should be_false
    parent.matches?("pkg:generic/parent@1.0.0", "pkg:generic/mid@0.0.1").should be_true
    # go-vex (and the spec's Product/Component tables) model one level.
    parent.matches?("pkg:generic/parent@1.0.0", "pkg:generic/leaf@0.0.1").should be_false
    parent.matches?("pkg:generic/parent@1.0.0", "pkg:generic/other@1").should be_false
    parent.matches?("pkg:generic/parent@1.0.0", "").should be_true
  end
end

describe "Statement#validate edge cases" do
  it "does not emit the default statement version 0 (schema minimum is 1)" do
    stmt = Vex::Statement.new(status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"), version: 0)
    stmt.to_json.should_not contain("version")
    stmt.valid?.should be_true # 0 is the spec's default
    stmt.version = 2
    stmt.to_json.should contain(%("version":2))
  end

  it "flags (and keeps) a negative statement version" do
    stmt = Vex::Statement.from_json(%({"vulnerability":{"name":"CVE-X"},"status":"fixed","version":-1}))
    stmt.validate.should contain("version must not be negative")
    stmt.to_json.should contain(%("version":-1))
  end

  it "treats version 0 as equal to an omitted version" do
    a = Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: Vex::Vulnerability.new(name: "CVE-X"), version: 0)
    b = Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: Vex::Vulnerability.new(name: "CVE-X"))
    a.should eq(b)
    a.hash.should eq(b.hash)
  end

  it "treats Fixed status as valid without status-specific fields" do
    Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
    ).valid?.should be_true
  end

  it "treats UnderInvestigation status as valid without status-specific fields" do
    Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
    ).valid?.should be_true
  end

  it "flags fixed with stray justification" do
    # Spec: justification only carries meaning under not_affected — explains
    # *why* a product is not affected. On `fixed` it's a producer mistake.
    errors = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      justification: Vex::Justification::ComponentNotPresent,
    ).validate
    errors.any?(&.includes?("justification must not be set")).should be_true
  end

  it "flags fixed with stray impact_statement" do
    errors = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      impact_statement: "not reachable",
    ).validate
    errors.any?(&.includes?("impact_statement must not be set")).should be_true
  end

  it "flags under_investigation with stray justification" do
    errors = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      justification: Vex::Justification::ComponentNotPresent,
    ).validate
    errors.any?(&.includes?("justification must not be set")).should be_true
  end

  it "flags under_investigation with stray impact_statement" do
    errors = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      impact_statement: "tbd",
    ).validate
    errors.any?(&.includes?("impact_statement must not be set")).should be_true
  end

  it "flags fixed with stray action_statement" do
    # Spec Statement Fields: action_statement is scoped to `affected` ("For a
    # statement with 'affected' status, a VEX statement MUST include a
    # statement that SHOULD describe actions to remediate or mitigate"). There
    # is nothing left to remediate once the status is `fixed`; go-vex rejects
    # the same combination.
    errors = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement: "Upgrade to 1.1.0.",
    ).validate
    errors.any?(&.includes?("action_statement must not be set")).should be_true
  end

  it "flags under_investigation with stray action_statement" do
    errors = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement: "Upgrade to 1.1.0.",
    ).validate
    errors.any?(&.includes?("action_statement must not be set")).should be_true
  end

  it "accepts action_statement on affected (the only status that takes it)" do
    Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement: "Upgrade to 1.1.0.",
    ).validate.should be_empty
  end

  it "flags action_statement_timestamp without an action_statement" do
    # The timestamp is meant to qualify the action_statement; orphaning it
    # leaves nothing for the timestamp to describe.
    errors = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement_timestamp: Time.utc(2024, 1, 1),
    ).validate
    errors.any?(&.includes?("action_statement_timestamp")).should be_true
  end

  it "accepts action_statement_timestamp paired with action_statement" do
    Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
      action_statement: "Upgrade to 1.1.0",
      action_statement_timestamp: Time.utc(2024, 1, 1),
    ).valid?.should be_true
  end

  it "flags not_affected with stray action_statement" do
    errors = Vex::Statement.new(
      status: Vex::Status::NotAffected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      justification: Vex::Justification::ComponentNotPresent,
      action_statement: "stray",
    ).validate
    errors.any?(&.includes?("action_statement")).should be_true
  end

  it "flags affected with stray impact_statement" do
    errors = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement: "Upgrade",
      impact_statement: "stray",
    ).validate
    errors.any?(&.includes?("impact_statement")).should be_true
  end

  it "accumulates multiple violations" do
    errors = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      justification: Vex::Justification::ComponentNotPresent,
      impact_statement: "stray",
    ).validate
    # missing action_statement + stray justification + stray impact_statement
    errors.size.should eq(3)
  end

  it "treats not_affected with an empty impact_statement as missing" do
    # An empty string is structurally "set" but semantically blank; the spec
    # requires conveyance of *why*, so empty impact_statement does not
    # satisfy the not_affected requirement.
    errors = Vex::Statement.new(
      status: Vex::Status::NotAffected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      impact_statement: "",
    ).validate
    errors.any?(&.includes?("justification or impact_statement")).should be_true
  end

  it "treats affected with an empty action_statement as missing" do
    errors = Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      action_statement: "",
    ).validate
    errors.any?(&.includes?("action_statement")).should be_true
  end
end

describe "nested subcomponent validation and lookup" do
  it "flags an unidentifiable component at depth 2 with the full path" do
    deep = Vex::Subcomponent.new # no @id / identifiers / hashes
    mid = Vex::Subcomponent.new(id: "pkg:mid", subcomponents: [deep])
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-NESTED"),
      products: [Vex::Product.new(id: "pkg:parent", subcomponents: [mid])],
    )
    errs = stmt.validate
    errs.any? { |e| e.includes?("products[0].subcomponents[0].subcomponents[0]") && e.includes?("no @id") }.should be_true
  end

  it "surfaces a depth-2 component warning via Document#warnings" do
    deep = Vex::Subcomponent.new(id: "pkg:deep", hashes: {"sha-128" => "ab"})
    mid = Vex::Subcomponent.new(id: "pkg:mid", subcomponents: [deep])
    doc = Vex::Document.new(id: "https://example.com/vex/nested", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:parent", subcomponents: [mid])],
    ))
    doc.warnings.any? do |w|
      w.includes?("products[0].subcomponents[0].subcomponents[0]") && w.includes?("Appendix A")
    end.should be_true
  end

  it "find_statements follows go-vex Statement.Matches for subcomponents" do
    # A statement about parent P naming subcomponent S asserts P's status, not
    # S's: a query for S alone misses (go-vex semantics), a query for P with
    # S (or with no subcomponent filter) hits.
    doc = Vex::Document.new(
      id: "https://example.com/vex/sub-match",
      author: "t",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::NotAffected,
          vulnerability: Vex::Vulnerability.new(name: "CVE-SUB"),
          products: [Vex::Product.new(
            id: "pkg:parent",
            subcomponents: [Vex::Subcomponent.new(id: "pkg:child@0.1.0")],
          )],
          justification: Vex::Justification::ComponentNotPresent,
        ),
      ],
    )
    doc.find_statements("pkg:child@0.1.0", "CVE-SUB").should be_empty
    doc.find_statements("pkg:parent", "CVE-SUB").size.should eq(1)
    doc.find_statements("pkg:parent", "CVE-SUB", ["pkg:other", "pkg:child@0.1.0"]).size.should eq(1)
    doc.find_statements("pkg:parent", "CVE-SUB", ["pkg:other"]).should be_empty
    doc.effective_statement("pkg:parent", "CVE-SUB", ["pkg:other"]).should be_nil
    doc.effective_statement("pkg:parent", "CVE-SUB", ["pkg:other", "pkg:child@0.1.0"]).should eq(doc.statements.first)
    doc.effective_statement("pkg:parent", "CVE-SUB", ["pkg:child@0.1.0"]).try(&.status).should eq(Vex::Status::NotAffected)
  end

  it "a product without subcomponents matches any subcomponent filter (go-vex)" do
    doc = Vex::Document.new(id: "https://example.com/vex/no-subs", statements: [Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-NS"),
      products: [Vex::Product.new(id: "pkg:parent")],
    )])
    doc.find_statements("pkg:parent", "CVE-NS", ["pkg:anything"]).size.should eq(1)
  end
end

describe "Statement#validate product identifiability" do
  it "flags a product with no @id, identifiers, or hashes" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new],
    )
    stmt.validate.any?(&.includes?("no @id")).should be_true
  end

  it "accepts a product identified by hashes only" do
    Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(hashes: {"sha-256" => "ab"})],
    ).valid?.should be_true
  end

  it "accepts a product identified by identifiers only" do
    Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(identifiers: {"purl" => "pkg:x"})],
    ).valid?.should be_true
  end

  it "treats empty identifiers/hashes maps on a product as unidentifiable" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(
        identifiers: {} of String => String,
        hashes: {} of String => String,
      )],
    )
    stmt.validate.any?(&.includes?("no @id")).should be_true
  end

  it "flags a subcomponent with no @id, identifiers, or hashes" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(
        id: "pkg:parent",
        subcomponents: [Vex::Subcomponent.new],
      )],
    )
    stmt.validate.any? { |e| e.includes?("subcomponents[0]") && e.includes?("no @id") }.should be_true
  end

  it "accepts an identifiable subcomponent" do
    Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(
        id: "pkg:parent",
        subcomponents: [Vex::Subcomponent.new(id: "pkg:child@0.1.0")],
      )],
    ).valid?.should be_true
  end
end

describe "Vex::Component#identified?" do
  it "ignores empty identifying values (they identify nothing)" do
    Vex::Component.new(id: "").identified?.should be_false
    Vex::Component.new(identifiers: {"purl" => ""}).identified?.should be_false
    Vex::Component.new(hashes: {"sha-256" => ""}).identified?.should be_false
    Vex::Component.new(identifiers: {"purl" => "", "cpe23" => "cpe:2.3:a:x"}).identified?.should be_true
  end

  it "is true with @id" do
    Vex::Component.new(id: "pkg:x").identified?.should be_true
  end

  it "is true with non-empty identifiers" do
    Vex::Component.new(identifiers: {"purl" => "pkg:x"}).identified?.should be_true
  end

  it "is true with non-empty hashes" do
    Vex::Component.new(hashes: {"sha-256" => "ab"}).identified?.should be_true
  end

  it "is false when all identifying fields are absent" do
    Vex::Component.new.identified?.should be_false
  end

  it "is false when identifiers and hashes are present but empty" do
    Vex::Component.new(
      identifiers: {} of String => String,
      hashes: {} of String => String,
    ).identified?.should be_false
  end
end

describe "Document#validate spec invariants" do
  it "flags duplicate statement @id" do
    doc = Vex::Document.new(id: "https://x/d", author: "t")
    doc.add_statement(Vex::Statement.new(
      id: "https://x/d#s1",
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-A"),
      products: [Vex::Product.new(id: "pkg:a")],
    ))
    doc.add_statement(Vex::Statement.new(
      id: "https://x/d#s1", # duplicate
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-B"),
      products: [Vex::Product.new(id: "pkg:b")],
    ))
    doc.validate.any?(&.includes?("duplicate @id")).should be_true
  end

  it "allows multiple statements with no @id (the nil case is unique-vacuously)" do
    doc = Vex::Document.new(id: "https://x/d", author: "t")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-A"),
      products: [Vex::Product.new(id: "pkg:a")],
    ))
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-B"),
      products: [Vex::Product.new(id: "pkg:b")],
    ))
    doc.valid?.should be_true
  end
end

describe "Document#validate edge cases" do
  it "flags an empty @id" do
    doc = Vex::Document.new(id: "", author: "x")
    doc.validate.any?(&.includes?("@id")).should be_true
  end

  it "flags an empty author" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "")
    doc.validate.any?(&.includes?("author")).should be_true
  end

  it "flags a document with no statements (spec: one or more; schema minItems 1)" do
    doc = Vex::Document.new(id: "https://example.com/vex/empty", author: "x")
    doc.validate.should contain("statements must contain at least one statement")
  end

  it "flags version < 1" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x", version: 0)
    doc.validate.any?(&.includes?("version")).should be_true
  end

  it "flags a nil document-level timestamp even when statements supply their own" do
    # Spec lists doc-level `timestamp` as required. If a parse drops it but
    # every statement has its own, the per-statement timestamp check passes
    # — so the doc-level rule needs its own enforcement.
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
      timestamp: Time.utc(2024, 1, 1),
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/no-doc-ts",
      author: "x",
      timestamp: nil,
      statements: [stmt],
    )
    doc.validate.any?(&.includes?("timestamp must be set at the document level")).should be_true
  end

  it "surfaces statement violations with their index" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(
      Vex::Statement.new(
        status: Vex::Status::NotAffected,
        vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      ),
    )
    doc.validate.first.should match(/statements\[0\]:/)
  end
end

describe "Component#warnings (Appendix A / B labels)" do
  it "is silent when hash and identifier keys are in the spec tables" do
    c = Vex::Component.new(
      hashes: {"sha-256" => "abc", "blake2b-512" => "def"},
      identifiers: {"purl" => "pkg:x", "cpe23" => "cpe:2.3:..."},
    )
    c.warnings.should be_empty
  end

  it "flags hash algorithms not in Appendix A" do
    c = Vex::Component.new(hashes: {"sha-128" => "abc"})
    c.warnings.first.should contain("Appendix A")
  end

  it "flags identifier types not in Appendix B" do
    c = Vex::Component.new(identifiers: {"oci" => "..."})
    c.warnings.first.should contain("Appendix B")
  end
end

describe "Document#warnings" do
  it "is silent for a spec-conformant document" do
    doc = Vex::Document.new(id: "https://example.com/vex/w", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x", hashes: {"sha-256" => "ab"})],
    ))
    doc.warnings.should be_empty
  end

  it "flags an off-spec @context URL" do
    doc = Vex::Document.new(id: "https://example.com/vex/w", author: "x")
    doc.context = "https://example.com/my-vex-context"
    doc.warnings.any?(&.includes?("openvex.dev")).should be_true
  end

  it "leaves an empty @context alone (validate handles that)" do
    doc = Vex::Document.from_json(%({"statements": []}))
    doc.warnings.any?(&.includes?("openvex.dev")).should be_false
  end

  it "surfaces product Appendix-A / Appendix-B warnings with index" do
    doc = Vex::Document.new(id: "https://example.com/vex/w", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(
        id: "pkg:x",
        hashes: {"sha-128" => "ab"},
        identifiers: {"oci" => "..."},
      )],
    ))
    msgs = doc.warnings.join("\n")
    msgs.should contain("statements[0].products[0]")
    msgs.should contain("Appendix A")
    msgs.should contain("Appendix B")
  end

  it "flags a non-IRI document @id" do
    doc = Vex::Document.new(id: "not-an-iri", author: "x")
    doc.warnings.any? { |w| w.includes?("@id") && w.includes?("not an IRI") }.should be_true
  end

  it "is silent on an https document @id" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.warnings.any?(&.includes?("@id")).should be_false
  end

  it "is silent on a doc @id with a non-https scheme" do
    # Spec just says "IRI" — purl-style, urn:, did:, etc. all count.
    doc = Vex::Document.new(id: "urn:uuid:9fb3463de1b57", author: "x")
    doc.warnings.any?(&.includes?("@id")).should be_false
  end

  it "flags a non-IRI statement @id" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      id: "bare-string",
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
    ))
    doc.warnings.any? { |w| w.includes?("statements[0]") && w.includes?("not an IRI") }.should be_true
  end

  it "flags a non-IRI vulnerability @id" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X", id: "CVE-2024-1"),
      products: [Vex::Product.new(id: "pkg:x")],
    ))
    msgs = doc.warnings.join("\n")
    msgs.should contain("vulnerability")
    msgs.should contain("not an IRI")
  end

  it "flags a non-IRI product @id (purl missing pkg: scheme is a common mistake)" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "generic/app@1.0.0")],
    ))
    doc.warnings.any? { |w| w.includes?("products[0]") && w.includes?("not an IRI") }.should be_true
  end

  it "flags a non-IRI statement supplier" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
      supplier: "Acme Corp",
    ))
    doc.warnings.any? { |w| w.includes?("supplier") && w.includes?("not an IRI") }.should be_true
  end

  it "is silent on an IRI statement supplier" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
      supplier: "https://acme.example",
    ))
    doc.warnings.any?(&.includes?("supplier")).should be_false
  end

  it "is silent on a purl product @id" do
    doc = Vex::Document.new(id: "https://example.com/vex/x", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:generic/app@1.0.0")],
    ))
    doc.warnings.should be_empty
  end

  it "surfaces subcomponent warnings with full index path" do
    doc = Vex::Document.new(id: "https://example.com/vex/w", author: "x")
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(
        id: "pkg:x",
        subcomponents: [
          Vex::Subcomponent.new(id: "pkg:y", hashes: {"sha-128" => "ab"}),
        ],
      )],
    ))
    doc.warnings.first.should contain("subcomponents[0]")
  end
end

describe "Document inheritance flow" do
  it "inherits a missing statement timestamp from the document" do
    doc_ts = Time.utc(2024, 1, 1)
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/inh",
      author: "t",
      timestamp: doc_ts,
      statements: [stmt],
    )
    doc.effective_timestamp_for(stmt).should eq(doc_ts)
    doc.valid?.should be_true
  end

  it "statement-level timestamp overrides the document timestamp" do
    own = Time.utc(2024, 6, 1)
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
      timestamp: own,
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/inh2",
      author: "t",
      timestamp: Time.utc(2024, 1, 1),
      statements: [stmt],
    )
    doc.effective_timestamp_for(stmt).should eq(own)
  end

  it "flags a statement with no effective timestamp" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [Vex::Product.new(id: "pkg:x")],
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/no-ts",
      author: "t",
      timestamp: nil,
      statements: [stmt],
    )
    doc.validate.any?(&.includes?("timestamp is required")).should be_true
  end

  it "flags a statement with missing products" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/no-prod",
      author: "t",
      statements: [stmt],
    )
    doc.validate.any?(&.includes?("products is required")).should be_true
  end

  it "flags a statement with an empty products array" do
    stmt = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-X"),
      products: [] of Vex::Product,
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/empty-prod",
      author: "t",
      statements: [stmt],
    )
    doc.validate.any?(&.includes?("products is required")).should be_true
  end
end

# Golden values come from go-vex pkg/vex (canonical_hash_test.go and
# vex_test.go TestCanonicalHash), so the hashes are byte-for-byte go-vex's.
describe "Document#canonical_hash (go-vex parity)" do
  # go-vex canonicalHashFixture(n)
  fixture = ->(n : Int32) do
    doc_ts = Time.utc(2024, 3, 1, 12, 0, 0)
    doc = Vex::Document.new(id: "", author: "Test Author", version: 3, timestamp: doc_ts)
    n.times do |i|
      doc.add_statement(Vex::Statement.new(
        status: Vex::Status::NotAffected,
        justification: Vex::Justification::ComponentNotPresent,
        vulnerability: Vex::Vulnerability.new(
          id: "https://example.com/vulns/#{i}",
          name: "CVE-2024-%05d" % i,
          aliases: ["GHSA-zzzz", "GHSA-aaaa"],
        ),
        timestamp: i.even? ? doc_ts + i.hours : nil,
        products: [
          Vex::Product.new(
            id: "pkg:oci/zeta@sha256:beef",
            hashes: {"sha-256" => "beef", "sha-512" => "feed", "sha1" => "dead", "md5" => "f00d"},
            identifiers: {
              "purl"  => "pkg:oci/zeta@sha256:beef",
              "cpe22" => "cpe:/a:example:zeta:1.0",
              "cpe23" => "cpe:2.3:a:example:zeta:1.0:*:*:*:*:*:*:*",
            },
            subcomponents: [
              Vex::Subcomponent.new(id: "pkg:apk/wolfi/libz@1.3"),
              Vex::Subcomponent.new(id: "pkg:apk/wolfi/liba@1.0"),
            ],
          ),
          Vex::Product.new(id: "pkg:oci/alpha@sha256:cafe"),
        ],
      ))
    end
    doc
  end

  it "keeps canonical bytes across a large header and shorter statements" do
    author = "author" * 4000
    doc = Vex::Document.new(id: "", author: author, version: 3, timestamp: Time.unix(42))
    2.times { doc.add_statement(Vex::Statement.new(status: Vex::Status::UnderInvestigation)) }
    expected = "42:3:#{author}" + "::::under_investigation::42" * 2
    doc.canonical_hash.should eq(Digest::SHA256.hexdigest(expected))
  end

  it "writes one product and its direct children with the same delimiters" do
    doc = Vex::Document.new(id: "", author: "A", version: 1, timestamp: Time.unix(42))
    product = Vex::Product.new(id: "p", subcomponents: [Vex::Subcomponent.new(id: "child")])
    doc.add_statement(Vex::Statement.new(status: Vex::Status::UnderInvestigation, products: [product]))
    expected = "42:1:A::::under_investigation::42:p:child"
    doc.canonical_hash.should eq(Digest::SHA256.hexdigest(expected))
  end

  # go-vex genTestDoc
  test_doc = -> do
    Vex::Document.new(
      id: "", author: "John Doe", role: "VEX Writer Extraordinaire", version: 1,
      tooling: "OpenVEX", timestamp: Vex::TimeConverter.parse("2022-12-22T16:36:43-05:00"),
      statements: [Vex::Statement.new(
        status: Vex::Status::UnderInvestigation,
        vulnerability: Vex::Vulnerability.new(name: "CVE-1234-5678", aliases: ["some vulnerability alias"]),
        products: [Vex::Product.new(
          id: "pkg:oci/example@sha256:47fed8868b46b060efb8699dc40e981a0c785650223e03602d8c4493fc75b68c",
          subcomponents: [Vex::Subcomponent.new(id: "pkg:apk/wolfi/bash@1.0.0")],
        )],
      )],
    )
  end
  golden = "8ed99017785c3b43219018c7c50353c031cdaaf1c7efc146c683b0ce57123cf6"

  it "matches go-vex's canonicalHashFixture goldens" do
    fixture.call(0).canonical_hash.should eq("2ceca891f56cc74b5c8b10e59d0cb0eec2863c14bd6d3dc1e8d5257c8892a44c")
    fixture.call(1).canonical_hash.should eq("59a72080a4c3da8c0f5d288ca88d9982b83fb07428c178a3ee3673ea0458f176")
    fixture.call(7).canonical_hash.should eq("63c0308a20a58205b89063c4cfa30eb8f7f2e6bd501736f56c6c578df240578d")
  end

  it "matches go-vex's TestCanonicalHash goldens" do
    test_doc.call.canonical_hash.should eq(golden)

    doc = test_doc.call
    doc.add_statement(Vex::Statement.new(
      status: Vex::Status::Affected,
      vulnerability: Vex::Vulnerability.new(name: "CVE-2010-543231"),
      products: [Vex::Product.new(id: "pkg:apk/wolfi/git@2.0.0")],
    ))
    doc.canonical_hash.should eq("cbfbba00d118572164b5b934e3ced71c1b02e171f942abfe66d42775dba703cf")

    doc = test_doc.call
    doc.statements[0].products.try(&.[0].id = "cool router, bro")
    doc.canonical_hash.should eq("010aaeb3d6bf69c486e199a48ec40038ca347d2603142dd48d97937d8477fe37")

    doc = test_doc.call
    doc.timestamp = Vex::TimeConverter.parse("2019-01-22T16:36:43-05:00")
    doc.canonical_hash.should eq("d585979c1cc06797d2486382b3fd5e95d3a9b416525c95c9fefcef9863a595c8")
  end

  it "ignores metadata and statement notes, like go-vex" do
    doc = test_doc.call
    doc.role = "abc"
    doc.tooling = "Fake Tool 1.0"
    doc.last_updated = Time.utc
    st = doc.statements[0]
    st.status_notes = "note"
    st.impact_statement = "impact"
    st.action_statement_timestamp = Time.utc(2019, 1, 1)
    st.timestamp = doc.timestamp # same as inherited
    doc.canonical_hash.should eq(golden)
  end

  it "changes with statement timestamps, version, and author" do
    base = fixture.call(2).canonical_hash
    doc = fixture.call(2)
    doc.statements[1].timestamp = Time.utc(2030, 1, 1)
    doc.canonical_hash.should_not eq(base)
    doc = fixture.call(2)
    doc.version += 1
    doc.canonical_hash.should_not eq(base)
    doc = fixture.call(2)
    doc.author = "Someone Else"
    doc.canonical_hash.should_not eq(base)
  end

  it "is stable across statement order and does not reorder the document" do
    doc = fixture.call(3)
    names = doc.statements.map(&.vulnerability.try(&.name))
    reversed = fixture.call(3)
    reversed.statements.reverse!
    reversed.canonical_hash.should eq(doc.canonical_hash)
    doc.statements.map(&.vulnerability.try(&.name)).should eq(names)
  end

  it "sorts a Go zero-time statement as undated, like go-vex SortStatements" do
    # Golden from go-vex CanonicalHash over the same JSON.
    doc = Vex::Document.from_json(%({"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":1,
      "timestamp":"2024-01-01T00:00:00Z","statements":[
      {"vulnerability":{"name":"CVE-1"},"timestamp":"0001-01-01T00:00:00Z","products":[{"@id":"pkg:a"}],"status":"fixed"},
      {"vulnerability":{"name":"CVE-1"},"timestamp":"2023-01-01T00:00:00Z","products":[{"@id":"pkg:b"}],"status":"fixed"}]}))
    doc.canonical_hash.should eq("bc05999e187c53c929e0a1530cbd61a53c3a8832057a440cad0a62e8641104ec")
  end

  it "ranks a Go zero-time statement by the document timestamp in effective_statement" do
    # go-vex EffectiveStatement treats 0001-01-01T00:00:00Z as unset, so the
    # statement inherits the 2024-06-01 document time and beats 2024-01-01.
    doc = Vex::Document.from_json(%({"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":1,
      "timestamp":"2024-06-01T00:00:00Z","statements":[
      {"@id":"s0","vulnerability":{"name":"CVE-1"},"timestamp":"2024-01-01T00:00:00Z","products":[{"@id":"pkg:npm/foo"}],"status":"fixed"},
      {"@id":"s1","vulnerability":{"name":"CVE-1"},"timestamp":"0001-01-01T00:00:00Z","products":[{"@id":"pkg:npm/foo"}],"status":"affected","action_statement":"x"}]}))
    doc.effective_statement("pkg:npm/foo", "CVE-1").try(&.id).should eq("s1")
  end

  it "ranks an undated statement in an undated document as Go's zero time" do
    # go-vex falls back to the zero time, so a pre-1970 dated statement wins.
    doc = Vex::Document.from_json(%({"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":1,
      "statements":[
      {"@id":"s0","vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:npm/foo"}],"status":"fixed"},
      {"@id":"s1","vulnerability":{"name":"CVE-1"},"timestamp":"1960-01-01T00:00:00Z","products":[{"@id":"pkg:npm/foo"}],"status":"affected","action_statement":"x"}]}))
    doc.effective_statement("pkg:npm/foo", "CVE-1").try(&.id).should eq("s1")
  end

  it "raises Vex::Error without a document timestamp" do
    doc = test_doc.call
    doc.timestamp = nil
    expect_raises(Vex::Error, /timestamp/) { doc.canonical_hash }
    expect_raises(Vex::Error, /timestamp/) { doc.regenerate_id }
  end

  it "regenerate_id mints go-vex's public-namespace IRI" do
    doc = test_doc.call
    doc.id = "https://example.com/vex/placeholder"
    doc.regenerate_id.should eq("https://openvex.dev/docs/public/vex-#{golden}")
    doc.id.should eq("https://openvex.dev/docs/public/vex-#{golden}")
  end
end

describe "Document.merge" do
  fixed = ->(vuln : String, prod : String, ts : Time?) do
    Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: vuln),
      products: [Vex::Product.new(id: prod)],
      timestamp: ts,
    )
  end

  it "unions disjoint statements in input order" do
    a = Vex::Document.new(id: "https://x/a", author: "t",
      statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    b = Vex::Document.new(id: "https://x/b", author: "t",
      statements: [fixed.call("CVE-B", "pkg:b", Time.utc(2024, 2, 1))])
    merged = Vex::Document.merge([a, b], id: "https://x/merged", author: "t")
    merged.statements.size.should eq(2)
    merged.statements[0].vulnerability.try(&.name).should eq("CVE-A")
    merged.statements[1].vulnerability.try(&.name).should eq("CVE-B")
  end

  it "deduplicates value-equal statements across inputs" do
    s = fixed.call("CVE-X", "pkg:x", Time.utc(2024, 1, 1))
    a = Vex::Document.new(id: "https://x/a", author: "t", statements: [s])
    b = Vex::Document.new(id: "https://x/b", author: "t", statements: [s.dup])
    merged = Vex::Document.merge([a, b], id: "https://x/m", author: "t")
    merged.statements.size.should eq(1)
  end

  it "preserves the full history when (product, vuln) appears in both" do
    older = fixed.call("CVE-H", "pkg:h", Time.utc(2024, 1, 1))
    newer = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-H"),
      products: [Vex::Product.new(id: "pkg:h")],
      timestamp: Time.utc(2024, 6, 1),
      status_notes: "regression in 2.0",
    )
    a = Vex::Document.new(id: "https://x/a", author: "t", statements: [older])
    b = Vex::Document.new(id: "https://x/b", author: "t", statements: [newer])
    merged = Vex::Document.merge([a, b], id: "https://x/m", author: "t")
    merged.statements.size.should eq(2)
    # `effective_statement` picks the newer one at lookup time.
    merged.effective_statement("pkg:h", "CVE-H").try(&.status_notes).should eq("regression in 2.0")
  end

  it "auto-generates a canonical @id when id is omitted" do
    a = Vex::Document.new(id: "https://x/a", author: "t",
      statements: [fixed.call("CVE-A", "pkg:a", nil)])
    b = Vex::Document.new(id: "https://x/b", author: "t",
      statements: [fixed.call("CVE-B", "pkg:b", nil)])
    merged = Vex::Document.merge([a, b], author: "t")
    merged.id.starts_with?("#{Vex::PUBLIC_NAMESPACE}/public/vex-").should be_true
    merged.id.should eq("#{Vex::PUBLIC_NAMESPACE}/public/vex-#{merged.canonical_hash}")
  end

  it "cannot mint a canonical @id for a timeless merged document" do
    a = Vex::Document.new(id: "https://x/a", statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    expect_raises(Vex::Error, /canonical hash/) { Vex::Document.merge([a], timestamp: nil) }
  end

  it "instance #merge mints the @id after bumping the version" do
    a = Vex::Document.new(id: "", version: 4, statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    b = Vex::Document.new(id: "https://x/b", statements: [fixed.call("CVE-B", "pkg:b", Time.utc(2024, 2, 1))])
    merged = a.merge(b)
    merged.version.should eq(5)
    merged.id.should eq("#{Vex::PUBLIC_NAMESPACE}/public/vex-#{merged.canonical_hash}")
  end

  it "class merge takes a version" do
    a = Vex::Document.new(id: "https://x/a", statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    Vex::Document.merge([a], id: "https://x/m", version: 7).version.should eq(7)
  end

  it "instance #merge keeps receiver identity and bumps last_updated" do
    a = Vex::Document.new(id: "https://x/a", author: "alice", role: "Document Creator",
      statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    b = Vex::Document.new(id: "https://x/b", author: "bob",
      statements: [fixed.call("CVE-B", "pkg:b", Time.utc(2024, 2, 1))])
    merged = a.merge(b)
    merged.id.should eq("https://x/a")
    merged.author.should eq("alice")
    merged.role.should eq("Document Creator")
    merged.statements.size.should eq(2)
    merged.last_updated.should_not be_nil
  end

  it "instance #merge increments the receiver's version (content changed, same @id)" do
    a = Vex::Document.new(id: "https://x/a", version: 3,
      statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    b = Vex::Document.new(id: "https://x/b",
      statements: [fixed.call("CVE-B", "pkg:b", Time.utc(2024, 2, 1))])
    a.merge(b).version.should eq(4)
  end

  it "keeps each statement's inherited document timestamp" do
    # Spec "Updating Statements with Inherited Data": the integrity of
    # untouched statements MUST be preserved.
    older = Vex::Document.new(id: "https://x/old", timestamp: Time.utc(2023, 1, 1), statements: [
      Vex::Statement.new(status: Vex::Status::UnderInvestigation,
        vulnerability: Vex::Vulnerability.new(name: "CVE-T"), products: [Vex::Product.new(id: "pkg:t")]),
    ])
    newer = Vex::Document.new(id: "https://x/new", timestamp: Time.utc(2024, 1, 1),
      statements: [fixed.call("CVE-T", "pkg:t", nil)])
    merged = Vex::Document.merge([newer, older], id: "https://x/m")
    merged.statements.map(&.timestamp).should eq([Time.utc(2024, 1, 1), Time.utc(2023, 1, 1)])
    merged.effective_statement("pkg:t", "CVE-T").try(&.status).should eq(Vex::Status::Fixed)
    older.statements.first.timestamp.should be_nil # inputs are not mutated
  end

  it "still deduplicates a timeless statement repeated across differently-dated documents" do
    s = Vex::Statement.new(id: "https://x/s1", status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-D"), products: [Vex::Product.new(id: "pkg:d")])
    v1 = Vex::Document.new(id: "https://x/v", timestamp: Time.utc(2024, 1, 1), statements: [s])
    v2 = Vex::Document.new(id: "https://x/v", timestamp: Time.utc(2024, 2, 1), statements: [s.dup])
    merged = Vex::Document.merge([v1, v2], id: "https://x/m")
    merged.statements.map(&.timestamp).should eq([Time.utc(2024, 1, 1)])
    merged.valid?.should be_true
  end

  it "does not emit duplicates when an inherited timestamp equals an explicit one" do
    # Schema: `statements` is `uniqueItems`.
    t = Time.utc(2024, 1, 1)
    timeless = fixed.call("CVE-U", "pkg:u", nil)
    explicit = fixed.call("CVE-U", "pkg:u", t)
    a = Vex::Document.new(id: "https://x/a", timestamp: t, statements: [timeless])
    b = Vex::Document.new(id: "https://x/b", timestamp: Time.utc(2024, 6, 1), statements: [explicit])
    Vex::Document.merge([a, b], id: "https://x/m").statements.should eq([explicit])
    Vex::Document.merge([b, a], id: "https://x/m").statements.should eq([explicit])
  end

  it "instance #merge raises Vex::Error instead of overflowing the version" do
    a = Vex::Document.new(id: "https://x/a", version: Int32::MAX,
      statements: [fixed.call("CVE-A", "pkg:a", Time.utc(2024, 1, 1))])
    expect_raises(Vex::Error, /cannot be incremented/) { a.merge(a) }
  end
end

describe "Document#add_statement" do
  it "returns self for chaining" do
    doc = Vex::Document.new(id: "https://example.com/vex/chain", author: "x")
    chained = doc
      .add_statement(Vex::Statement.new(
        status: Vex::Status::Fixed,
        vulnerability: Vex::Vulnerability.new(name: "CVE-A"),
        products: [Vex::Product.new(id: "pkg:a")],
      ))
      .add_statement(Vex::Statement.new(
        status: Vex::Status::Fixed,
        vulnerability: Vex::Vulnerability.new(name: "CVE-B"),
        products: [Vex::Product.new(id: "pkg:b")],
      ))
    chained.should be(doc)
    doc.statements.size.should eq(2)
  end
end

describe "Document#effective_statement edge cases" do
  it "returns nil when no statement matches" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/eff",
      author: "x",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::Fixed,
          vulnerability: Vex::Vulnerability.new(name: "CVE-A"),
          products: [Vex::Product.new(id: "pkg:generic/a")],
        ),
      ],
    )
    doc.effective_statement("pkg:generic/b", "CVE-A").should be_nil
    doc.effective_statement("pkg:generic/a", "CVE-Z").should be_nil
  end

  it "matches a statement by vulnerability alias" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/alias",
      author: "x",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::Fixed,
          vulnerability: Vex::Vulnerability.new(
            name: "CVE-2024-1",
            aliases: ["GHSA-xxxx-yyyy-zzzz"],
          ),
          products: [Vex::Product.new(id: "pkg:generic/a")],
        ),
      ],
    )
    eff = doc.effective_statement("pkg:generic/a", "GHSA-xxxx-yyyy-zzzz")
    eff.should_not be_nil
  end

  it "matches a product by identifier value" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/idmatch",
      author: "x",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::Fixed,
          vulnerability: Vex::Vulnerability.new(name: "CVE-2024-1"),
          products: [
            Vex::Product.new(identifiers: {"purl" => "pkg:generic/a@1"}),
          ],
        ),
      ],
    )
    doc.effective_statement("pkg:generic/a@1", "CVE-2024-1").should_not be_nil
  end

  it "returns nil when the document has no statements" do
    doc = Vex::Document.new(id: "https://example.com/vex/empty", author: "x")
    doc.effective_statement("pkg:anything", "CVE-anything").should be_nil
  end

  it "find_statements returns every match in source order" do
    older = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-H"),
      products: [Vex::Product.new(id: "pkg:h")],
      timestamp: Time.utc(2024, 1, 1),
    )
    newer = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-H"),
      products: [Vex::Product.new(id: "pkg:h")],
      timestamp: Time.utc(2024, 6, 1),
    )
    unrelated = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-OTHER"),
      products: [Vex::Product.new(id: "pkg:h")],
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/hist",
      author: "t",
      statements: [older, unrelated, newer],
    )
    found = doc.find_statements("pkg:h", "CVE-H")
    found.size.should eq(2)
    found.first.should be(older)
    found.last.should be(newer)
  end

  it "find_statements returns [] when no statement matches" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/no-match",
      author: "t",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::Fixed,
          vulnerability: Vex::Vulnerability.new(name: "CVE-A"),
          products: [Vex::Product.new(id: "pkg:a")],
        ),
      ],
    )
    doc.find_statements("pkg:b", "CVE-A").should be_empty
    doc.find_statements("pkg:a", "CVE-Z").should be_empty
  end

  it "find_statements matches by alias and identifier value (parity with effective_statement)" do
    doc = Vex::Document.new(
      id: "https://example.com/vex/aliasmatch",
      author: "t",
      statements: [
        Vex::Statement.new(
          status: Vex::Status::Fixed,
          vulnerability: Vex::Vulnerability.new(
            name: "CVE-2024-1",
            aliases: ["GHSA-xxxx-yyyy-zzzz"],
          ),
          products: [
            Vex::Product.new(identifiers: {"purl" => "pkg:generic/a@1"}),
          ],
        ),
      ],
    )
    doc.find_statements("pkg:generic/a@1", "GHSA-xxxx-yyyy-zzzz").size.should eq(1)
  end

  it "ranks statements by inherited document timestamp when own is missing" do
    # Two statements, both without own timestamps. Ranking falls back to the
    # doc-level timestamp shared by both, so source order decides — last wins.
    older = Vex::Statement.new(
      status: Vex::Status::UnderInvestigation,
      vulnerability: Vex::Vulnerability.new(name: "CVE-INH"),
      products: [Vex::Product.new(id: "pkg:i")],
    )
    newer = Vex::Statement.new(
      status: Vex::Status::Fixed,
      vulnerability: Vex::Vulnerability.new(name: "CVE-INH"),
      products: [Vex::Product.new(id: "pkg:i")],
    )
    doc = Vex::Document.new(
      id: "https://example.com/vex/inh-eff",
      author: "t",
      timestamp: Time.utc(2024, 1, 1),
      statements: [older, newer],
    )
    eff = doc.effective_statement("pkg:i", "CVE-INH")
    eff.try(&.status).should eq(Vex::Status::Fixed)
  end
end

describe "Vex::Vulnerability defensive behavior" do
  it "matches? returns false when all identifying fields are nil" do
    Vex::Vulnerability.new.matches?("anything").should be_false
    Vex::Vulnerability.new.matches?("").should be_false
  end

  it "equality distinguishes id-only vulnerabilities" do
    a = Vex::Vulnerability.new(id: "urn:a", name: "CVE-X")
    b = Vex::Vulnerability.new(id: "urn:b", name: "CVE-X")
    a.should_not eq(b)
  end

  it "equality distinguishes description-only differences" do
    a = Vex::Vulnerability.new(name: "CVE-X", description: "one")
    b = Vex::Vulnerability.new(name: "CVE-X", description: "two")
    a.should_not eq(b)
  end
end

describe "JSON round-trip with non-UTC offsets" do
  it "round-trips a full document with a -06:00 statement timestamp" do
    # The spec example uses fractional-second precision with a -06:00 offset;
    # verify the converter preserves the offset through a full Document
    # round-trip (not just a direct TimeConverter call).
    raw = <<-JSON
      {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/offset",
        "author": "tester",
        "timestamp": "2023-01-08T18:02:03.647787998-06:00",
        "version": 1,
        "statements": [
          {
            "timestamp": "2023-01-09T09:08:42-06:00",
            "vulnerability": {"name": "CVE-OFF"},
            "products": [{"@id": "pkg:o"}],
            "status": "fixed"
          }
        ]
      }
      JSON
    doc = Vex::Document.from_json(raw)
    doc.timestamp.try(&.offset).should eq(-6 * 3600)
    doc.statements.first.timestamp.try(&.offset).should eq(-6 * 3600)
    reparsed = Vex::Document.from_json(doc.to_json)
    reparsed.statements.first.timestamp.should eq(doc.statements.first.timestamp)
  end
end

describe "Vex::Product JSON shape" do
  it "emits an empty subcomponents array when explicitly set" do
    # Documents this surface so behavior changes show up in CI. The current
    # serializer omits a nil `subcomponents`, but emits `[]` when explicitly
    # set — useful for producers that want to signal "no subcomponents" vs
    # "unknown".
    p_nil = Vex::Product.new(id: "pkg:x")
    JSON.parse(p_nil.to_json).as_h.has_key?("subcomponents").should be_false

    p_empty = Vex::Product.new(id: "pkg:x", subcomponents: [] of Vex::Subcomponent)
    parsed = JSON.parse(p_empty.to_json).as_h
    parsed["subcomponents"].as_a.should be_empty
  end
end

describe "schema uniqueItems constraints" do
  vuln = Vex::Vulnerability.new(name: "CVE-Q")
  prod = Vex::Product.new(id: "pkg:a/q@1")

  it "flags duplicate vulnerability aliases" do
    Vex::Vulnerability.new(name: "CVE-Q", aliases: ["GHSA-1", "GHSA-1"]).validate
      .should eq(["aliases must not contain duplicates"])
  end

  it "flags duplicate products in a statement" do
    Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: vuln, products: [prod, Vex::Product.new(id: "pkg:a/q@1")])
      .validate.should eq(["products must not contain duplicates"])
  end

  it "flags duplicate subcomponents at any depth" do
    sub = Vex::Subcomponent.new(id: "pkg:a/s@1")
    nested = Vex::Subcomponent.new(id: "pkg:a/n@1", subcomponents: [sub, sub.dup])
    p = Vex::Product.new(id: "pkg:a/q@1", subcomponents: [sub, sub.dup, nested])
    Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: vuln, products: [p]).validate.should eq([
      "products[0].subcomponents must not contain duplicates",
      "products[0].subcomponents[2].subcomponents must not contain duplicates",
    ])
  end

  it "flags a statement repeated verbatim in a document" do
    s = Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: vuln, products: [prod])
    doc = Vex::Document.new(id: "https://x/u", statements: [s, s.dup])
    doc.validate.should eq(["statements[1]: duplicate of statements[0]"])
  end

  it "reports a verbatim duplicate with an @id once" do
    s = Vex::Statement.new(id: "urn:x:1", status: Vex::Status::Fixed, vulnerability: vuln, products: [prod])
    Vex::Document.new(id: "https://x/u", statements: [s, s.dup]).validate
      .should eq(["statements[1]: duplicate of statements[0]"])
  end
end

describe "Statement#validate treats empty strings as unset (go-vex parity)" do
  vuln = Vex::Vulnerability.new(name: "CVE-E")

  it "does not flag an empty action_statement on not_affected" do
    Vex::Statement.new(status: Vex::Status::NotAffected, vulnerability: vuln,
      justification: Vex::Justification::ComponentNotPresent, action_statement: "").validate.should be_empty
  end

  it "does not flag empty impact/action statements on fixed or under_investigation" do
    [Vex::Status::Fixed, Vex::Status::UnderInvestigation].each do |st|
      Vex::Statement.new(status: st, vulnerability: vuln, impact_statement: "", action_statement: "").validate.should be_empty
    end
  end

  it "does not flag an empty impact_statement on affected" do
    Vex::Statement.new(status: Vex::Status::Affected, vulnerability: vuln,
      action_statement: "Upgrade.", impact_statement: "").validate.should be_empty
  end
end

describe "Document.merge timeless statements" do
  it "raises rather than re-dating a statement with no timestamp to inherit" do
    # Spec "Updating Statements with Inherited Data": integrity MUST be
    # preserved. Without a source timestamp the statement would silently take
    # the merged document's (now) and outrank genuinely newer statements.
    # go-vex: "unable to cascade timestamp from doc to timeless statement".
    old = Vex::Document.from_json(%({"statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:a/b"}],"status":"under_investigation"}]}))
    newer = Vex::Document.new(id: "https://x/2", timestamp: Time.utc(2024, 1, 1), statements: [
      Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: Vex::Vulnerability.new(name: "CVE-1"),
        products: [Vex::Product.new(id: "pkg:a/b")]),
    ])
    expect_raises(Vex::Error, /no timestamp to inherit/) { Vex::Document.merge([old, newer]) }
    expect_raises(Vex::Error, /docs\[1\]\.statements\[0\] has no timestamp to inherit/) { newer.merge(old) }
  end

  it "allows a timeless statement when the merged document is timeless too" do
    # Nothing is re-dated: the time comes from an encapsulating envelope.
    old = Vex::Document.from_json(%({"statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:a/b"}],"status":"fixed"}]}))
    Vex::Document.merge([old], id: "https://x/m", timestamp: nil).statements.first.timestamp.should be_nil
  end

  it "treats a Go zero-time statement as timeless" do
    # Left as 0001-01-01 it would rank as the merged document's (now) time in
    # effective_statement, outranking the 2024-03 ruling.
    zero = %({"vulnerability":{"name":"CVE-1"},"timestamp":"0001-01-01T00:00:00Z","products":[{"@id":"pkg:a/b"}],"status":"under_investigation"})
    old = Vex::Document.from_json(%({"timestamp":"2024-01-01T00:00:00Z","statements":[#{zero}]}))
    newer = Vex::Document.new(id: "https://x/2", timestamp: Time.utc(2024, 3, 1), statements: [
      Vex::Statement.new(status: Vex::Status::Fixed, vulnerability: Vex::Vulnerability.new(name: "CVE-1"),
        products: [Vex::Product.new(id: "pkg:a/b")], timestamp: Time.utc(2024, 3, 1)),
    ])
    merged = Vex::Document.merge([old, newer])
    merged.statements.first.timestamp.should eq(Time.utc(2024, 1, 1))
    merged.effective_statement("pkg:a/b", "CVE-1").try(&.status).should eq(Vex::Status::Fixed)
    undated = Vex::Document.from_json(%({"statements":[#{zero}]}))
    expect_raises(Vex::Error, /no timestamp to inherit/) { Vex::Document.merge([undated, newer]) }
    zero_doc = Vex::Document.from_json(%({"timestamp":"0001-01-01T00:00:00Z","statements":[#{zero}]}))
    expect_raises(Vex::Error, /no timestamp to inherit/) { Vex::Document.merge([zero_doc, newer]) }
  end

  it "effective_timestamp_for and validate treat a Go zero-time statement as unset" do
    zero = %({"vulnerability":{"name":"CVE-1"},"timestamp":"0001-01-01T00:00:00Z","products":[{"@id":"pkg:a/b"}],"status":"fixed"})
    dated = Vex::Document.from_json(%({"timestamp":"2024-01-01T00:00:00Z","statements":[#{zero}]}))
    dated.effective_timestamp_for(dated.statements.first).should eq(Time.utc(2024, 1, 1))
    undated = Vex::Document.from_json(%({"statements":[#{zero}]}))
    undated.effective_timestamp_for(undated.statements.first).should be_nil
    undated.validate.should contain("statements[0]: timestamp is required (own or inherited from document)")
  end
end

describe "OpenVEX timestamp encoding" do
  it "reports invalid UTF-8 as a VEX parse error" do
    expect_raises(Vex::ParseError, /invalid UTF-8/) do
      Vex::TimeConverter.parse(String.new(Bytes[0xff]))
    end
  end
end

describe "OpenVEX diagnostics on malformed identifiers" do
  it "reports warnings for malformed context encoding and oversized IRI ports" do
    document = Vex::Document.new(id: "https://example.invalid:9999999999/doc",
      context: String.new(Bytes[0xff]))
    document.warnings.size.should eq(2)
  end
end

describe "Vex.duplicates?" do
  it "compares values without modifying the source array" do
    Vex.duplicates?([] of String).should be_false
    Vex.duplicates?(["a"]).should be_false
    Vex.duplicates?(["a", "b"]).should be_false
    Vex.duplicates?(["a", "a"]).should be_true
    items = ["a", "b", "c", "a"]
    Vex.duplicates?(items).should be_true
    items.should eq(["a", "b", "c", "a"])
  end
end

describe "OpenVEX input limits" do
  it "checks documents and standalone statements before decoding" do
    Vex::Document.from_json(SPEC_EXAMPLE, max_bytes: SPEC_EXAMPLE.bytesize).statements.size.should eq(1)
    expect_raises(Vex::ParseError, /exceeds/) do
      Vex::Document.from_json(SPEC_EXAMPLE, max_bytes: SPEC_EXAMPLE.bytesize - 1)
    end
    io = IO::Memory.new(SPEC_EXAMPLE)
    expect_raises(Vex::ParseError, /exceeds/) { Vex::Statement.from_json(io, max_bytes: 10) }
    io.pos.should eq(11)
    io.closed?.should be_false
    expect_raises(ArgumentError) { Vex::Document.from_json(io, max_bytes: -1) }
    io.pos.should eq(11)
  end

  it "includes the optional file BOM in the byte limit" do
    expect_raises(ArgumentError) { Vex::Document.from_file("unused", max_bytes: -1) }
    raw = "\u{FEFF}" + SPEC_EXAMPLE
    file = File.tempfile("openvex") { |io| io << raw }
    begin
      Vex::Document.from_file(file.path, max_bytes: raw.bytesize).statements.size.should eq(1)
      expect_raises(Vex::ParseError, /exceeds/) do
        Vex::Document.from_file(file.path, max_bytes: SPEC_EXAMPLE.bytesize)
      end
    ensure
      file.delete
    end
  end
end

describe "Strict OpenVEX input" do
  it "distinguishes semantic errors from parse failures without changing default reads" do
    valid = Vex::Document.from_json(SPEC_EXAMPLE, strict: true)
    valid.statements.clear
    invalid = valid.to_json
    Vex::Document.from_json(invalid).valid?.should be_false
    ex = expect_raises(Vex::ValidationError) { Vex::Document.from_json(invalid, strict: true) }
    ex.errors.should eq(valid.validate)
    expect_raises(Vex::ParseError) { Vex::Document.from_json(invalid, strict: true, max_bytes: 1) }
    file = File.tempfile("openvex") { |io| io << invalid }
    begin
      expect_raises(Vex::ValidationError) { Vex::Document.from_file(file.path, strict: true) }
    ensure
      file.delete
    end
  end
end

describe "Strict OpenVEX output" do
  it "leaves the destination intact when validation fails" do
    file = File.tempfile("openvex") { |io| io << "original" }
    begin
      doc = Vex::Document.from_json(SPEC_EXAMPLE)
      doc.version = 0
      expect_raises(Vex::ValidationError) { doc.write(file.path, strict: true) }
      File.read(file.path).should eq("original")
      doc.version = 1
      doc.write(file.path, strict: true)
      Vex::Document.from_file(file.path, strict: true).id.should eq(doc.id)
    ensure
      file.delete
    end
  end
end

describe "Atomic OpenVEX output" do
  it "validates before staging and replaces the old file with a complete document" do
    dir = File.tempname("openvex-output")
    Dir.mkdir(dir)
    path = File.join(dir, "report.json")
    begin
      File.write(path, "old")
      doc = Vex::Document.from_json(SPEC_EXAMPLE)
      doc.version = 0
      expect_raises(Vex::ValidationError) { doc.write(path, strict: true, atomic: true) }
      File.read(path).should eq("old")
      doc.version = 1
      expect_raises(Vex::Error, /regular file/) { doc.write(dir, atomic: true) }
      {% if flag?(:linux) %}
        # The final rename fails after the temporary file has been closed.
        expect_raises(File::Error) { doc.write(File.join(dir, "x" * 300), atomic: true) }
        Dir.children(dir).should eq(["report.json"])
        File.read(path).should eq("old")
      {% end %}
      doc.write(path, strict: true, atomic: true)
      File.read(path).should eq(doc.to_json_pretty)
      Dir.children(dir).should eq(["report.json"])
    ensure
      File.delete?(path)
      Dir.delete(dir)
    end
  end
end

describe "Strict standalone statements" do
  it "checks conditional fields while allowing inherited document data" do
    raw = %({"vulnerability":{"name":"CVE-2024-1234"},"status":"affected"})
    stmt = Vex::Statement.from_json(raw)
    error = expect_raises(Vex::ValidationError, /statement/) do
      Vex::Statement.from_json(raw, strict: true)
    end
    error.errors.should eq(stmt.validate)
    fixed = raw.sub("affected", "fixed")
    Vex::Statement.from_json(fixed, strict: true).valid?.should be_true
    expect_raises(Vex::ParseError) { Vex::Statement.from_json(raw, strict: true, max_bytes: 1) }
  end
end
