require "../src/vex"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

private def run_case(op, fixture, size)
  if op.in?({"by-product", "by-child", "product-status", "child-status", "child-absent"})
    return run_batch_case(op, fixture, size)
  end

  if op.in?({"seconds", "nanoseconds", "timestamp", "json-date", "statement"})
    return run_extended_case(op, fixture, size)
  end

  doc = Vex::Document.new("urn:test", timestamp: Time.utc(2026, 1, 1))
  product = "pkg:generic/app@1"
  sub = Vex::Subcomponent.new("pkg:generic/lib")
  size.times do |i|
    item = case fixture
           when "exact"      then Vex::Product.new(product)
           when "family"     then Vex::Product.new("pkg:generic/app")
           when "other"      then Vex::Product.new("pkg:generic/other")
           when "identifier" then Vex::Product.new(identifiers: {"purl" => "pkg:generic/app"})
           when "mixed"      then Vex::Product.new("pkg:generic/app@#{i % 3}")
           else                   raise "Unknown fixture"
           end
    item.subcomponents = [sub]
    doc.add_statement(Vex::Statement.new(Vex::Status::Fixed, Vex::Vulnerability.new("CVE-2025-1000"), [item], version: i + 1))
  end
  candidates = Array.new(8) { |i| "pkg:generic/dep#{i}@2" }
  candidates << "pkg:generic/lib@1" unless op == "miss"
  id = "CVE-2025-1000"
  case op
  when "history"  then measure { doc.find_statements(product, id).size }
  when "latest"   then measure { doc.effective_statement(product, id).try(&.version) }
  when "selected" then measure { doc.find_statements(product, id, candidates).size }
  when "miss"     then measure { doc.effective_statement(product, id, candidates).try(&.version) }
  when "nested"   then measure { doc.effective_statement(product, id, candidates).try(&.version) }
  else                 raise "Unknown operation"
  end
end

private def run_extended_case(op, fixture, size)
  values = Array.new(size) do |i|
    day = 1 + (i % 28)
    date = "2025-01-#{day.to_s.rjust(2, '0')}"
    case fixture
    when "utc"       then "#{date}T10:11:12Z"
    when "offset"    then "#{date}T10:11:12+09:00"
    when "lowercase" then "#{date}t10:11:12.345z"
    when "local"     then "#{date}T10:11:12"
    when "space"     then "#{date} 10:11:12.123"
    else                  raise "Unknown timestamp"
    end
  end
  payloads = values.map(&.to_json)
  statements = values.map { |value| %({"status":"fixed","timestamp":"#{value}"}) }
  case op
  when "seconds"     then measure { values.map { |v| Vex::TimeConverter.parse(v).to_unix } }
  when "nanoseconds" then measure { values.map { |v| Vex::TimeConverter.parse(v).nanosecond } }
  when "timestamp"   then measure { values.map { |v| Vex::TimeConverter.format(Vex::TimeConverter.parse(v)) } }
  when "json-date"   then measure { payloads.map { |v| Vex::TimeConverter.from_json(JSON::PullParser.new(v)).offset } }
  when "statement"   then measure { statements.map { |v| Vex::Statement.from_json(v).timestamp.try(&.to_unix) } }
  else                    raise "Unknown operation"
  end
end

private def run_batch_case(op, fixture, size)
  doc = Vex::Document.new("urn:example", timestamp: Time.utc(2025, 1, 1))
  query = "pkg:generic/app@2?arch=x86&os=linux"
  child = Vex::Subcomponent.new("pkg:generic/lib")
  issue = "CVE-2025-1000"
  size.times do |i|
    item = case fixture
           when "unversioned" then Vex::Product.new("pkg:generic/app")
           when "qualifier"   then Vex::Product.new("pkg:generic/app?arch=x86")
           when "variants"    then Vex::Product.new("pkg:generic/app@#{i % 5}")
           when "alias"       then Vex::Product.new(identifiers: {"purl" => "pkg:generic/app?os=linux"})
           when "different"   then Vex::Product.new("pkg:generic/tool#{i}")
           else                    raise "Unknown identifier"
           end
    item.subcomponents = [child]
    doc.add_statement(Vex::Statement.new(Vex::Status::Fixed, Vex::Vulnerability.new(issue), [item], version: i + 1))
  end
  candidates = ["pkg:generic/base@1", "pkg:generic/lib@1"]
  absent = ["pkg:generic/other@2"]
  case op
  when "by-product"     then measure { doc.find_statements(query, issue).map(&.version) }
  when "by-child"       then measure { doc.find_statements(query, issue, candidates).map(&.version) }
  when "product-status" then measure { doc.effective_statement(query, issue).try(&.version) }
  when "child-status"   then measure { doc.effective_statement(query, issue, candidates).try(&.version) }
  when "child-absent"   then measure { doc.effective_statement(query, issue, absent).try(&.version) }
  else                       raise "Unknown operation"
  end
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end
