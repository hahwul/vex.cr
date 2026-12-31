require "../src/vex"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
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
