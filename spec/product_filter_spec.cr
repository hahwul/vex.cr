require "./spec_helper"

describe Vex::Document do
  it "keeps wildcard, subset and timestamp tie semantics with multiple subcomponent candidates" do
    doc = Vex::Document.new("urn:doc")
    product = Vex::Product.new("pkg:generic/app", subcomponents: [Vex::Subcomponent.new("pkg:generic/lib")])
    vuln = Vex::Vulnerability.new("issue")
    first = Vex::Statement.new(Vex::Status::Affected, vuln, [product])
    last = Vex::Statement.new(Vex::Status::Fixed, vuln, [product])
    doc.add_statement(first).add_statement(last)
    key = "pkg:generic/app@2"
    doc.find_statements(key, "issue", ["other", "pkg:generic/lib@1"]).should eq([first, last])
    doc.find_statements(key, "issue", ["other", "missing"]).should be_empty
    doc.effective_statement(key, "issue", ["other", ""]).should be(last)
    doc.effective_statement("different", "issue", [""]).should be_nil
  end
end
